"""Offline tests for the v2 manifest, Linux sizes and standalone packages."""

import base64
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

import hasher
import manifest_v2 as v2
import packages_hasher as packages
import windows_hasher as windows
from test_hashgen import pe_bytes

ROOT = Path(__file__).resolve().parents[1]
ELF = b"\x7fELF" + b"\x02\x01\x01" + b"\0" * 9


def elf(tag):
    return ELF + tag.encode()


def tar_bytes(files, mode="w:xz"):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            if isinstance(data, tuple):          # ("symlink", target)
                info.type, info.linkname = tarfile.SYMTYPE, data[1]
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def deb_bytes(files):
    members = {"debian-binary": b"2.0\n", "control.tar.xz": tar_bytes({"./control": b"Package: tor\n"}),
               "data.tar.xz": tar_bytes(files)}
    out = b"!<arch>\n"
    for name, data in members.items():
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode() + data
        out += b"\n" if len(data) % 2 else b""
    return out


def cpio_bytes(entries):
    out = b""
    for name, mode, data in entries + [("TRAILER!!!", 0, b"")]:
        encoded = name.encode() + b"\0"
        fields = [0, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded), 0]
        out += b"070701" + "".join(f"{f:08x}" for f in fields).encode() + encoded
        out += b"\0" * ((-(110 + len(encoded))) % 4) + data + b"\0" * ((-len(data)) % 4)
    return out


def rpm_bytes(entries, compress=lzma.compress):
    store = b"abcde"
    signature = b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", 1, len(store)) + b"\0" * 16 + store
    signature += b"\0" * ((-len(signature)) % 8)
    header = b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", 0, 0)
    return b"\xed\xab\xee\xdb" + b"\0" * 92 + signature + header + compress(cpio_bytes(entries))


def tar_segment(files):
    """Tar members without the end-of-archive blocks, as in Alpine's split streams."""
    out = b""
    for name, data in files.items():
        info = tarfile.TarInfo(name)
        info.size = len(data)
        out += info.tobuf(format=tarfile.USTAR_FORMAT) + data + b"\0" * ((-len(data)) % 512)
    return out


def apk_bytes(files, pkginfo=b"pkgname = tor\n"):
    control = gzip.compress(tar_segment({".PKGINFO": pkginfo}))
    data = gzip.compress(tar_segment(files) + b"\0" * 1024)
    package = gzip.compress(tar_segment({".SIGN.RSA.test.pub": b"sig"})) + control + data
    return package, "Q1" + base64.b64encode(hashlib.sha1(control).digest()).decode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def keypair(directory):
    key = ed25519.Ed25519PrivateKey.generate()
    private = directory / "signing.key"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    public = directory / "signing.pub"
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
    return private, public


class Base(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.data = self.root / "data"
        self.data.mkdir()
        environment = patch.dict(os.environ, {}, clear=False)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop(v2.KEY_ENV, None)
        missing_default = patch.object(v2, "DEFAULT_KEY_FILE", self.root / "no-default-key")
        missing_default.start()
        self.addCleanup(missing_default.stop)

    def linux_state(self, versions):
        hasher.save_versions(self.data, versions)

    def package_state(self, records):
        directory = self.data / "packages"
        directory.mkdir(exist_ok=True)
        state = {"schema_version": 1, "packages": {r["id"]: r for r in records}}
        (directory / "versions.json").write_text(json.dumps(state))

    def windows_state(self, files):
        directory = self.data / "windows"
        directory.mkdir(exist_ok=True)
        artifact = {"id": "one", "version": "15.0", "architecture": "x86_64", "bundle": "browser", "files": files}
        (directory / "versions.json").write_text(json.dumps({"schema_version": 1, "artifacts": {"one": artifact}}))

    def sign_with_new_key(self):
        private, public = keypair(self.root)
        os.environ[v2.KEY_ENV] = str(private)
        return v2.load_public_key(public.read_text()), public


class ManifestFormatTests(Base):
    def test_render_parse_roundtrip_and_strictness(self):
        rows = [("elf", 10, "a" * 64), ("elf", 10, "b" * 64), ("pe", 3, "c" * 64)]
        body = v2.render(rows, 7, "2026-12-20T00:00:00Z")
        self.assertEqual(body.decode().splitlines()[:4],
                         ["hashgen-manifest 2", "generated_at 2026-12-20T00:00:00Z", "sequence 7", "count 3"])
        self.assertEqual(v2.parse(body), {"generated_at": "2026-12-20T00:00:00Z", "sequence": 7, "rows": rows})
        broken = {
            "truncated row": body[:-20],
            "no final newline": body[:-1],
            "dropped row": body.replace(f"pe 3 {'c' * 64}\n".encode(), b""),
            "duplicate": body + f"pe 3 {'c' * 64}\n".encode(),
            "unsorted": v2.render(rows[::-1], 7, "x"),
            "unknown kind": body.replace(b"pe 3", b"so 3"),
            "zero size": body.replace(b"pe 3", b"pe 0"),
            "uppercase hex": body.replace(b"c" * 64, b"C" * 64),
            "header order": body.replace(b"sequence 7\ncount 3", b"count 3\nsequence 7"),
            "magic": body.replace(b"manifest 2", b"manifest 3"),
            "non-ascii": body.replace(b"generated_at 2026", "generated_at \u00e92026".encode()),
        }
        for name, data in broken.items():
            with self.subTest(name), self.assertRaises(v2.ManifestError):
                v2.parse(data)

    def test_rows_dedupe_across_sources_and_use_raw_pe_hash(self):
        shared = "1" * 64
        self.linux_state({
            "15.0": {"channel": "stable", "processed_at": "t", "hashes": {"a/tor": shared, "a/lib.so": "2" * 64},
                     "sizes": {"a/tor": 100, "a/lib.so": 200}},
            # Older version without sizes: one hash known from 15.0, one unknown.
            "14.0": {"channel": "stable", "processed_at": "t", "hashes": {"b/tor": shared, "b/old": "3" * 64}},
            "skipped": {"channel": "alpha", "processed_at": "t", "hashes": {}},
        })
        self.package_state([{"id": "debian/tor.deb", "distro": "debian", "index_digest": "x",
                             "files": [{"path": "usr/bin/tor", "size": 100, "sha256": shared},
                                       {"path": "usr/bin/x", "size": 5, "sha256": "4" * 64}]}])
        self.windows_state([{"path": "tor.exe", "collection": "Exe", "size": 50, "sha256": "5" * 64,
                             "applocker_sha256": "6" * 64}])
        rows, missing = v2.collect_rows(self.data)
        self.assertEqual(rows, [("elf", 5, "4" * 64), ("elf", 100, shared), ("elf", 200, "2" * 64),
                                ("pe", 50, "5" * 64)])
        self.assertEqual(missing, 1)

    def test_missing_size_is_filled_from_package_with_same_hash(self):
        self.linux_state({"14.0": {"channel": "stable", "processed_at": "t", "hashes": {"tor": "7" * 64}}})
        self.package_state([{"id": "p", "distro": "arch", "index_digest": "x",
                             "files": [{"path": "usr/bin/tor", "size": 9, "sha256": "7" * 64}]}])
        self.assertEqual(v2.collect_rows(self.data), ([("elf", 9, "7" * 64)], 0))


class SigningTests(Base):
    def setUp(self):
        super().setUp()
        self.linux_state({"15.0": {"channel": "stable", "processed_at": "t",
                                   "hashes": {"tor": "a" * 64, "lib.so": "b" * 64},
                                   "sizes": {"tor": 10, "lib.so": 20}}})

    def published(self):
        return (self.data / v2.MANIFEST).read_bytes(), (self.data / v2.SIGNATURE).read_bytes()

    def test_signed_manifest_verifies_and_tampering_fails(self):
        public, _ = self.sign_with_new_key()
        v2.publish(self.data)
        body, signature = self.published()
        self.assertEqual(len(signature), 64)
        self.assertEqual(len(v2.verify(body, signature, public)["rows"]), 2)
        for name, data in {"tampered": body.replace(b"elf 10", b"elf 11"), "truncated": body[:-70],
                           "appended": body + b"elf 99 " + b"c" * 64 + b"\n"}.items():
            with self.subTest(name), self.assertRaisesRegex(v2.ManifestError, "signature"):
                v2.verify(data, signature, public)
        other = ed25519.Ed25519PrivateKey.generate().public_key()
        with self.assertRaisesRegex(v2.ManifestError, "signature"):
            v2.verify(body, signature, other)
        with self.assertRaises(v2.ManifestError):
            v2.verify(body, signature[:63], public)

    def test_raw_base64_public_key_and_openssl_interoperate(self):
        public, public_pem = self.sign_with_new_key()
        v2.publish(self.data)
        body, signature = self.published()
        raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        v2.verify(body, signature, v2.load_public_key(base64.b64encode(raw).decode()))
        if not shutil.which("openssl"):
            self.skipTest("openssl CLI not installed")
        result = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_pem), "-rawin",
                                 "-in", str(self.data / v2.MANIFEST), "-sigfile", str(self.data / v2.SIGNATURE)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_sequence_is_monotonic_and_rollback_is_rejected(self):
        public, _ = self.sign_with_new_key()
        v2.publish(self.data, clock=lambda: 2_000_000_000)
        old_body, old_signature = self.published()
        # Clock goes back: the sequence still increases.
        v2.publish(self.data, clock=lambda: 1_000_000_000)
        body, signature = self.published()
        applied = v2.verify(body, signature, public)["sequence"]
        self.assertEqual(applied, 2_000_000_001)
        self.assertEqual(v2.verify(body, signature, public, last_sequence=applied)["sequence"], applied)
        with self.assertRaises(v2.RollbackError):
            v2.verify(old_body, old_signature, public, last_sequence=applied)
        # A lost manifest restarts from the clock, which is past any earlier sequence.
        (self.data / v2.MANIFEST).unlink()
        v2.publish(self.data, clock=lambda: 2_000_000_100)
        self.assertEqual(v2.parse(self.published()[0])["sequence"], 2_000_000_100)

    def test_shrink_and_empty_are_refused_keeping_previous_files(self):
        self.sign_with_new_key()
        v2.publish(self.data)
        previous = self.published()
        self.linux_state({"15.0": {"channel": "stable", "processed_at": "t",
                                   "hashes": {"tor": "a" * 64}, "sizes": {"tor": 10}}})
        with self.assertRaisesRegex(v2.ManifestError, "shrink"):
            v2.publish(self.data)
        self.assertEqual(previous, self.published())
        v2.publish(self.data, allow_shrink=True)
        self.assertEqual(v2.parse(self.published()[0])["rows"], [("elf", 10, "a" * 64)])
        self.linux_state({})
        with self.assertRaisesRegex(v2.ManifestError, "No rows"):
            v2.publish(self.data, allow_shrink=True)

    def test_unsigned_publication_removes_stale_signature(self):
        self.sign_with_new_key()
        v2.publish(self.data)
        os.environ.pop(v2.KEY_ENV)
        v2.publish(self.data)
        self.assertFalse((self.data / v2.SIGNATURE).exists())
        os.environ[v2.KEY_ENV] = str(self.root / "missing.key")
        with self.assertRaisesRegex(v2.ManifestError, "missing file"):
            v2.publish(self.data)

    def test_default_secret_path_is_used(self):
        private, public = keypair(self.root)
        with patch.object(v2, "DEFAULT_KEY_FILE", private):
            v2.publish(self.data)
        v2.verify(*self.published(), v2.load_public_key(public.read_text()))

    def test_verify_cli(self):
        _, public = self.sign_with_new_key()
        v2.publish(self.data)
        command = [sys.executable, str(ROOT / "hasher.py"), "verify-v2", "--manifest", str(self.data / v2.MANIFEST),
                   "--signature", str(self.data / v2.SIGNATURE), "--public-key", str(public)]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r"^OK sequence=\d+ .* rows=2 elf=2 pe=0")
        result = subprocess.run(command + ["--last-sequence", str(2 ** 40)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("older than applied", result.stderr)


class LinuxSizeTests(Base):
    def test_backfill_sizes_downloads_only_when_needed_and_checks_hashes(self):
        tor, lib = elf("tor"), elf("libxul")
        archive = self.root / "tb.tar.xz"
        archive.write_bytes(tar_bytes({"tor-browser/Browser/tor": tor, "tor-browser/Browser/libxul.so": lib,
                                       "tor-browser/Browser/link": ("symlink", "tor"), "readme": b"text"}))
        self.linux_state({
            "15.0": {"channel": "stable", "processed_at": "t", "hashes": {"tor-browser/Browser/tor": sha(tor)},
                     "sizes": {"tor-browser/Browser/tor": len(tor)}},
            # Only hash known from 15.0: filled without a download.
            "14.5": {"channel": "stable", "processed_at": "t", "hashes": {"tb/tor": sha(tor)}},
            "14.0": {"channel": "stable", "processed_at": "t",
                     "hashes": {"tor-browser/Browser/tor": sha(tor), "tor-browser/Browser/libxul.so": sha(lib)}},
            "13.0": {"channel": "stable", "processed_at": "t", "hashes": {"x": "f" * 64}},
        })
        downloads = []

        def download(url, destination):
            downloads.append(url)
            shutil.copy(archive, destination)
            return True
        with patch.object(hasher, "find_archive_url", side_effect=lambda v: f"https://example.invalid/{v}"), \
                patch.object(hasher, "download_file", side_effect=download):
            self.assertFalse(hasher.cmd_backfill_sizes(self.data))
        state = hasher.load_versions(self.data)
        self.assertEqual(state["14.5"]["sizes"], {"tb/tor": len(tor)})
        self.assertEqual(state["14.0"]["sizes"], {"tor-browser/Browser/tor": len(tor),
                                                  "tor-browser/Browser/libxul.so": len(lib)})
        self.assertNotIn("sizes", state["13.0"])        # its hash is not in the archive
        self.assertEqual(downloads, ["https://example.invalid/14.0", "https://example.invalid/13.0"])
        with patch.object(hasher, "find_archive_url", return_value="u"), \
                patch.object(hasher, "download_file", side_effect=download):
            hasher.cmd_backfill_sizes(self.data, limit=1)
        self.assertEqual(len(downloads), 3)              # only 13.0 is still pending


class PackageFormatTests(Base):
    def setUp(self):
        super().setUp()
        self.tor, self.pt = elf("tor"), elf("obfs4proxy") * 50

    def files(self, data, fmt, name="package"):
        path = self.root / name
        path.write_bytes(data)
        return [(f["path"], f["size"], f["sha256"]) for f in packages.elf_files(path, fmt)]

    def expected(self, *pairs):
        return sorted((path, len(data), sha(data)) for path, data in pairs)

    def test_deb(self):
        data = deb_bytes({"./usr/bin/tor": self.tor, "./usr/bin/torify": b"#!/bin/sh\n",
                          "./usr/sbin/tor": ("symlink", "../bin/tor"), "./usr/bin/obfs4proxy": self.pt})
        self.assertEqual(self.files(data, "deb"),
                         self.expected(("usr/bin/obfs4proxy", self.pt), ("usr/bin/tor", self.tor)))

    def test_rpm_with_xz_and_gzip_payloads(self):
        entries = [("./usr", 0o040755, b""), ("./usr/bin/tor", 0o100755, self.tor),
                   ("./usr/bin/tor-link", 0o120777, b"tor"), ("./usr/bin/empty", 0o100644, b""),
                   ("./usr/share/doc", 0o100644, b"docs"), ("./usr/bin/obfs4proxy", 0o100755, self.pt)]
        for compress in (lzma.compress, gzip.compress):
            with self.subTest(compress=compress.__module__):
                self.assertEqual(self.files(rpm_bytes(entries, compress), "rpm"),
                                 self.expected(("usr/bin/obfs4proxy", self.pt), ("usr/bin/tor", self.tor)))
        with self.assertRaises(packages.PackageError):
            self.files(rpm_bytes(entries)[:-40], "rpm")

    @unittest.skipUnless(packages.zstd, "Python 3.14+ zstd")
    def test_arch_zstd_package(self):
        data = packages.zstd.compress(tar_bytes({".PKGINFO": b"pkgname = arti", "usr/bin/arti": self.tor}, "w"))
        self.assertEqual(self.files(data, "tar"), self.expected(("usr/bin/arti", self.tor)))

    def test_alpine_package_and_control_digest(self):
        data, digest = apk_bytes({"usr/bin/tor": self.tor, "etc/tor/torrc.sample": b"text"})
        self.assertEqual(self.files(data, "tar", "tor.apk"), self.expected(("usr/bin/tor", self.tor)))
        self.assertEqual(packages.apk_control_digest(self.root / "tor.apk"), digest)
        package = {"id": "a", "expected": ("apk-control", digest)}
        packages.verify_download(package, self.root / "tor.apk", {})
        for name, tampered in (("other control", apk_bytes({"usr/bin/tor": self.tor}, b"pkgname = x\n")[0]),
                               ("truncated", data[:30])):
            with self.subTest(name), self.assertRaises(packages.PackageError):
                (self.root / "tor.apk").write_bytes(tampered)
                packages.verify_download(package, self.root / "tor.apk", {})

    def test_rpm_sigmd5_matches_koji_payloadhash_definition(self):
        data = rpm_bytes([("./usr/bin/tor", 0o100755, self.tor)])
        (self.root / "tor.rpm").write_bytes(data)
        header_and_payload = data[96 + 40:]           # lead, then the padded 37-byte signature header
        self.assertEqual(packages.rpm_sigmd5(self.root / "tor.rpm"), hashlib.md5(header_and_payload).hexdigest())
        package = {"id": "fedora/tor.rpm", "expected": ("rpm-sigmd5", hashlib.md5(header_and_payload).hexdigest())}
        packages.verify_download(package, self.root / "tor.rpm", {})
        package["expected"] = ("rpm-sigmd5", "0" * 32)
        with self.assertRaises(packages.PackageError):
            packages.verify_download(package, self.root / "tor.rpm", {})
        packages.verify_download({"id": "arch/x", "expected": ("none", "")}, self.root / "tor.rpm", {})
        with self.assertRaises(packages.PackageError):      # an index must list a digest
            packages.verify_download({"id": "x", "expected": ("sha256", "")}, self.root / "tor.rpm",
                                     {"sha256": ""})


class PackageIndexTests(Base):
    def serve(self, files):
        return patch.object(packages, "fetch", side_effect=lambda url, headers=None: files[url])

    def test_apt_index(self):
        index = ("Package: tor\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/main/t/tor/tor_1.0_amd64.deb\n"
                 "SHA256: " + "a" * 64 + "\n\nPackage: torsocks\nVersion: 2\nArchitecture: amd64\n"
                 "Filename: pool/t.deb\nSHA256: " + "b" * 64 + "\n\nPackage: snowflake-client\nVersion: 3\n"
                 "Architecture: amd64\nFilename: pool/s.deb\nSHA512: " + "c" * 128 + "\n")
        url = f"{packages.DEBIAN}/dists/stable/main/binary-amd64/Packages.xz"
        with self.serve({url: lzma.compress(index.encode())}):
            found = list(packages.apt_packages("debian", packages.DEBIAN, "stable", "main"))
        self.assertEqual([(p["id"], p["expected"][0]) for p in found],
                         [("debian/pool/main/t/tor/tor_1.0_amd64.deb", "sha256"), ("debian/pool/s.deb", "sha512")])

    def test_fedora_index_checks_repomd(self):
        base = f"{packages.FEDORA}/updates/45/Everything/x86_64"
        primary = gzip.compress(b'<metadata xmlns="http://linux.duke.edu/metadata/common"><package type="rpm">'
                                b'<name>tor</name><arch>x86_64</arch><version epoch="0" ver="0.4.9" rel="1.fc45"/>'
                                b'<checksum type="sha256" pkgid="YES">' + b"d" * 64 + b'</checksum>'
                                b'<location href="Packages/t/tor-0.4.9-1.fc45.x86_64.rpm"/></package>'
                                b'<package type="rpm"><name>tor</name><arch>src</arch></package></metadata>')

        def repomd(digest):
            return (f'<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary">'
                    f'<checksum type="sha256">{digest}</checksum><location href="repodata/p.xml.gz"/>'
                    f'</data></repomd>').encode()
        files = {f"{base}/repodata/repomd.xml": repomd(sha(primary)), f"{base}/repodata/p.xml.gz": primary}
        with self.serve(files):
            found = list(packages.fedora_packages("updates/45/Everything/x86_64"))
        self.assertEqual([(p["id"], p["version"]) for p in found],
                         [("fedora/tor-0.4.9-1.fc45.x86_64.rpm", "0.4.9-1.fc45")])
        files[f"{base}/repodata/repomd.xml"] = repomd("0" * 64)
        with self.serve(files), self.assertRaisesRegex(packages.PackageError, "repomd"):
            list(packages.fedora_packages("updates/45/Everything/x86_64"))

    def test_arch_and_alpine_indexes(self):
        desc = b"%FILENAME%\ntor-1-1-x86_64.pkg.tar.zst\n\n%NAME%\ntor\n\n%VERSION%\n1-1\n\n%SHA256SUM%\n" + \
            b"e" * 64 + b"\n\n%ARCH%\nx86_64\n"
        database = tar_bytes({"tor-1-1/desc": desc, "torsocks-2-1/desc": desc.replace(b"\ntor\n", b"\ntorsocks\n")},
                             "w:gz")
        apkindex = tar_bytes({"APKINDEX": b"C:Q1abc=\nP:tor\nV:1-r0\nA:x86_64\n\nC:Q1x=\nP:tor-doc\nV:1\nA:x86_64\n"},
                             "w:gz")
        with self.serve({f"{packages.ARCH}/extra/os/x86_64/extra.db": database,
                         f"{packages.ALPINE}/edge/community/x86_64/APKINDEX.tar.gz": apkindex}):
            arch = list(packages.arch_packages("extra"))
            alpine = list(packages.alpine_packages("edge", "community"))
        self.assertEqual([(p["id"], p["expected"]) for p in arch],
                         [("arch/tor-1-1-x86_64.pkg.tar.zst", ("sha256", "e" * 64))])
        self.assertEqual([(p["id"], p["expected"]) for p in alpine],
                         [("alpine/edge/community/tor-1-r0.apk", ("apk-control", "Q1abc="))])

    def test_old_apt_index_with_bz2_and_sha1_only(self):
        index = ("Package: tor\nVersion: 0.1\nArchitecture: amd64\nFilename: pool/universe/t/tor/tor_0.1_amd64.deb\n"
                 "MD5sum: " + "1" * 32 + "\nSHA1: " + "2" * 40 + "\n")
        base = f"{packages.OLD_UBUNTU}/dists/hardy/universe/binary-amd64/Packages"
        files = {base + ".bz2": bz2.compress(index.encode())}

        def fetch(url, headers=None):
            if url not in files:
                raise HTTPError(url, 404, "Not Found", {}, None)
            return files[url]
        with patch.object(packages, "fetch", side_effect=fetch):
            [found] = packages.apt_packages("ubuntu", packages.OLD_UBUNTU, "hardy", "universe", missing_ok=True)
            self.assertEqual(found["expected"], ("sha1", "2" * 40))
            # A release not on this mirror is skipped, not an error.
            self.assertEqual(list(packages.apt_packages("ubuntu", packages.OLD_UBUNTU, "noble", "universe",
                                                        missing_ok=True)), [])
            with self.assertRaises(packages.PackageError):
                list(packages.apt_packages("ubuntu", packages.OLD_UBUNTU, "noble", "universe"))
            self.assertEqual(list(packages.alpine_packages("v3.0", "community", missing_ok=True)), [])


class ArchiveSourceTests(Base):
    def test_snapshot_lookups_are_cached(self):
        versions = {"result": [{"binary_version": "0.2.1-1", "name": "tor"}]}
        binfiles = {"result": [{"architecture": "amd64", "hash": "a" * 40}, {"architecture": "armhf", "hash": "b" * 40}],
                    "fileinfo": {"a" * 40: [{"archive_name": "debian", "name": "tor_0.2.1-1_amd64.deb",
                                             "path": "/pool/main/t/tor"}],
                                 "b" * 40: [{"archive_name": "debian", "name": "tor_0.2.1-1_armhf.deb",
                                             "path": "/pool/main/t/tor"}]}}
        calls = []

        def fetch(url, headers=None):
            calls.append(url)
            if url.endswith("/mr/binary/tor/"):
                return json.dumps(versions).encode()
            if "binfiles" in url:
                return json.dumps(binfiles).encode()
            raise HTTPError(url, 404, "Not Found", {}, None)
        cache = {}
        with patch.object(packages, "fetch", side_effect=fetch), patch.object(packages, "SNAPSHOT_DELAY", 0):
            [found] = packages.snapshot_packages("tor", cache)
            self.assertEqual(list(packages.snapshot_packages("arti", cache)), [])
            self.assertEqual(list(packages.snapshot_packages("tor", cache)), [found])
        # Same id as the deb.debian.org pool path, so current and archived copies are one record.
        self.assertEqual((found["id"], found["url"], found["expected"]),
                         ("debian/pool/main/t/tor/tor_0.2.1-1_amd64.deb", f"{packages.SNAPSHOT}/file/{'a' * 40}",
                          ("sha1", "a" * 40)))
        self.assertEqual(sum("binfiles" in url for url in calls), 1)

    def test_koji_builds_and_archive_volumes(self):
        class Hub:
            def __init__(self, *args, **kwargs):
                self.calls = []

            def getPackageID(self, name):
                return 7 if name == "tor" else None

            def listBuilds(self, arguments):
                assert arguments["__starstar"] and arguments["packageID"] == 7
                return [{"build_id": 1, "package_name": "tor", "version": "0.2.2", "release": "1.fc18",
                         "volume_name": "fedora_koji_archive00"},
                        {"build_id": 2, "package_name": "tor", "version": "0.4.9", "release": "1.fc45",
                         "volume_name": "DEFAULT"}]

            def listRPMs(self, arguments):
                build = arguments["buildID"]
                return [{"name": "tor", "version": "0.2.2" if build == 1 else "0.4.9",
                         "release": "1.fc18" if build == 1 else "1.fc45", "arch": "x86_64",
                         "payloadhash": "c" * 32},
                        {"name": "tor-debuginfo", "version": "x", "release": "y", "arch": "x86_64",
                         "payloadhash": "d" * 32}]
        cache = {}
        with patch.object(packages.xmlrpc.client, "ServerProxy", Hub):
            found = list(packages.koji_packages("tor", cache))
            self.assertEqual(list(packages.koji_packages("obfs4", cache)), [])
        self.assertEqual([p["url"] for p in found], [
            f"{packages.KOJI_FILES}/vol/fedora_koji_archive00/packages/tor/0.2.2/1.fc18/x86_64/"
            "tor-0.2.2-1.fc18.x86_64.rpm",
            f"{packages.KOJI_FILES}/packages/tor/0.4.9/1.fc45/x86_64/tor-0.4.9-1.fc45.x86_64.rpm"])
        self.assertEqual(found[1]["id"], "fedora/tor-0.4.9-1.fc45.x86_64.rpm")
        self.assertEqual(found[0]["expected"], ("rpm-sigmd5", "c" * 32))
        self.assertEqual(set(cache), {"koji:1", "koji:2"})

    def test_arch_archive_listing(self):
        page = ('<a href="../">../</a><a href="tor-0.4.8.9-1-x86_64.pkg.tar.zst">x</a>'
                '<a href="tor-0.4.8.9-1-x86_64.pkg.tar.zst.sig">x</a><a href="tor-1%3A2.0-1-x86_64.pkg.tar.xz">x</a>'
                '<a href="torsocks-2.3-1-x86_64.pkg.tar.zst">x</a><a href="tor-0.2-1-i686.pkg.tar.xz">x</a>')

        def fetch(url, headers=None):
            if url == f"{packages.ARCH_ARCHIVE}/t/tor/":
                return page.encode()
            raise HTTPError(url, 404, "Not Found", {}, None)
        with patch.object(packages, "fetch", side_effect=fetch):
            found = list(packages.arch_archive_packages("tor"))
            self.assertEqual(list(packages.arch_archive_packages("lyrebird")), [])
        self.assertEqual([(p["id"], p["version"], p["expected"]) for p in found],
                         [("arch/tor-0.4.8.9-1-x86_64.pkg.tar.zst", "0.4.8.9-1", ("none", "")),
                          ("arch/tor-1:2.0-1-x86_64.pkg.tar.xz", "1:2.0-1", ("none", ""))])

    def test_backfill_records_unavailable_and_never_dedupes_unverified(self):
        first = deb_bytes({"./usr/bin/tor": elf("one")})
        second = deb_bytes({"./usr/bin/tor": elf("two")})
        listed = [
            {"id": "arch/a.pkg.tar.zst", "distro": "arch", "source": "archive", "name": "tor", "version": "1",
             "filename": "a.deb", "url": "https://example.invalid/a", "expected": ("none", "")},
            {"id": "arch/b.pkg.tar.zst", "distro": "arch", "source": "archive", "name": "tor", "version": "2",
             "filename": "b.deb", "url": "https://example.invalid/b", "expected": ("none", "")},
            {"id": "fedora/gone.rpm", "distro": "fedora", "source": "koji", "name": "tor", "version": "0",
             "url": "https://example.invalid/gone", "expected": ("rpm-sigmd5", "e" * 32)},
        ]
        bodies = {"https://example.invalid/a": first, "https://example.invalid/b": second}
        seen = []

        def download(url, destination, headers=None):
            seen.append(url)
            if url not in bodies:
                raise HTTPError(url, 404, "Not Found", {}, None)
            Path(destination).write_bytes(bodies[url])
            return {name: hashlib.new(name, bodies[url]).hexdigest() for name in packages.DIGESTS}

        def discover(backfill=False, cache=None):
            self.assertTrue(backfill)
            cache["koji:1"] = []
            return iter(listed)
        with patch.object(packages, "discover_packages", side_effect=discover),                 patch.object(packages, "download", side_effect=download):
            self.assertTrue(packages.run_packages(self.data, "backfill"))
            self.assertTrue(packages.run_packages(self.data, "backfill"))
        self.assertEqual(seen, ["https://example.invalid/a", "https://example.invalid/b",
                                "https://example.invalid/gone"])
        state = json.loads((self.data / "packages/versions.json").read_text())
        self.assertEqual(state["packages"]["arch/b.pkg.tar.zst"]["files"][0]["sha256"], sha(elf("two")))
        self.assertEqual(state["packages"]["arch/a.pkg.tar.zst"]["verification"], "https")
        self.assertEqual(list(state["unavailable"]), ["fedora/gone.rpm"])
        status = json.loads((self.data / "packages/status.json").read_text())
        self.assertEqual((status["errors"], status["packages_unavailable"], status["https_only"]), ([], 1, 2))
        self.assertEqual(json.loads((self.data / "packages/archive-index.json").read_text()), {"koji:1": []})


class PackageRunTests(Base):
    def package(self, identity, digest, distro="debian"):
        return {"id": identity, "distro": distro, "source": "stable", "name": "tor", "version": "1",
                "url": f"https://example.invalid/{identity}", "expected": ("sha256", digest)}

    def test_update_dedupes_verifies_retries_and_limits(self):
        good = deb_bytes({"./usr/bin/tor": elf("tor")})
        listed = [self.package("debian/a.deb", sha(good)), self.package("debian/b.deb", sha(good)),
                  self.package("debian/bad.deb", sha(b"something else")), {"discovery_error": "ubuntu: 503"}]
        downloads = []

        def download(url, destination, headers=None):
            downloads.append(url)
            Path(destination).write_bytes(good)
            return {name: hashlib.new(name, good).hexdigest() for name in packages.DIGESTS}
        with patch.object(packages, "discover_packages", side_effect=lambda **_: iter(listed)), \
                patch.object(packages, "download", side_effect=download):
            self.assertFalse(packages.run_packages(self.data, "update"))
            # Same bytes under another name are reused; the mismatch is retried.
            self.assertEqual(len(downloads), 2)
            state = json.loads((self.data / "packages/versions.json").read_text())["packages"]
            self.assertEqual(set(state), {"debian/a.deb", "debian/b.deb"})
            self.assertEqual(state["debian/b.deb"]["same_as"], "debian/a.deb")
            self.assertEqual(state["debian/b.deb"]["files"], state["debian/a.deb"]["files"])
            status = json.loads((self.data / "packages/status.json").read_text())
            self.assertEqual(len(status["errors"]), 2)
            listed[2:] = [self.package("debian/c.deb", "0" * 64)]
            self.assertFalse(packages.run_packages(self.data, "update", limit=1))
            self.assertEqual(len(downloads), 3)
        rows, _ = v2.collect_rows(self.data)
        self.assertEqual(rows, [("elf", len(elf("tor")), sha(elf("tor")))])

    def test_cli_test_mode_and_all_platform_manifest(self):
        archive = self.root / "tor_1_amd64.deb"
        archive.write_bytes(deb_bytes({"./usr/bin/tor": elf("tor")}))
        result = subprocess.run([sys.executable, str(ROOT / "hasher.py"), "test", "--platform", "packages",
                                 "--archive", str(archive), "--version", "1", "--data-dir", str(self.data)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(v2.parse((self.data / v2.MANIFEST).read_bytes())["rows"],
                         [("elf", len(elf("tor")), sha(elf("tor")))])
        self.assertFalse((self.data / "manifest.rules").exists())


class WindowsCacheTests(Base):
    def test_identical_pe_files_are_parsed_once_and_outputs_unchanged(self):
        windows.AUTHENTICODE_CACHE.clear()
        self.addCleanup(windows.AUTHENTICODE_CACHE.clear)
        first, second = self.root / "a.exe", self.root / "b.dll.renamed"
        first.write_bytes(pe_bytes())
        second.write_bytes(pe_bytes())
        reference = windows.authenticode_sha256(first, "a.exe")
        with patch.object(windows, "authenticode_sha256", wraps=windows.authenticode_sha256) as parsed:
            records = [windows.hash_pe(first, "a.exe"), windows.hash_pe(second, "b")]
        self.assertEqual(parsed.call_count, 1)
        self.assertEqual({r["applocker_sha256"] for r in records}, {reference})
        self.assertEqual(records[0]["sha256"], sha(pe_bytes()))

    def test_cache_is_seeded_from_saved_state(self):
        windows.AUTHENTICODE_CACHE.clear()
        self.addCleanup(windows.AUTHENTICODE_CACHE.clear)
        record = {"path": "tor.exe", "collection": "Exe", "size": 1, "sha256": "1" * 64, "applocker_sha256": "2" * 64}
        self.windows_state([record])
        with patch.object(windows, "discover_artifacts", return_value=iter([])):
            windows.run_windows(self.data, "update")
        self.assertEqual(windows.AUTHENTICODE_CACHE, {"1" * 64: "2" * 64})


if __name__ == "__main__":
    unittest.main()
