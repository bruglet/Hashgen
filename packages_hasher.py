"""Standalone tor / arti / pluggable-transport packages from Linux distributions.

Closes the container (Distrobox, Toolbox, Podman) loophole: hashes the ELF
files in the x86_64 binary packages that distributions publish, so the kernel
blocks those exact files on the host. Files are read straight out of the package
archives; nothing is extracted to disk or run. (Homebrew rewrites binaries when
it installs them, so it has its own peer container: see homebrew_hasher.py.)

`update` reads the current repository indexes (CURRENT_GROUPS) and adds packages
that are new since the last run. `backfill` also reads the distributions' history
archives (ARCHIVE_GROUPS). Processed packages are never forgotten. A version that
an archive lists but no longer serves (HTTP 404/410) is recorded as unavailable
and skipped from then on.

Each download is checked against the digest that the index or archive lists,
fetched over HTTPS. Repository index signatures are not checked (by decision).
The Arch Linux Archive lists no digests: those packages rely on HTTPS alone and
are recorded with "verification": "https".
"""

import base64
import bz2
import gzip
import hashlib
import io
import json
import logging
import lzma
import re
import struct
import tarfile
import tempfile
import time
import xml.etree.ElementTree as ET
import xmlrpc.client
import zlib
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, unquote
from urllib.request import Request, urlopen

from hasher import ELF_MAGIC, USER_AGENT, DirListingParser

try:
    from compression import zstd
except ImportError:  # Python < 3.14
    zstd = None

log = logging.getLogger("tor-hasher.packages")
SCHEMA_VERSION = 1

# Binary package names per distribution. Only Tor clients and client-side
# pluggable transports: not torsocks, proxies, servers or data packages.
CLIENTS = {"tor", "arti", "obfs4proxy", "lyrebird", "snowflake-client", "webtunnel"}
NAMES = {
    "debian": CLIENTS,
    "ubuntu": CLIENTS,
    "torproject": CLIENTS,
    "fedora": CLIENTS | {"obfs4"},           # Fedora ships obfs4proxy in "obfs4"
    "arch": CLIENTS,
    "alpine": CLIENTS | {"snowflake"},       # Alpine <= 3.22 had no -client split
}

# Releases to track. Each is found from its repository's listing or aliases,
# so new releases are picked up without a code change.
DEBIAN = "https://deb.debian.org/debian"
DEBIAN_SUITES = ("oldoldstable", "oldstable", "oldstable-backports", "stable", "stable-backports",
                 "testing", "unstable")
UBUNTU = "https://archive.ubuntu.com/ubuntu"
UBUNTU_RELEASES = "https://changelogs.ubuntu.com/meta-release"   # 18.04 on, while on the archive
APT_ALIASES = {"stable", "oldstable", "testing", "unstable", "proposed-updates"}
TORPROJECT = "https://deb.torproject.org/torproject.org"
FEDORA = "https://dl.fedoraproject.org/pub/fedora/linux"
FEDORA_RELEASES = 2                          # newest N releases, plus rawhide
ARCH = "https://geo.mirror.pkgbuild.com"
ARCH_REPOS = ("core", "extra")
ALPINE = "https://dl-cdn.alpinelinux.org/alpine"
ALPINE_BRANCHES = 4                          # newest N v3.x branches, plus edge

# History archives, for `backfill`.
SNAPSHOT = "https://snapshot.debian.org"     # every Debian upload, by SHA-1
SNAPSHOT_DELAY = 0.5                         # seconds between API calls, as snapshot asks
OLD_UBUNTU = "https://old-releases.ubuntu.com/ubuntu"
KOJI_HUB = "https://koji.fedoraproject.org/kojihub"
KOJI_FILES = "https://kojipkgs.fedoraproject.org"
KOJI_PACKAGES = ("tor", "obfs4")             # Koji (source) package names
ARCH_ARCHIVE = "https://archive.archlinux.org/packages"
UNAVAILABLE = (404, 410)
DIGESTS = ("sha256", "sha512", "sha1", "md5")


class PackageError(Exception):
    """A failed operation that must not be recorded as complete."""


def now():
    return datetime.now(timezone.utc).isoformat()


def fetch(url, headers=None):
    request = Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urlopen(request, timeout=120) as response:
        return response.read()


def listing(url):
    parser = DirListingParser()
    parser.feed(fetch(url).decode("utf-8", errors="replace"))
    return parser.links


def fetch_optional(url):
    """Like fetch, but None if the URL does not exist."""
    try:
        return fetch(url)
    except HTTPError as exc:
        if exc.code in UNAVAILABLE:
            return None
        raise


def download(url, destination, headers=None):
    """Download to `destination`; return {algorithm: hex digest}, computed while writing."""
    digests = {name: hashlib.new(name) for name in DIGESTS}
    request = Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urlopen(request, timeout=300) as response, open(destination, "wb") as output:
        while chunk := response.read(1024 * 1024):
            for digest in digests.values():
                digest.update(chunk)
            output.write(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}


# ---------------------------------------------------------------------------
# Streams and archives
# ---------------------------------------------------------------------------
def read_exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise PackageError("Archive is truncated")
    return data


class Window(io.RawIOBase):
    """Read-only view of `size` bytes of a stream."""

    def __init__(self, stream, size):
        self.stream, self.left = stream, size

    def readable(self):
        return True

    def readinto(self, buffer):
        data = self.stream.read(min(len(buffer), self.left))
        self.left -= len(data)
        buffer[:len(data)] = data
        return len(data)


def decompressed(stream):
    """Wrap a stream in the decompressor its magic bytes name."""
    stream = io.BufferedReader(stream) if not hasattr(stream, "peek") else stream
    magic = stream.peek(6)[:6]
    if magic.startswith(b"\x1f\x8b"):
        return gzip.GzipFile(fileobj=stream)
    if magic.startswith(b"\xfd7zXZ\x00"):
        return lzma.LZMAFile(stream)
    if magic.startswith(b"BZh"):
        return bz2.BZ2File(stream)
    if magic.startswith(b"\x28\xb5\x2f\xfd"):
        if zstd is None:
            raise PackageError("Python 3.14+ is required for zstd packages")
        return zstd.ZstdFile(stream)
    return stream


def hash_member(name, size, stream):
    """Return a file record if the member is an ELF file, else None."""
    head = stream.read(4)
    if head != ELF_MAGIC:
        return None
    digest = hashlib.sha256(head)
    remaining = size - len(head)
    while remaining > 0:
        chunk = stream.read(min(remaining, 1024 * 1024))
        if not chunk:
            raise PackageError(f"Archive member is truncated: {name}")
        digest.update(chunk)
        remaining -= len(chunk)
    path = re.sub(r"^(\./)+", "", name).lstrip("/")
    return {"path": path, "size": size, "sha256": digest.hexdigest()}


def tar_elves(stream):
    with tarfile.open(fileobj=decompressed(stream), mode="r|") as archive:
        for member in archive:
            # Hard links repeat a regular file's content; symlinks have none.
            if member.isreg():
                record = hash_member(member.name, member.size, archive.extractfile(member))
                if record:
                    yield record


def deb_elves(stream):
    if read_exact(stream, 8) != b"!<arch>\n":
        raise PackageError("Not a Debian package")
    while header := stream.read(60):
        if len(header) != 60 or header[58:60] != b"`\n":
            raise PackageError("Corrupt Debian package")
        name = header[:16].decode().strip().rstrip("/")
        size = int(header[48:58])
        if name.startswith("data.tar"):
            yield from tar_elves(Window(stream, size))
            return
        read_exact(stream, size + size % 2)
    raise PackageError("Debian package has no data.tar member")


def rpm_elves(stream):
    """Read the cpio payload after the lead, signature header and header."""
    if read_exact(stream, 96)[:4] != b"\xed\xab\xee\xdb":
        raise PackageError("Not an RPM package")
    for padded in (True, False):
        header = read_exact(stream, 16)
        if header[:4] != b"\x8e\xad\xe8\x01":
            raise PackageError("Corrupt RPM header")
        count, store = struct.unpack(">II", header[8:16])
        length = 16 * count + store
        read_exact(stream, length + ((-length) % 8 if padded else 0))
    payload = decompressed(stream)
    while True:
        header = read_exact(payload, 110)
        if header[:6] not in (b"070701", b"070702"):
            raise PackageError("Unsupported RPM payload (expected cpio newc)")
        fields = [int(header[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        mode, size, name_size = fields[1], fields[6], fields[11]
        name = read_exact(payload, name_size)[:-1].decode()
        read_exact(payload, (-(110 + name_size)) % 4)
        if name == "TRAILER!!!":
            return
        member = Window(payload, size)
        if mode & 0o170000 == 0o100000 and size:
            record = hash_member(name, size, member)
            if record:
                yield record
        while member.read(1024 * 1024):
            pass
        read_exact(payload, (-size) % 4)


def rpm_sigmd5(path):
    """MD5 of an RPM's header and payload: what Koji lists as `payloadhash`.

    Signing only changes the signature header before it, so this is the same
    for the signed copy in a repository and the unsigned copy in Koji.
    """
    with open(path, "rb") as stream:
        if read_exact(stream, 96)[:4] != b"\xed\xab\xee\xdb":
            raise PackageError("Not an RPM package")
        header = read_exact(stream, 16)
        count, store = struct.unpack(">II", header[8:16])
        length = 16 * count + store
        read_exact(stream, length + (-length) % 8)
        digest = hashlib.md5()
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def apk_control_digest(path):
    """Alpine's index checksum: 'Q1' + base64(SHA-1 of the control gzip stream)."""
    data = Path(path).read_bytes()
    start = 0
    for _ in range(2):                       # signature stream, then control stream
        decoder = zlib.decompressobj(31)
        decoder.decompress(data[start:])
        if not decoder.eof:
            raise PackageError("Alpine package is truncated")
        end = len(data) - len(decoder.unused_data)
        control, start = data[start:end], end
    return "Q1" + base64.b64encode(hashlib.sha1(control).digest()).decode()


FORMATS = {"deb": deb_elves, "rpm": rpm_elves, "tar": tar_elves}


def package_format(filename):
    lower = filename.lower()
    if lower.endswith(".deb"):
        return "deb"
    if lower.endswith(".rpm"):
        return "rpm"
    return "tar"                             # .pkg.tar.*, .apk, Homebrew bottles


def elf_files(path, fmt):
    try:
        with open(path, "rb") as stream:
            files = list(FORMATS[fmt](stream))
    except (EOFError, OSError, ValueError, lzma.LZMAError, zlib.error, tarfile.TarError, struct.error) as exc:
        raise PackageError(f"Corrupt {fmt} package: {exc}") from exc
    return sorted(files, key=lambda f: f["path"])


# ---------------------------------------------------------------------------
# Repository indexes
# ---------------------------------------------------------------------------
def deb_records(text):
    for block in text.split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if line and not line[0].isspace() and ":" in line:
                key, _, value = line.partition(":")
                fields[key] = value.strip()
        if fields:
            yield fields


def apt_packages(distro, base, suite, component, missing_ok=False):
    """Packages of interest in one apt suite; filenames are shared across suites."""
    index = None
    for suffix, opener in ((".xz", lzma.decompress), (".gz", gzip.decompress), (".bz2", bz2.decompress),
                           ("", bytes)):
        try:
            index = opener(fetch(f"{base}/dists/{suite}/{component}/binary-amd64/Packages{suffix}"))
            break
        except OSError as exc:              # HTTPError is an OSError
            error = exc
    if index is None:
        if missing_ok and getattr(error, "code", None) == 404:
            return                           # release moved off the archive
        raise PackageError(f"{distro} {suite}: {error}")
    for fields in deb_records(index.decode("utf-8", errors="replace")):
        if fields.get("Package") in NAMES[distro] and fields.get("Architecture") in ("amd64", "all"):
            # Ubuntu 26.10 and later list only SHA512; very old releases only SHA1/MD5.
            kind, field = next((k, f) for k, f in (("sha256", "SHA256"), ("sha512", "SHA512"),
                                                   ("sha1", "SHA1"), ("md5", "MD5sum")) if f in fields)
            yield {"id": f"{distro}/{fields['Filename']}", "distro": distro, "source": suite,
                   "name": fields["Package"], "version": fields["Version"],
                   "url": f"{base}/{fields['Filename']}", "expected": (kind, fields[field])}


def debian_sources():
    for suite in DEBIAN_SUITES:
        yield f"debian {suite}", lambda s=suite: apt_packages("debian", DEBIAN, s, "main")


def ubuntu_sources():
    releases = [f["Dist"] for f in deb_records(fetch(UBUNTU_RELEASES).decode())
                if tuple(map(int, f["Version"].split()[0].split(".")[:2])) >= (18, 4)]
    for suite in [s for r in releases for s in (r, f"{r}-updates")] + ["devel"]:
        yield f"ubuntu {suite}", lambda s=suite: apt_packages("ubuntu", UBUNTU, s, "universe", missing_ok=True)


def torproject_sources():
    """Tor Project's own apt repository: each release codename and its tor-experimental suite."""
    names = listing(f"{TORPROJECT}/dists/")
    releases = sorted(n for n in names if re.fullmatch(r"[a-z]+", n) and n not in APT_ALIASES)
    for suite in [s for r in releases for s in (r, f"tor-experimental-{r}") if s in names]:
        yield f"torproject {suite}", lambda s=suite: apt_packages("torproject", TORPROJECT, s, "main")


def fedora_packages(repo):
    base = f"{FEDORA}/{repo}"
    repomd = ET.fromstring(fetch(f"{base}/repodata/repomd.xml"))
    ns = {"r": "http://linux.duke.edu/metadata/repo"}
    primary = repomd.find("r:data[@type='primary']", ns)
    location = primary.find("r:location", ns).get("href")
    expected = primary.find("r:checksum", ns)
    data = fetch(f"{base}/{location}")
    if expected.get("type") != "sha256" or hashlib.sha256(data).hexdigest() != expected.text:
        raise PackageError(f"fedora {repo}: primary metadata does not match repomd.xml")
    common = "{http://linux.duke.edu/metadata/common}"
    for _event, element in ET.iterparse(decompressed(io.BytesIO(data))):
        if element.tag != common + "package":
            continue
        name = element.findtext(common + "name")
        arch = element.findtext(common + "arch")
        checksum = element.find(common + "checksum")
        if name in NAMES["fedora"] and arch in ("x86_64", "noarch") and checksum.get("type") == "sha256":
            href = element.find(common + "location").get("href")
            version = element.find(common + "version")
            yield {"id": f"fedora/{href.rsplit('/', 1)[-1]}", "distro": "fedora", "source": repo,
                   "name": name, "version": f"{version.get('ver')}-{version.get('rel')}",
                   "url": f"{base}/{href}", "expected": ("sha256", checksum.text)}
        element.clear()


def fedora_sources():
    releases = sorted((int(n) for n in listing(f"{FEDORA}/releases/") if n.isdigit()), reverse=True)
    repos = []
    for release in releases[:FEDORA_RELEASES]:
        repos += [f"releases/{release}/Everything/x86_64/os", f"updates/{release}/Everything/x86_64"]
    repos.append("development/rawhide/Everything/x86_64/os")
    for repo in repos:
        yield f"fedora {repo}", lambda r=repo: fedora_packages(r)


def arch_packages(repo):
    base = f"{ARCH}/{repo}/os/x86_64"
    with tarfile.open(fileobj=io.BytesIO(fetch(f"{base}/{repo}.db")), mode="r:*") as database:
        for member in database:
            if not member.name.endswith("/desc"):
                continue
            fields, key = {}, None
            for line in database.extractfile(member).read().decode().splitlines():
                if line.startswith("%") and line.endswith("%"):
                    key = line.strip("%")
                elif line and key and key not in fields:
                    fields[key] = line
            if fields.get("NAME") in NAMES["arch"] and fields.get("ARCH") in ("x86_64", "any"):
                yield {"id": f"arch/{fields['FILENAME']}", "distro": "arch", "source": repo,
                       "name": fields["NAME"], "version": fields["VERSION"],
                       "url": f"{base}/{fields['FILENAME']}", "expected": ("sha256", fields["SHA256SUM"])}


def alpine_packages(branch, repo, missing_ok=False):
    base = f"{ALPINE}/{branch}/{repo}/x86_64"
    data = fetch_optional(f"{base}/APKINDEX.tar.gz") if missing_ok else fetch(f"{base}/APKINDEX.tar.gz")
    if data is None:
        return                               # this branch never had this repository
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as index:
        text = index.extractfile("APKINDEX").read().decode()
    for block in text.split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if len(line) > 2 and line[1] == ":")
        if fields.get("P") in NAMES["alpine"] and fields.get("A") in ("x86_64", "noarch"):
            filename = f"{fields['P']}-{fields['V']}.apk"
            yield {"id": f"alpine/{branch}/{repo}/{filename}", "distro": "alpine", "source": f"{branch}/{repo}",
                   "name": fields["P"], "version": fields["V"], "url": f"{base}/{filename}",
                   "expected": ("apk-control", fields["C"])}


def alpine_sources():
    branches = [n for n in listing(f"{ALPINE}/") if re.fullmatch(r"v3\.\d+", n)]
    branches = sorted(branches, key=lambda b: int(b.split(".")[1]), reverse=True)[:ALPINE_BRANCHES]
    for branch in branches + ["edge"]:
        for repo in ("main", "community") + (("testing",) if branch == "edge" else ()):
            yield f"alpine {branch}/{repo}", lambda b=branch, r=repo: alpine_packages(b, r)


def arch_sources():
    for repo in ARCH_REPOS:
        yield f"arch {repo}", lambda r=repo: arch_packages(r)


# ---------------------------------------------------------------------------
# History archives (backfill). Lookups that never change (one Debian version's
# files, one Koji build's RPMs) are kept in `cache`, saved between runs.
# ---------------------------------------------------------------------------
def snapshot_packages(name, cache):
    data = fetch_optional(f"{SNAPSHOT}/mr/binary/{quote(name)}/")
    if data is None:
        return                               # never in Debian
    for entry in json.loads(data)["result"]:
        key = f"snapshot:{name}/{entry['binary_version']}"
        if key not in cache:
            time.sleep(SNAPSHOT_DELAY)
            info = json.loads(fetch(f"{SNAPSHOT}/mr/binary/{quote(name)}/{quote(entry['binary_version'])}"
                                    "/binfiles?fileinfo=1"))
            found = []
            for binary in info["result"]:
                if binary["architecture"] not in ("amd64", "all"):
                    continue
                locations = [f for f in info["fileinfo"].get(binary["hash"], [])
                             if f["archive_name"] in ("debian", "debian-security", "debian-backports")]
                if locations:
                    location = locations[0]
                    found.append({"id": f"debian/{location['path'].strip('/')}/{location['name']}",
                                  "distro": "debian", "source": f"snapshot/{location['archive_name']}",
                                  "name": name, "version": entry["binary_version"],
                                  "filename": location["name"], "url": f"{SNAPSHOT}/file/{binary['hash']}",
                                  "expected": ("sha1", binary["hash"])})
            cache[key] = found
        yield from cache[key]


def snapshot_sources(cache):
    for name in sorted(NAMES["debian"]):
        yield f"snapshot.debian.org {name}", lambda n=name: snapshot_packages(n, cache)


def ubuntu_archive_sources(cache):
    """Every Ubuntu release that has moved to old-releases.ubuntu.com."""
    for record in deb_records(fetch(UBUNTU_RELEASES).decode()):
        for suite in (record["Dist"], f"{record['Dist']}-updates"):
            yield f"old-releases.ubuntu.com {suite}", lambda s=suite: apt_packages(
                "ubuntu", OLD_UBUNTU, s, "universe", missing_ok=True)


class KojiTransport(xmlrpc.client.SafeTransport):
    user_agent = USER_AGENT

    def make_connection(self, host):
        connection = super().make_connection(host)
        connection.timeout = 120
        return connection


def koji_call(hub, method, **arguments):
    # Koji takes keyword arguments as a trailing dict marked "__starstar".
    return getattr(hub, method)({**arguments, "__starstar": True})


def koji_packages(package, cache):
    hub = xmlrpc.client.ServerProxy(KOJI_HUB, transport=KojiTransport(), allow_none=True)
    package_id = hub.getPackageID(package)
    if package_id is None:
        return
    for build in koji_call(hub, "listBuilds", packageID=package_id, state=1):
        key = f"koji:{build['build_id']}"
        if key not in cache:
            volume = build.get("volume_name") or "DEFAULT"
            root = KOJI_FILES if volume == "DEFAULT" else f"{KOJI_FILES}/vol/{volume}"
            found = []
            for rpm in koji_call(hub, "listRPMs", buildID=build["build_id"], arches=["x86_64", "noarch"]):
                if rpm["name"] not in NAMES["fedora"]:
                    continue
                filename = f"{rpm['name']}-{rpm['version']}-{rpm['release']}.{rpm['arch']}.rpm"
                found.append({"id": f"fedora/{filename}", "distro": "fedora", "source": "koji",
                              "name": rpm["name"], "version": f"{rpm['version']}-{rpm['release']}",
                              "filename": filename,
                              "url": f"{root}/packages/{build['package_name']}/{build['version']}/"
                                     f"{build['release']}/{rpm['arch']}/{filename}",
                              "expected": ("rpm-sigmd5", rpm["payloadhash"])})
            cache[key] = found
        yield from cache[key]


def koji_sources(cache):
    for package in KOJI_PACKAGES:
        yield f"koji {package}", lambda p=package: koji_packages(p, cache)


def arch_archive_packages(name):
    names = None
    data = fetch_optional(f"{ARCH_ARCHIVE}/{name[0]}/{name}/")
    if data is not None:
        parser = DirListingParser()
        parser.feed(data.decode("utf-8", errors="replace"))
        names = parser.links
    pattern = re.compile(re.escape(name) + r"-(.+-[^-]+)-(?:x86_64|any)\.pkg\.tar\.(?:xz|zst|gz)")
    for link in names or []:
        filename = unquote(link)
        match = pattern.fullmatch(filename)
        if match:
            yield {"id": f"arch/{filename}", "distro": "arch", "source": "archive.archlinux.org", "name": name,
                   "version": match.group(1), "filename": filename,
                   "url": f"{ARCH_ARCHIVE}/{name[0]}/{name}/{link}", "expected": ("none", "")}


def arch_archive_sources(cache):
    for name in sorted(NAMES["arch"]):
        yield f"archive.archlinux.org {name}", lambda n=name: arch_archive_packages(n)


def alpine_archive_sources(cache):
    """Every v3.x branch, including end-of-life ones."""
    for branch in [n for n in listing(f"{ALPINE}/") if re.fullmatch(r"v3\.\d+", n)]:
        for repo in ("main", "community", "testing"):
            yield f"alpine {branch}/{repo}", lambda b=branch, r=repo: alpine_packages(b, r, missing_ok=True)


CURRENT_GROUPS = (debian_sources, ubuntu_sources, torproject_sources, fedora_sources, arch_sources, alpine_sources)
ARCHIVE_GROUPS = (snapshot_sources, ubuntu_archive_sources, koji_sources, arch_archive_sources,
                  alpine_archive_sources)


def discover_packages(backfill=False, cache=None):
    """Yield package dicts, or {"discovery_error": ...} for a source that failed."""
    cache = {} if cache is None else cache
    groups = [(group, ()) for group in CURRENT_GROUPS]
    if backfill:
        groups += [(group, (cache,)) for group in ARCHIVE_GROUPS]
    for group, arguments in groups:
        try:
            sources = list(group(*arguments))
        except Exception as exc:
            yield {"discovery_error": f"{group.__name__}: {exc}"}
            continue
        for label, packages in sources:
            try:
                found = list(packages())
            except Exception as exc:
                yield {"discovery_error": f"{label}: {exc}"}
                continue
            yield from found


# ---------------------------------------------------------------------------
# Processing and state
# ---------------------------------------------------------------------------
def verify_download(package, path, digests):
    kind, expected = package["expected"]
    if kind == "none":
        return                               # HTTPS only (Arch Linux Archive)
    if kind == "apk-control":
        actual = apk_control_digest(path)    # base64: case matters
    elif kind == "rpm-sigmd5":
        actual, expected = rpm_sigmd5(path), expected.lower()
    else:
        actual, expected = digests[kind], expected.lower()
    if not expected or actual != expected:
        raise PackageError(f"Download does not match the repository index ({kind}): {package['id']}")


def record(package, files, package_sha256):
    entry = {k: package[k] for k in ("id", "distro", "source", "name", "version", "url")}
    entry.update(processed_at=now(), package_sha256=package_sha256, index_digest=package["expected"][1],
                 verification="https" if package["expected"][0] == "none" else package["expected"][0],
                 files=[{k: f[k] for k in ("path", "size", "sha256")} for f in files])
    return entry


class Unavailable(PackageError):
    """The archive lists the package but no longer serves it."""


def process_package(package, local_archive=None):
    with tempfile.TemporaryDirectory(prefix="tor-package-") as temporary:
        path = local_archive or Path(temporary) / "package"
        if local_archive is None:
            try:
                digests = download(package["url"], path, package.get("headers"))
            except HTTPError as exc:
                if exc.code in UNAVAILABLE:
                    raise Unavailable(f"HTTP {exc.code}") from exc
                raise
            verify_download(package, path, digests)
            digest = digests["sha256"]
        else:
            from hasher import sha256_file
            digest = sha256_file(path)
        fmt = package_format(package.get("filename") or package["url"].rsplit("/", 1)[-1])
        return record(package, elf_files(path, fmt), digest)


def validate_state(state):
    if state.get("schema_version") != SCHEMA_VERSION or not isinstance(state.get("packages"), dict):
        raise PackageError("Unsupported package state schema")
    for identity, package in state["packages"].items():
        if package.get("id") != identity or not isinstance(package.get("files"), list):
            raise PackageError(f"Invalid package record: {identity}")
        for f in package["files"]:
            if (not isinstance(f.get("path"), str) or not isinstance(f.get("size"), int) or f["size"] < 1
                    or not re.fullmatch(r"[0-9a-f]{64}", f.get("sha256", ""))):
                raise PackageError(f"Invalid package file record: {identity}")
    if not isinstance(state.get("unavailable", {}), dict):
        raise PackageError("Invalid unavailable package records")


def run_packages(data_dir, command, limit=None, archive=None, version=None, save_every=10.0):
    """Process new packages. `backfill` also reads history archives.

    State is saved at least every `save_every` seconds and at the end, so a
    crash loses little work without rewriting the state for each package.
    """
    from windows_hasher import atomic_write, json_text
    directory = data_dir / "packages"
    directory.mkdir(parents=True, exist_ok=True)
    state_path, cache_path = directory / "versions.json", directory / "archive-index.json"
    errors, attempted, reused, unavailable, limit_reached = [], 0, 0, 0, False
    try:
        state = (json.loads(state_path.read_text()) if state_path.exists()
                 else {"schema_version": SCHEMA_VERSION, "packages": {}})
        validate_state(state)
        state.setdefault("unavailable", {})
        cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
        if command == "test":
            if archive is None or not archive.is_file():
                raise PackageError(f"Local archive not found: {archive}")
            archive = archive.resolve()
            packages = [{"id": f"local/{version}/{archive.name}", "distro": "local", "source": "local",
                         "name": archive.name, "version": version, "url": None, "filename": archive.name,
                         "expected": ("none", "")}]
        else:
            packages = discover_packages(backfill=command == "backfill", cache=cache)
        # The same bytes published under another name or release are not hashed twice.
        by_digest = {(p["distro"], p["index_digest"]): p for p in state["packages"].values() if p["index_digest"]}
        saved, dirty = time.monotonic(), False

        def save(final=False):
            nonlocal saved, dirty
            if dirty and (final or time.monotonic() - saved >= save_every):
                validate_state(state)
                atomic_write(state_path, json_text(state))
                saved, dirty = time.monotonic(), False

        for package in packages:
            if "discovery_error" in package:
                errors.append(package["discovery_error"])
                log.error("Package discovery failed: %s", package["discovery_error"])
                continue
            identity = package["id"]
            if command != "test" and (identity in state["packages"] or identity in state["unavailable"]):
                continue
            kind, digest = package["expected"]
            twin = by_digest.get((package["distro"], digest)) if kind != "none" and digest else None
            if twin and command != "test":
                entry = {**twin, **{k: package[k] for k in ("id", "source", "name", "version", "url")},
                         "processed_at": now(), "same_as": twin["id"]}
                reused += 1
            else:
                if limit is not None and attempted >= limit:
                    limit_reached = True
                    break
                attempted += 1
                try:
                    entry = process_package(package, archive)
                except Unavailable as exc:
                    # Gone from the archive; this will not change, so it is not an error.
                    state["unavailable"][identity] = {"url": package["url"], "reason": str(exc), "at": now()}
                    unavailable += 1
                    dirty = True
                    log.warning("Package unavailable, skipped from now on: %s (%s)", identity, exc)
                    save()
                    continue
                except Exception as exc:
                    errors.append(f"{identity}: {exc}")
                    log.error("Package failed: %s", errors[-1])
                    continue
            state["packages"][identity] = entry
            dirty = True
            if entry["index_digest"]:
                by_digest.setdefault((entry["distro"], entry["index_digest"]), entry)
            log.info("Processed package %s: %d ELF file(s)%s", identity, len(entry["files"]),
                     " (same bytes as " + entry["same_as"] + ")" if entry.get("same_as") else "")
            save()
        save(final=True)
        if command == "backfill":
            atomic_write(cache_path, json_text(cache))
        status = {"schema_version": SCHEMA_VERSION, "generated_at": now(), "command": command,
                  "packages_completed": len(state["packages"]), "packages_attempted": attempted,
                  "packages_reused": reused, "packages_unavailable": len(state["unavailable"]),
                  "newly_unavailable": unavailable, "limit_reached": limit_reached, "errors": errors,
                  "https_only": sum(p.get("verification") == "https" for p in state["packages"].values())}
        atomic_write(directory / "status.json", json_text(status))
    except Exception as exc:
        log.error("Package processing failed: %s", exc)
        return False
    return not errors
