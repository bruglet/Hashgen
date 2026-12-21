"""Offline tests for the Homebrew peer and for concurrent producers/publishers."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import homebrew_hasher as homebrew
import manifest_v2 as v2
from test_v2 import Base, keypair

ROOT = Path(__file__).resolve().parents[1]
ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 9


class FakeBrew:
    """Answers the brew commands homebrew_hasher runs; installs into a fake prefix."""

    def __init__(self, prefix, formulae):
        self.prefix, self.formulae, self.installs, self.fail = prefix, formulae, [], set()

    def binary(self, name, version):
        return ELF + f"{name} {version} relocated".encode()

    def __call__(self, *arguments, timeout=None):
        if arguments[0] == "update":
            return ""
        if arguments == ("--prefix",):
            return f"{self.prefix}\n"
        if arguments == ("--version",):
            return "Homebrew 7.0.21\n"
        name = arguments[-1]
        if arguments[0] == "--cellar":
            return f"{self.prefix}/Cellar/{name}\n"
        if name not in self.formulae:
            raise homebrew.BrewError(f'Error: No available formula with the name "{name}".')
        version, bottle = self.formulae[name]
        if arguments[0] == "info":
            files = {"x86_64_linux": {"sha256": bottle, "url": f"https://ghcr.io/{name}"}} if bottle else {}
            return json.dumps({"formulae": [{"name": name, "versions": {"stable": version}, "revision": 0,
                                             "bottle": {"stable": {"files": files}}}]})
        if arguments[0] == "install":
            if name in self.fail:
                raise homebrew.BrewError("Error: download failed")
            self.installs.append(name)
            keg = self.prefix / "Cellar" / name / version
            (keg / "bin").mkdir(parents=True, exist_ok=True)
            (keg / "bin" / name).write_bytes(self.binary(name, version))
            (keg / "bin" / "wrapper").write_text("#!/bin/sh\n")
            link = keg / "bin" / "alias"
            if not link.is_symlink():
                link.symlink_to(name)
            return ""
        raise AssertionError(arguments)


class HomebrewPeerTests(Base):
    def setUp(self):
        super().setUp()
        self.prefix = self.root / "linuxbrew"
        self.brew = FakeBrew(self.prefix, {"tor": ("0.4.9.18", "a" * 64), "snowflake": ("2.15", None)})
        patcher = patch.object(homebrew, "brew", self.brew)
        patcher.start()
        self.addCleanup(patcher.stop)

    def state(self):
        return json.loads((self.data / "homebrew/versions.json").read_text())["packages"]

    def test_installed_files_are_recorded_rolling_forward(self):
        self.assertTrue(homebrew.run(self.data, ("tor", "lyrebird", "snowflake")))
        tor_v1 = "homebrew/tor/0.4.9.18/" + "a" * 64
        self.assertEqual(list(self.state()), [tor_v1])
        installed = self.brew.binary("tor", "0.4.9.18")
        self.assertEqual(self.state()[tor_v1]["files"], [
            {"path": "Cellar/tor/0.4.9.18/bin/tor", "size": len(installed), "sha256": hashlib.sha256(installed).hexdigest()}])
        status = json.loads((self.data / "homebrew/status.json").read_text())
        self.assertEqual((status["not_found"], status["no_bottle"], status["errors"]), (["lyrebird"], ["snowflake"], []))
        # Same version again: nothing installed.
        self.assertTrue(homebrew.run(self.data, ("tor",)))
        self.assertEqual(self.brew.installs, ["tor"])
        # A new version is added; the old one is kept.
        self.brew.formulae["tor"] = ("0.4.9.19", "b" * 64)
        self.assertTrue(homebrew.run(self.data, ("tor",)))
        self.assertEqual(set(self.state()), {tor_v1, "homebrew/tor/0.4.9.19/" + "b" * 64})
        rows, _ = v2.collect_rows(self.data)
        self.assertEqual({row[2] for row in rows}, {hashlib.sha256(self.brew.binary("tor", v)).hexdigest()
                                                    for v in ("0.4.9.18", "0.4.9.19")})

    def test_failed_install_is_retried_and_not_recorded(self):
        self.brew.fail.add("tor")
        self.assertFalse(homebrew.run(self.data, ("tor",)))
        self.assertFalse((self.data / "homebrew/versions.json").exists())
        self.brew.fail.clear()
        self.assertTrue(homebrew.run(self.data, ("tor",)))
        self.assertEqual(len(self.state()), 1)

    def test_brew_runs_as_linuxbrew_when_root(self):
        patch.stopall()
        with patch.object(homebrew.os, "geteuid", return_value=0), \
                patch.object(homebrew.subprocess, "run") as run:
            run.return_value.returncode, run.return_value.stdout = 0, "ok"
            self.assertEqual(homebrew.brew("--prefix"), "ok")
        command = run.call_args.args[0]
        self.assertEqual(command[:4], ["runuser", "-u", "linuxbrew", "--"])
        self.assertIn("HOMEBREW_NO_AUTO_UPDATE=1", command)
        self.assertEqual(command[-1], "--prefix")


class ConcurrencyTests(Base):
    def setUp(self):
        super().setUp()
        (self.data / "packages").mkdir()
        record = {"id": "p", "distro": "arch", "index_digest": "x",
                  "files": [{"path": "usr/bin/tor", "size": 9, "sha256": "7" * 64}]}
        (self.data / "packages/versions.json").write_text(
            json.dumps({"schema_version": 1, "packages": {"p": record}}))

    def test_concurrent_publishers_get_distinct_increasing_sequences(self):
        private, public = keypair(self.root)
        script = ("import sys, manifest_v2 as v; from pathlib import Path; "
                  "print(v.publish(Path(sys.argv[1]))[0])")
        environment = {**os.environ, v2.KEY_ENV: str(private), "PYTHONPATH": str(ROOT)}
        workers = [subprocess.Popen([sys.executable, "-c", script, str(self.data)], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, text=True, env=environment) for _ in range(8)]
        sequences = [int(worker.communicate(timeout=120)[0]) for worker in workers]
        self.assertEqual(len(set(sequences)), 8)
        body = (self.data / v2.MANIFEST).read_bytes()
        manifest = v2.verify(body, (self.data / v2.SIGNATURE).read_bytes(), v2.load_public_key(public.read_text()))
        self.assertEqual(manifest["sequence"], max(sequences))

    def test_publisher_waits_for_lock_and_times_out(self):
        with v2.file_lock(self.data / v2.LOCK, timeout=0):
            with self.assertRaises(v2.LockBusy):
                v2.publish(self.data, lock_timeout=0.2)
        self.assertFalse((self.data / v2.MANIFEST).exists())
        v2.publish(self.data, lock_timeout=0.2)
        self.assertTrue((self.data / v2.MANIFEST).exists())

    def test_second_producer_exits_tempfail(self):
        with v2.file_lock(self.data / ".hashgen.lock", timeout=0):
            result = subprocess.run([sys.executable, str(ROOT / "hasher.py"), "update", "--data-dir", str(self.data)],
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 75, result.stderr)
            with patch.object(sys, "argv", ["homebrew_hasher.py", "--data-dir", str(self.data)]):
                (self.data / "homebrew").mkdir()
                with v2.file_lock(self.data / "homebrew/.lock", timeout=0), self.assertRaises(SystemExit) as exit_:
                    homebrew.main()
            self.assertEqual(exit_.exception.code, 75)

    def test_publish_v2_cli_merges_homebrew_state(self):
        (self.data / "homebrew").mkdir()
        record = {"id": "h", "distro": "homebrew", "index_digest": "y",
                  "files": [{"path": "Cellar/tor/1/bin/tor", "size": 5, "sha256": "8" * 64}]}
        (self.data / "homebrew/versions.json").write_text(json.dumps({"schema_version": 1, "packages": {"h": record}}))
        private, public = keypair(self.root)
        result = subprocess.run([sys.executable, str(ROOT / "hasher.py"), "publish-v2", "--data-dir", str(self.data)],
                                capture_output=True, text=True, timeout=60, env={**os.environ, v2.KEY_ENV: str(private)})
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = v2.verify((self.data / v2.MANIFEST).read_bytes(), (self.data / v2.SIGNATURE).read_bytes(),
                             v2.load_public_key(public.read_text()))
        self.assertEqual(manifest["rows"], [("elf", 5, "8" * 64), ("elf", 9, "7" * 64)])


if __name__ == "__main__":
    unittest.main()
