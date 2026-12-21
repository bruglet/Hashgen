#!/usr/bin/env python3
"""Homebrew peer: install Tor formulae with `brew` and hash the installed ELF files.

Homebrew rewrites each dynamically linked ELF file (interpreter and RPATH) when
it installs a bottle, so bottle bytes never match what is on disk. This runs in
its own container (Containerfile.homebrew), installs each formula into the
default prefix (/home/linuxbrew/.linuxbrew) exactly as a user would, and hashes
the files in the formula's own keg. Dependencies (openssl, libevent, ...) are
never hashed: blocking them would break unrelated Homebrew software.

Rolling forward only: each run records formula versions that are new since the
last run, and keeps every version it has seen. State is written to
<data>/homebrew/versions.json, by atomic rename, in the same schema as
packages/versions.json; manifest_v2 merges it. This container never holds the
signing key: a separate `publish-v2` run of the main image signs the manifest.

Run as root (the container default): brew itself runs as the `linuxbrew` user.

    python3 homebrew_hasher.py --data-dir /data [--formula tor ...] [--no-update]
"""

import argparse
import hashlib
import json
import logging
import os
import shutil
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from manifest_v2 import LockBusy, file_lock
from packages_hasher import SCHEMA_VERSION, validate_state

log = logging.getLogger("tor-hasher.homebrew")
FORMULAE = ("tor", "arti", "obfs4proxy", "lyrebird", "snowflake")
BREW_USER = "linuxbrew"
BREW = "/home/linuxbrew/.linuxbrew/bin/brew"
BREW_ENV = {
    "HOMEBREW_NO_AUTO_UPDATE": "1",
    "HOMEBREW_NO_ANALYTICS": "1",
    "HOMEBREW_NO_ENV_HINTS": "1",
    "HOMEBREW_NO_INSTALL_CLEANUP": "1",
    "HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK": "1",
}
ELF_MAGIC = b"\x7fELF"
EX_TEMPFAIL = 75


class BrewError(Exception):
    pass


def now():
    return datetime.now(timezone.utc).isoformat()


def brew(*arguments, timeout=3600):
    """Run brew (as BREW_USER when we are root) and return its stdout."""
    executable = shutil.which("brew") or BREW
    command = [executable, *arguments]
    environment = {**os.environ, **BREW_ENV}
    if os.geteuid() == 0:
        home = f"/home/{BREW_USER}"
        command = ["runuser", "-u", BREW_USER, "--", "env", f"HOME={home}", f"USER={BREW_USER}",
                   *(f"{k}={v}" for k, v in BREW_ENV.items()), *command]
        environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, env=environment,
                            cwd="/tmp")
    if result.returncode:
        raise BrewError(f"brew {' '.join(arguments)}: {result.stderr.strip()[-2000:]}")
    return result.stdout


def formula_info(name):
    """Version and x86_64 Linux bottle of a formula, or None if it is not in Homebrew."""
    try:
        data = json.loads(brew("info", "--json=v2", "--formula", name, timeout=300))
    except BrewError as exc:
        if "No available formula" in str(exc) or "No formulae found" in str(exc):
            return None
        raise
    formula = data["formulae"][0]
    version = formula["versions"]["stable"]
    revision = formula.get("revision", 0)
    bottle = formula.get("bottle", {}).get("stable", {}).get("files", {}).get("x86_64_linux")
    return {"name": formula["name"], "version": version,
            "pkg_version": f"{version}_{revision}" if revision else version, "bottle": bottle}


def hash_keg(keg, prefix):
    """{path relative to the prefix, size, sha256} for each regular ELF file in a keg."""
    files = []
    for root, _directories, names in os.walk(keg):
        for name in names:
            path = Path(root) / name
            if not stat.S_ISREG(os.lstat(path).st_mode):
                continue                      # symlinks point into this keg or elsewhere
            with open(path, "rb") as stream:
                if stream.read(4) != ELF_MAGIC:
                    continue
                stream.seek(0)
                digest = hashlib.sha256()
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
            files.append({"path": path.relative_to(prefix).as_posix(), "size": path.stat().st_size,
                          "sha256": digest.hexdigest()})
    return sorted(files, key=lambda f: f["path"])


def atomic_json(path, value):
    from manifest_v2 import atomic_write_bytes
    atomic_write_bytes(path, (json.dumps(value, indent=2, sort_keys=True) + "\n").encode())


def run(data_dir, formulae=FORMULAE, update=True):
    directory = data_dir / "homebrew"
    directory.mkdir(parents=True, exist_ok=True)
    state_path = directory / "versions.json"
    state = (json.loads(state_path.read_text()) if state_path.exists()
             else {"schema_version": SCHEMA_VERSION, "packages": {}})
    validate_state(state)
    errors, installed, not_found, no_bottle = [], [], [], []
    if update:
        try:
            brew("update", "--quiet", timeout=1800)
        except Exception as exc:
            # The image's own formula metadata still works; report and go on.
            errors.append(f"brew update: {exc}")
            log.error("%s", errors[-1])
    prefix = Path(brew("--prefix", timeout=300).strip())
    brew_version = brew("--version", timeout=300).splitlines()[0]
    for name in formulae:
        try:
            info = formula_info(name)
            if info is None:
                not_found.append(name)
                log.info("Not in Homebrew: %s", name)
                continue
            if not info["bottle"]:
                # A source build differs on every machine; nothing to match.
                no_bottle.append(name)
                log.warning("No x86_64 Linux bottle for %s; skipped", name)
                continue
            identity = f"homebrew/{info['name']}/{info['pkg_version']}/{info['bottle']['sha256']}"
            if identity in state["packages"]:
                continue
            brew("install", "--force-bottle", "--formula", info["name"])
            keg = Path(brew("--cellar", info["name"], timeout=300).strip()) / info["pkg_version"]
            if not keg.is_dir():
                raise BrewError(f"Keg not found after install: {keg}")
            files = hash_keg(keg, prefix)
            entry = {"id": identity, "distro": "homebrew", "source": "homebrew/core", "name": info["name"],
                     "version": info["pkg_version"], "url": info["bottle"].get("url"),
                     "processed_at": now(), "package_sha256": info["bottle"]["sha256"],
                     "index_digest": info["bottle"]["sha256"], "verification": "brew",
                     "prefix": str(prefix), "brew_version": brew_version, "files": files}
            candidate = {**state, "packages": {**state["packages"], identity: entry}}
            validate_state(candidate)
            atomic_json(state_path, candidate)
            state = candidate
            installed.append(identity)
            log.info("Hashed %s: %d ELF file(s) after brew install", identity, len(files))
        except Exception as exc:
            errors.append(f"{name}: {exc}")
            log.error("Homebrew formula failed: %s", errors[-1])
    atomic_json(directory / "status.json", {
        "schema_version": SCHEMA_VERSION, "generated_at": now(), "brew_version": brew_version,
        "prefix": str(prefix), "versions_recorded": len(state["packages"]), "installed": installed,
        "not_found": not_found, "no_bottle": no_bottle, "errors": errors})
    return not errors


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s",
                        datefmt="%Y-%m-%d %H:%M:%S")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data-dir", default="/data")
    parser.add_argument("--formula", action="append", help="Formula to track (repeatable; default: all)")
    parser.add_argument("--no-update", action="store_true", help="Do not run `brew update` first")
    args = parser.parse_args()
    data_dir = Path(args.data_dir)
    (data_dir / "homebrew").mkdir(parents=True, exist_ok=True)
    try:
        with file_lock(data_dir / "homebrew" / ".lock", timeout=0):
            success = run(data_dir, tuple(args.formula or FORMULAE), update=not args.no_update)
    except LockBusy:
        log.error("Another Homebrew peer run is in progress; not starting")
        sys.exit(EX_TEMPFAIL)
    except Exception as exc:
        log.error("Homebrew peer failed: %s", exc)
        sys.exit(1)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
