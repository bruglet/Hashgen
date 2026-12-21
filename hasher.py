#!/usr/bin/env python3
"""
Tor Browser Hasher for fapolicyd and the Hashgen v2 BPF LSM client

Downloads Tor Browser archives, hashes all ELF binaries, and generates
a deduplicated fapolicyd deny-rules manifest (manifest.rules) and a signed
`<kind> <size> <sha256>` manifest (manifest-v2.txt, see manifest_v2.py).

Usage:
    python3 hasher.py update   [--data-dir /data]   # Process new versions only
    python3 hasher.py backfill [--data-dir /data]   # Process ALL historical versions
    python3 hasher.py backfill-sizes [--data-dir /data]  # Record sizes for old versions
    python3 hasher.py test     --archive FILE --version VER [--data-dir /data]
    python3 hasher.py publish-v2 [--data-dir /data]     # Rebuild manifest-v2 only
    python3 hasher.py verify-v2 --manifest F --signature F --public-key F
"""

import argparse
import hashlib
import json
import logging
import os
import re
import shutil
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ARCHIVE_BASE = "https://archive.torproject.org/tor-package-archive/torbrowser"
USER_AGENT = "tor-hasher/1.0"
ELF_MAGIC = b"\x7fELF"

# Filename patterns for Linux x86_64 archives, tried in order
ARCHIVE_PATTERNS = [
    "tor-browser-linux-x86_64-{version}.tar.xz",
    "tor-browser-linux64-{version}_ALL.tar.xz",
    "tor-browser-linux64-{version}_en-US.tar.xz",
]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("tor-hasher")


# ---------------------------------------------------------------------------
# HTML directory listing parser
# ---------------------------------------------------------------------------
class DirListingParser(HTMLParser):
    """Extract href links from an Apache/nginx directory listing."""

    def __init__(self):
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            for name, value in attrs:
                if name == "href" and value and not value.startswith(("?", "/")):
                    self.links.append(value.rstrip("/"))


def fetch_listing(url: str) -> list[str]:
    """Fetch a directory listing page and return the link names."""
    req = Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urlopen(req, timeout=30) as resp:
            html = resp.read().decode("utf-8", errors="replace")
    except (HTTPError, URLError) as exc:
        log.error("Failed to fetch %s: %s", url, exc)
        return []
    parser = DirListingParser()
    parser.feed(html)
    return parser.links


# ---------------------------------------------------------------------------
# Version discovery
# ---------------------------------------------------------------------------
def version_sort_key(version_str: str) -> tuple:
    """Parse a version string into a sortable tuple.

    Examples: '14.0.1' -> (14, 0, 1, 1, 0)
              '16.0a4' -> (16, 0, 0, 0, 4)
    Alpha versions sort before their stable counterpart.
    """
    match = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:a(\d+))?$", version_str)
    if not match:
        return (0, 0, 0, 0, 0)
    major, minor = int(match.group(1)), int(match.group(2))
    patch = int(match.group(3)) if match.group(3) else 0
    alpha = int(match.group(4)) if match.group(4) else 0
    is_stable = 1 if alpha == 0 else 0
    return (major, minor, patch, is_stable, alpha)


def discover_versions() -> list[dict]:
    """Scrape the Tor archive and return a list of version info dicts, newest first."""
    log.info("Fetching version listing from %s", ARCHIVE_BASE)
    links = fetch_listing(f"{ARCHIVE_BASE}/")
    if not links:
        log.error("No versions found in archive listing")
        return []

    versions = []
    # Version directories look like "14.0.1", "16.0a4", etc.
    version_re = re.compile(r"^\d+\.\d+(?:\.\d+)?(?:a\d+)?$")
    for link in links:
        if version_re.match(link):
            channel = "alpha" if "a" in link else "stable"
            versions.append({"version": link, "channel": channel})

    # Sort newest first
    versions.sort(key=lambda v: version_sort_key(v["version"]), reverse=True)

    log.info("Found %d versions (%d stable, %d alpha)",
             len(versions),
             sum(1 for v in versions if v["channel"] == "stable"),
             sum(1 for v in versions if v["channel"] == "alpha"))
    return versions


def find_archive_url(version: str) -> str | None:
    """Find the download URL for a given version's Linux x86_64 archive."""
    version_url = f"{ARCHIVE_BASE}/{version}/"
    files = fetch_listing(version_url)

    # Try each known filename pattern
    for pattern in ARCHIVE_PATTERNS:
        expected = pattern.format(version=version)
        if expected in files:
            return f"{version_url}{expected}"

    # Fallback: look for any linux x86_64 tar.xz in the listing
    for f in files:
        if ("linux" in f.lower() and "x86_64" in f.lower()
                and f.endswith(".tar.xz") and not f.endswith(".asc")):
            return f"{version_url}{f}"
        # Older naming used "linux64"
        if ("linux64" in f.lower() and f.endswith(".tar.xz")
                and not f.endswith(".asc") and "debug" not in f.lower()
                and "mar" not in f.lower()):
            return f"{version_url}{f}"

    return None


# ---------------------------------------------------------------------------
# Download and extract
# ---------------------------------------------------------------------------
def download_file(url: str, dest: Path) -> bool:
    """Download a file with progress logging."""
    log.info("Downloading %s", url)
    req = Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urlopen(req, timeout=300) as resp:
            total = resp.headers.get("Content-Length")
            total = int(total) if total else None
            downloaded = 0
            with open(dest, "wb") as fp:
                while True:
                    chunk = resp.read(1024 * 1024)  # 1MB chunks
                    if not chunk:
                        break
                    fp.write(chunk)
                    downloaded += len(chunk)
            if total:
                log.info("Downloaded %.1f MB", downloaded / (1024 * 1024))
            else:
                log.info("Downloaded %.1f MB (size unknown)", downloaded / (1024 * 1024))
        return True
    except (HTTPError, URLError, OSError) as exc:
        log.error("Download failed: %s", exc)
        return False


def extract_archive(archive_path: Path, dest_dir: Path) -> bool:
    """Extract a .tar.xz archive."""
    log.info("Extracting %s", archive_path.name)
    try:
        with tarfile.open(archive_path, "r:xz") as tar:
            tar.extractall(path=dest_dir)
        return True
    except (tarfile.TarError, OSError) as exc:
        log.error("Extraction failed: %s", exc)
        return False


# ---------------------------------------------------------------------------
# ELF detection and hashing
# ---------------------------------------------------------------------------
def is_elf(filepath: Path) -> bool:
    """Check if a file is an ELF binary by reading its magic bytes."""
    try:
        with open(filepath, "rb") as fp:
            return fp.read(4) == ELF_MAGIC
    except OSError:
        return False


def sha256_file(filepath: Path) -> str:
    """Compute the SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(filepath, "rb") as fp:
        while True:
            chunk = fp.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def hash_elf_files(extract_dir: Path, sizes: dict | None = None) -> dict[str, str]:
    """Walk the extracted directory and hash all ELF files.

    Returns a dict of {relative_path: sha256_hash}. If `sizes` is given, it
    receives {relative_path: size_in_bytes} for the same files.
    """
    hashes = {}
    for root, _dirs, files in os.walk(extract_dir):
        for name in files:
            filepath = Path(root) / name
            if filepath.is_symlink():
                continue
            if is_elf(filepath):
                rel = filepath.relative_to(extract_dir)
                digest = sha256_file(filepath)
                hashes[str(rel)] = digest
                if sizes is not None:
                    sizes[str(rel)] = filepath.stat().st_size
                log.debug("  %s -> %s", rel, digest[:16])
    log.info("Hashed %d ELF files", len(hashes))
    return hashes


# ---------------------------------------------------------------------------
# Data store (versions.json)
# ---------------------------------------------------------------------------
def load_versions(data_dir: Path) -> dict:
    """Load the versions tracking file."""
    path = data_dir / "versions.json"
    if path.exists():
        with open(path) as fp:
            return json.load(fp)
    return {}


def save_versions(data_dir: Path, versions: dict):
    """Save the versions tracking file atomically."""
    path = data_dir / "versions.json"
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w") as fp:
        json.dump(versions, fp, indent=2, sort_keys=True)
    tmp.rename(path)


def record_version(data_dir: Path, versions: dict, version: str,
                   channel: str, hashes: dict[str, str], sizes: dict[str, int] | None = None):
    """Record a processed version into the tracking data.

    `sizes` maps the same relative paths as `hashes` to file sizes in bytes;
    the v2 manifest needs both. `hashes` keeps its v1 shape for old readers.
    """
    versions[version] = {
        "channel": channel,
        "processed_at": datetime.now(timezone.utc).isoformat(),
        "hashes": hashes,
        "sizes": sizes if sizes is not None else {},
    }
    save_versions(data_dir, versions)


# ---------------------------------------------------------------------------
# Manifest generation
# ---------------------------------------------------------------------------
def generate_manifest(data_dir: Path, versions: dict):
    """Generate the deduplicated fapolicyd deny-rules manifest."""
    unique_hashes: set[str] = set()
    for vdata in versions.values():
        for h in vdata.get("hashes", {}).values():
            unique_hashes.add(h)

    manifest_path = data_dir / "manifest.rules"
    tmp = manifest_path.with_suffix(".tmp")

    sorted_hashes = sorted(unique_hashes)
    with open(tmp, "w") as fp:
        fp.write(f"# Tor Browser fapolicyd deny rules\n")
        fp.write(f"# Generated: {datetime.now(timezone.utc).isoformat()}\n")
        fp.write(f"# Versions tracked: {len(versions)}\n")
        fp.write(f"# Unique hashes: {len(sorted_hashes)}\n")
        fp.write(f"#\n")
        for h in sorted_hashes:
            fp.write(f"deny perm=execute all : sha256hash={h}\n")
    tmp.rename(manifest_path)

    log.info("Manifest written: %d unique hashes from %d versions",
             len(sorted_hashes), len(versions))


# ---------------------------------------------------------------------------
# Processing logic
# ---------------------------------------------------------------------------
def process_version(version: str, channel: str, data_dir: Path,
                    versions: dict, archive_path: Path | None = None) -> bool:
    """Process a single Tor Browser version.

    If archive_path is provided, use it directly (test mode).
    Otherwise, discover and download the archive.
    """
    if version in versions:
        log.info("Skipping %s (already processed)", version)
        return False

    with tempfile.TemporaryDirectory(prefix=f"tor-{version}-") as tmpdir:
        tmpdir = Path(tmpdir)

        if archive_path is None:
            # Discover the download URL
            url = find_archive_url(version)
            if url is None:
                log.warning("No Linux x86_64 archive found for %s, marking as skipped", version)
                record_version(data_dir, versions, version, channel, {})
                return False

            # Download
            archive_path = tmpdir / "archive.tar.xz"
            if not download_file(url, archive_path):
                return False

        # Extract
        extract_dir = tmpdir / "extracted"
        extract_dir.mkdir()
        if not extract_archive(archive_path, extract_dir):
            return False

        # Hash all ELF files
        sizes: dict[str, int] = {}
        hashes = hash_elf_files(extract_dir, sizes)
        if not hashes:
            log.warning("No ELF files found in %s", version)
            return False

        # Record
        record_version(data_dir, versions, version, channel, hashes, sizes)
        log.info("Processed %s: %d ELF files hashed", version, len(hashes))
        return True


def cmd_update(data_dir: Path):
    """Check for new versions and process them."""
    versions = load_versions(data_dir)
    log.info("Loaded %d existing version(s) from %s/versions.json",
             len(versions), data_dir)
    all_versions = discover_versions()
    if not all_versions:
        log.error("Could not discover any versions")
        sys.exit(1)

    new_versions = [v for v in all_versions if v["version"] not in versions]
    if not new_versions:
        log.info("All %d versions already processed, nothing to do", len(all_versions))
        generate_manifest(data_dir, versions)
        return

    log.info("%d new version(s) to process", len(new_versions))
    processed = 0
    for vinfo in new_versions:
        if process_version(vinfo["version"], vinfo["channel"], data_dir, versions):
            processed += 1

    log.info("Processed %d new version(s)", processed)
    # Reload in case versions were updated during processing
    versions = load_versions(data_dir)
    generate_manifest(data_dir, versions)


def cmd_backfill(data_dir: Path):
    """Process ALL historical versions from the archive."""
    versions = load_versions(data_dir)
    all_versions = discover_versions()
    if not all_versions:
        log.error("Could not discover any versions")
        sys.exit(1)

    pending = [v for v in all_versions if v["version"] not in versions]
    log.info("%d version(s) to backfill out of %d total",
             len(pending), len(all_versions))

    processed = 0
    failed = 0
    for i, vinfo in enumerate(pending, 1):
        log.info("--- Backfill %d/%d: %s ---", i, len(pending), vinfo["version"])
        if process_version(vinfo["version"], vinfo["channel"], data_dir, versions):
            processed += 1
        else:
            failed += 1

    log.info("Backfill complete: %d processed, %d failed, %d skipped",
             processed, failed, len(all_versions) - len(pending))
    versions = load_versions(data_dir)
    generate_manifest(data_dir, versions)


def cmd_test(archive: str, version: str, data_dir: Path):
    """Process a local archive file for testing."""
    archive_path = Path(archive)
    if not archive_path.exists():
        log.error("Archive not found: %s", archive)
        sys.exit(1)

    versions = load_versions(data_dir)
    # Remove existing entry if present so we can re-test
    versions.pop(version, None)

    channel = "alpha" if "a" in version else "stable"
    process_version(version, channel, data_dir, versions, archive_path=archive_path)
    versions = load_versions(data_dir)
    generate_manifest(data_dir, versions)


def needs_sizes(vdata: dict) -> bool:
    return any(path not in vdata.get("sizes", {}) for path in vdata.get("hashes", {}))


def archive_sizes(archive_path: Path) -> dict[str, int]:
    """Map the SHA-256 of each ELF file in a Tor Browser archive to its size.

    Reads the archive as a stream: nothing is extracted to disk.
    """
    from packages_hasher import elf_files
    return {f["sha256"]: f["size"] for f in elf_files(archive_path, "tar")}


def cmd_backfill_sizes(data_dir: Path, limit: int | None = None) -> bool:
    """Record file sizes for Linux versions processed before v2.

    A size comes from another record of the same hash if there is one (also
    from standalone packages); otherwise the archive is downloaded once and
    read. Every recorded hash must be found again, which also checks that the
    archive is the one hashed originally. Resumable: saved after each version.
    """
    from manifest_v2 import known_sizes, read_json
    versions = load_versions(data_dir)
    known = known_sizes(versions)
    packages = read_json(data_dir / "packages" / "versions.json") or {"packages": {}}
    for package in packages["packages"].values():
        known.update({f["sha256"]: f["size"] for f in package["files"]})
    pending = sorted((v for v, d in versions.items() if needs_sizes(d)), key=version_sort_key, reverse=True)
    log.info("%d Linux version(s) need sizes", len(pending))
    downloaded = failed = 0
    for version in pending:
        vdata = versions[version]
        if any(h not in known for h in vdata["hashes"].values()):
            if limit is not None and downloaded >= limit:
                log.info("Download limit reached; run again to continue")
                break
            downloaded += 1
            url = find_archive_url(version)
            with tempfile.TemporaryDirectory(prefix=f"tor-{version}-") as tmpdir:
                archive_path = Path(tmpdir) / "archive.tar.xz"
                if url is None or not download_file(url, archive_path):
                    log.error("Could not download %s for sizes", version)
                    failed += 1
                    continue
                try:
                    found = archive_sizes(archive_path)
                except Exception as exc:
                    log.error("Could not read %s for sizes: %s", version, exc)
                    failed += 1
                    continue
            known.update(found)
        missing = [p for p, h in vdata["hashes"].items() if h not in known]
        if missing:
            log.error("%s: %d recorded hash(es) not found in the archive (e.g. %s); sizes not recorded",
                      version, len(missing), missing[0])
            failed += 1
            continue
        vdata["sizes"] = {p: known[h] for p, h in vdata["hashes"].items()}
        save_versions(data_dir, versions)
        log.info("Recorded sizes for %s (%d files)", version, len(vdata["sizes"]))
    return failed == 0


PRODUCER_LOCK = ".hashgen.lock"
EX_TEMPFAIL = 75


def publish_v2(data_dir: Path, allow_shrink: bool) -> bool:
    from manifest_v2 import publish
    try:
        publish(data_dir, allow_shrink=allow_shrink)
    except Exception as exc:
        log.error("v2 manifest not published (previous kept): %s", exc)
        return False
    return True


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Tor Browser Hasher for fapolicyd"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # Shared arguments for all subcommands
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--data-dir", default="/data",
                        help="Directory for versions.json and manifest.rules")
    common.add_argument("--platform", choices=("linux", "windows", "packages", "all"),
                        default="linux",
                        help="Platforms to process: linux (Tor Browser), windows, packages "
                             "(standalone tor/arti/transports), or all (default: linux)")
    common.add_argument("--max-windows-artifacts", type=int, default=None,
                        help="Maximum Windows packages attempted per run (resumable)")
    common.add_argument("--max-packages", type=int, default=None,
                        help="Maximum standalone packages downloaded per run (resumable)")
    common.add_argument("--allow-manifest-shrink", action="store_true",
                        help="Publish a v2 manifest with fewer rows than the previous one")

    sub.add_parser("update", parents=[common], help="Process new versions only")
    sub.add_parser("backfill", parents=[common], help="Process all historical versions")
    sizes_parser = sub.add_parser("backfill-sizes", parents=[common],
                                  help="Record file sizes for Linux versions hashed before v2")
    sizes_parser.add_argument("--max-linux-versions", type=int, default=None,
                              help="Maximum archives downloaded per run (resumable)")
    sub.add_parser("publish-v2", parents=[common],
                   help="Rebuild and sign manifest-v2 from saved state (e.g. after the Homebrew peer)")
    verify_parser = sub.add_parser("verify-v2", help="Verify a signed v2 manifest")
    verify_parser.add_argument("--manifest", required=True)
    verify_parser.add_argument("--signature", required=True)
    verify_parser.add_argument("--public-key", required=True,
                               help="PEM public key, or base64 of the raw 32-byte key")
    verify_parser.add_argument("--last-sequence", type=int, default=None,
                               help="Reject manifests older than this sequence")

    test_parser = sub.add_parser("test", parents=[common], help="Process a local archive")
    test_parser.add_argument("--archive", required=True,
                             help="Path to a .tar.xz archive")
    test_parser.add_argument("--version", required=True,
                             help="Version string (e.g. 16.0a4)")
    test_parser.add_argument("--bundle", choices=("browser", "expert"), default="browser",
                            help="Windows local test bundle type")

    args = parser.parse_args()
    if args.command == "verify-v2":
        from manifest_v2 import ManifestError, cmd_verify
        try:
            cmd_verify(args.manifest, args.signature, args.public_key, args.last_sequence)
        except (ManifestError, OSError, ValueError) as exc:
            log.error("Verification failed: %s", exc)
            sys.exit(1)
        return
    for limit in ("max_windows_artifacts", "max_packages", "max_linux_versions"):
        if getattr(args, limit, None) is not None and getattr(args, limit) < 1:
            parser.error(f"--{limit.replace('_', '-')} must be positive")
    if args.command == "test" and args.platform == "all":
        parser.error("test requires one platform")
    data_dir = Path(args.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    if args.command == "publish-v2":
        if not publish_v2(data_dir, args.allow_manifest_shrink):
            sys.exit(1)
        return

    # One writer of this producer's state at a time; the Homebrew peer has its
    # own lock and state, and manifest publication has its own lock.
    from manifest_v2 import LockBusy, file_lock
    try:
        with file_lock(data_dir / PRODUCER_LOCK, timeout=0):
            run(args, data_dir)
    except LockBusy:
        log.error("Another hasher run holds %s; not starting", data_dir / PRODUCER_LOCK)
        sys.exit(EX_TEMPFAIL)


def run(args, data_dir: Path):
    if args.command == "backfill-sizes":
        success = cmd_backfill_sizes(data_dir, args.max_linux_versions)
        if not publish_v2(data_dir, args.allow_manifest_shrink) or not success:
            sys.exit(1)
        return

    success = True
    if args.platform in ("linux", "all"):
        if args.command == "update":
            cmd_update(data_dir)
        elif args.command == "backfill":
            cmd_backfill(data_dir)
        elif args.command == "test":
            cmd_test(args.archive, args.version, data_dir)

    if args.platform in ("windows", "all"):
        # Keep standalone Linux usage free of Windows-only dependencies.
        from windows_hasher import run_windows
        success = run_windows(data_dir, args.command,
                              limit=args.max_windows_artifacts,
                              archive=Path(args.archive) if args.command == "test" else None,
                              version=getattr(args, "version", None),
                              bundle=getattr(args, "bundle", "browser")) and success

    if args.platform in ("packages", "all"):
        from packages_hasher import run_packages
        success = run_packages(data_dir, args.command, limit=args.max_packages,
                               archive=Path(args.archive) if args.command == "test" else None,
                               version=getattr(args, "version", None)) and success

    # Every platform's state feeds one v2 manifest; publish it whatever failed.
    if not publish_v2(data_dir, args.allow_manifest_shrink) or not success:
        sys.exit(1)


if __name__ == "__main__":
    main()
