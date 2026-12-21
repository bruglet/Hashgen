"""Signed v2 manifest for the BPF LSM client: one `<kind> <size> <sha256>` row per file.

The v2 manifest is built from the platform state files; nothing is re-hashed:

    versions.json            Linux Tor Browser ELF files (sizes recorded since v2)
    packages/versions.json   standalone tor/arti/transport distro packages (ELF)
    homebrew/versions.json   files installed by `brew install`, from the peer
                             container (homebrew_hasher.py) (ELF)
    windows/versions.json    Windows Tor packages; the raw `sha256` and `size`, not
                             the Authenticode digest that AppLocker uses (PE)

Each producer writes only its own state file, by atomic rename. Publication
holds an exclusive flock on `.manifest-v2.lock` in the data directory while it
reads state, picks the sequence and replaces the manifest and signature, so
concurrent publishers (also in different containers sharing the volume) are
serialized and `sequence` stays strictly increasing.

Format (UTF-8, LF line endings, signed byte for byte):

    hashgen-manifest 2
    generated_at 2026-12-20T04:00:00Z
    sequence 1797739200
    count 2
    elf 1234 <64 lowercase hex>
    pe 5678 <64 lowercase hex>

Rows are unique and sorted by (kind, size, sha256). `sequence` increases with
every publication, also when the server's clock goes back or the previous
manifest is lost. `manifest-v2.sig` is the raw 64-byte Ed25519 signature of
the exact bytes of `manifest-v2.txt`.
"""

import base64
import fcntl
import json
import logging
import os
import re
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("tor-hasher.v2")

MAGIC = "hashgen-manifest 2"
MANIFEST = "manifest-v2.txt"
SIGNATURE = "manifest-v2.sig"
KINDS = ("elf", "pe")
KEY_ENV = "HASHGEN_SIGNING_KEY_FILE"
DEFAULT_KEY_FILE = Path("/run/secrets/hashgen-signing-key")
LOCK = ".manifest-v2.lock"
LOCK_TIMEOUT = 1800                          # seconds to wait for another publisher
ROW = re.compile(r"(elf|pe) ([1-9][0-9]*) ([0-9a-f]{64})")
DIGEST = re.compile(r"[0-9a-f]{64}")


class ManifestError(Exception):
    """A manifest that must not be published or applied."""


class RollbackError(ManifestError):
    """A validly signed manifest older than the one the client has applied."""


class LockBusy(Exception):
    """Another process holds the lock."""


@contextmanager
def file_lock(path, timeout=None):
    """Hold an exclusive flock on `path`. timeout=0: fail at once if held;
    None: wait as long as needed; otherwise wait up to `timeout` seconds."""
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if deadline is not None and time.monotonic() >= deadline:
                    raise LockBusy(f"{path} is held by another process") from None
                time.sleep(min(1.0, timeout or 1.0))
        yield
    finally:
        os.close(descriptor)               # releases the lock


# ---------------------------------------------------------------------------
# Collecting rows from state
# ---------------------------------------------------------------------------
def read_json(path):
    return json.loads(path.read_text()) if path.exists() else None


def linux_rows(versions, known_sizes):
    """Return (rows, unique hashes without a known size) for Linux Tor Browser state."""
    rows, missing = set(), set()
    for vdata in versions.values():
        sizes = vdata.get("sizes", {})
        for path, digest in vdata.get("hashes", {}).items():
            size = sizes.get(path, known_sizes.get(digest))
            if size is None:
                missing.add(digest)
            else:
                rows.add(("elf", size, digest))
    return rows, missing - {digest for _kind, _size, digest in rows}


def collect_rows(data_dir):
    """Return (sorted unique rows, number of Linux hashes left out for lack of size)."""
    rows = set()
    for producer in ("packages", "homebrew"):    # same schema
        packages = read_json(data_dir / producer / "versions.json")
        if packages:
            from packages_hasher import validate_state
            validate_state(packages)
            for package in packages["packages"].values():
                rows.update(("elf", f["size"], f["sha256"]) for f in package["files"])
    windows = read_json(data_dir / "windows" / "versions.json")
    if windows:
        from windows_hasher import validate_state
        validate_state(windows)
        for artifact in windows["artifacts"].values():
            # The kernel hashes file contents, so use the raw SHA-256 here.
            rows.update(("pe", f["size"], f["sha256"]) for f in artifact["files"])
    linux = read_json(data_dir / "versions.json") or {}
    known = known_sizes(linux)
    known.update({digest: size for kind, size, digest in rows if kind == "elf"})
    linux_found, missing = linux_rows(linux, known)
    rows |= linux_found
    for kind, size, digest in rows:
        if kind not in KINDS or not isinstance(size, int) or size < 1 or not DIGEST.fullmatch(digest):
            raise ManifestError(f"Invalid row: {kind} {size} {digest}")
    return sorted(rows), len(missing)


def known_sizes(linux_versions):
    """Map each Linux hash with a recorded size to that size."""
    known = {}
    for vdata in linux_versions.values():
        sizes = vdata.get("sizes", {})
        for path, digest in vdata.get("hashes", {}).items():
            if path in sizes:
                known[digest] = sizes[path]
    return known


# ---------------------------------------------------------------------------
# Format
# ---------------------------------------------------------------------------
def render(rows, sequence, generated_at):
    lines = [MAGIC, f"generated_at {generated_at}", f"sequence {sequence}", f"count {len(rows)}"]
    lines += [f"{kind} {size} {digest}" for kind, size, digest in rows]
    return ("\n".join(lines) + "\n").encode()


def parse(data):
    """Strictly parse manifest bytes; return a dict with header fields and rows.

    Signature checking is separate (see verify); this rejects anything
    malformed, truncated, unsorted or duplicated.
    """
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ManifestError("Manifest is not ASCII") from exc
    if not text.endswith("\n"):
        raise ManifestError("Manifest is truncated (no final newline)")
    lines = text[:-1].split("\n")
    if len(lines) < 4 or lines[0] != MAGIC:
        raise ManifestError("Not a hashgen v2 manifest")
    header = {}
    for line, key in zip(lines[1:4], ("generated_at", "sequence", "count")):
        name, _, value = line.partition(" ")
        if name != key or not value:
            raise ManifestError(f"Expected header {key!r}")
        header[key] = value
    if not re.fullmatch(r"[0-9]+", header["sequence"]) or not re.fullmatch(r"[0-9]+", header["count"]):
        raise ManifestError("Invalid sequence or count")
    rows = []
    for line in lines[4:]:
        match = ROW.fullmatch(line)
        if not match:
            raise ManifestError(f"Invalid row: {line[:100]!r}")
        row = (match.group(1), int(match.group(2)), match.group(3))
        if rows and row <= rows[-1]:
            raise ManifestError("Rows are not unique and sorted")
        rows.append(row)
    if len(rows) != int(header["count"]):
        raise ManifestError(f"Row count {len(rows)} does not match header count {header['count']}")
    return {"generated_at": header["generated_at"], "sequence": int(header["sequence"]), "rows": rows}


# ---------------------------------------------------------------------------
# Ed25519 keys and signatures
# ---------------------------------------------------------------------------
def _ed25519():
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives import serialization
    except ImportError as exc:
        raise ManifestError("Install requirements.txt (cryptography) to sign or verify v2 manifests") from exc
    return ed25519, serialization


def signing_key_path():
    """The configured private key file, or None to publish unsigned."""
    configured = os.environ.get(KEY_ENV)
    if configured:
        path = Path(configured)
        if not path.is_file():
            raise ManifestError(f"{KEY_ENV} names a missing file: {path}")
        return path
    return DEFAULT_KEY_FILE if DEFAULT_KEY_FILE.is_file() else None


def load_private_key(path):
    ed25519, serialization = _ed25519()
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise ManifestError("Signing key is not an Ed25519 private key")
    return key


def load_public_key(text):
    """Accept a PEM public key (openssl pkey -pubout) or base64 of the raw 32 bytes."""
    ed25519, serialization = _ed25519()
    text = text.strip()
    if text.startswith("-----BEGIN"):
        key = serialization.load_pem_public_key(text.encode())
        if not isinstance(key, ed25519.Ed25519PublicKey):
            raise ManifestError("Public key is not Ed25519")
        return key
    raw = base64.b64decode(text, validate=True)
    if len(raw) != 32:
        raise ManifestError("Raw Ed25519 public key must be 32 bytes")
    return ed25519.Ed25519PublicKey.from_public_bytes(raw)


def verify(data, signature, public_key, last_sequence=None):
    """Authenticate and parse a manifest, as a client must before loading maps.

    Raises ManifestError if the signature, format or count is wrong, and
    RollbackError if its sequence is lower than `last_sequence` (the sequence
    of the manifest the client applied last). An equal sequence is the same
    manifest again.
    """
    from cryptography.exceptions import InvalidSignature
    if len(signature) != 64:
        raise ManifestError("Signature must be 64 bytes")
    try:
        public_key.verify(signature, data)
    except InvalidSignature as exc:
        raise ManifestError("Manifest signature is not valid") from exc
    manifest = parse(data)
    if last_sequence is not None and manifest["sequence"] < last_sequence:
        raise RollbackError(f"Manifest sequence {manifest['sequence']} is older than applied {last_sequence}")
    return manifest


# ---------------------------------------------------------------------------
# Publication
# ---------------------------------------------------------------------------
def previous_header(path):
    """Sequence and count of the published manifest; (0, 0) if none or unreadable."""
    try:
        with open(path, "rb") as source:
            head = [source.readline() for _ in range(4)]
        if head[0].rstrip(b"\n").decode() != MAGIC:
            raise ValueError
        return int(head[2].split()[1]), int(head[3].split()[1])
    except (OSError, ValueError, IndexError):
        return 0, 0


def atomic_write_bytes(path, content):
    """Replace `path` atomically with world-readable content, like the other outputs."""
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with open(temporary, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(0o644)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def publish(data_dir, allow_shrink=False, clock=time.time, lock_timeout=LOCK_TIMEOUT):
    """Build, sign and atomically publish manifest-v2.txt and manifest-v2.sig.

    The previous manifest stays in place if there are no rows, the row count
    would shrink (unless allow_shrink), or signing fails.
    """
    with file_lock(data_dir / LOCK, timeout=lock_timeout):
        return _publish(data_dir, allow_shrink, clock)


def _publish(data_dir, allow_shrink, clock):
    rows, missing = collect_rows(data_dir)
    if not rows:
        raise ManifestError("No rows to publish; previous v2 manifest retained")
    if missing:
        log.warning("%d Linux hash(es) have no recorded size and are left out of the v2 manifest; "
                    "run `backfill-sizes` (manifest.rules still lists them)", missing)
    manifest_path = data_dir / MANIFEST
    previous_sequence, previous_count = previous_header(manifest_path)
    if len(rows) < previous_count and not allow_shrink:
        raise ManifestError(f"Refusing to shrink v2 manifest from {previous_count} to {len(rows)} rows; "
                            "pass --allow-manifest-shrink if intended")
    now = clock()
    sequence = max(previous_sequence + 1, int(now))
    generated_at = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = render(rows, sequence, generated_at)
    parse(body)
    key_path = signing_key_path()
    signature = load_private_key(key_path).sign(body) if key_path else None
    atomic_write_bytes(manifest_path, body)
    signature_path = data_dir / SIGNATURE
    if signature:
        atomic_write_bytes(signature_path, signature)
    else:
        # A stale signature must never appear to cover the new manifest.
        signature_path.unlink(missing_ok=True)
        log.warning("No signing key (%s or %s); %s published UNSIGNED, clients will reject it",
                    KEY_ENV, DEFAULT_KEY_FILE, MANIFEST)
    log.info("v2 manifest written: %d rows, sequence %d%s", len(rows), sequence,
             ", signed" if signature else "")
    return sequence, len(rows), missing


def cmd_verify(manifest, signature, public_key, last_sequence=None):
    key = load_public_key(Path(public_key).read_text())
    result = verify(Path(manifest).read_bytes(), Path(signature).read_bytes(), key, last_sequence)
    counts = {kind: sum(row[0] == kind for row in result["rows"]) for kind in KINDS}
    print(f"OK sequence={result['sequence']} generated_at={result['generated_at']} "
          f"rows={len(result['rows'])} elf={counts['elf']} pe={counts['pe']}")
