# Hashgen

A container that downloads every version of [Tor Browser](https://www.torproject.org/) for Linux x86_64, hashes all ELF binaries, and generates a deduplicated [fapolicyd](https://github.com/linux-application-whitelisting/fapolicyd) deny-rules manifest.

It also publishes a signed **v2 manifest** (`manifest-v2.txt`) for the Hashgen v2
BPF LSM client: every known Tor file as `<kind> <size> <sha256>`, covering Linux
Tor Browser, Windows Tor Browser (for Wine/Proton), and standalone `tor`, `arti`
and pluggable-transport packages from Linux distributions and Homebrew. See
[Hashgen v2 manifest](#hashgen-v2-manifest-bpf-lsm).

Designed to run as a daily scheduled task. The generated manifest can be served by any static file server and consumed by client machines to block Tor Browser execution at the kernel level.

- *Disclaimer: Generated with AI. This is a relatively simple project, but still, keep best security practices in mind and audit before using.*

## How It Works

1. Scrapes the [Tor archive](https://archive.torproject.org/tor-package-archive/torbrowser/) for all versions (stable + alpha)
2. Skips versions already processed (tracked in `versions.json`)
3. Downloads the Linux x86_64 `.tar.xz` archive for each new version
4. Extracts and identifies all ELF binaries by magic bytes (`\x7fELF`)
5. Computes SHA-256 hashes for each binary (~30 per version)
6. Records results in `versions.json` and regenerates a deduplicated `manifest.rules`

Versions with no Linux archive are marked as skipped so they aren't rechecked.

## Output Files

Both files are written to the data directory (default `/data`):

| File | Purpose |
|---|---|
| `versions.json` | Tracks every processed version, its channel, timestamp, file→hash mappings and (since v2) file→size mappings |
| `manifest.rules` | Deduplicated fapolicyd deny rules — one line per unique hash |
| `manifest-v2.txt`, `manifest-v2.sig` | Signed v2 manifest for the BPF LSM client (all platforms) |

Example `manifest.rules`:
```
# Tor Browser fapolicyd deny rules
# Generated: 2026-03-31T04:00:00+00:00
# Versions tracked: 437
# Unique hashes: 7736
#
deny perm=execute all : sha256hash=039e223a4e75f33bd4184f940ad8c812c3a97766bc0d03c32afc61d459dcf5fb
deny perm=execute all : sha256hash=14a2b8e615be06268fba8e3e9f51252c53ed98cf9eef2e3cf0f8572f47e19760
...
```

## Usage

### Container (recommended)

```bash
# Daily update — process only new versions
podman run --rm -v hashgen-data:/data ghcr.io/bruglet/hashgen:latest update

# Backfill — process ALL historical versions (first run)
podman run --rm -v hashgen-data:/data ghcr.io/bruglet/hashgen:latest backfill
```

### Standalone

```bash
python3 hasher.py update --data-dir ./data
python3 hasher.py backfill --data-dir ./data
```

### Test mode

Process a local archive without network access:

```bash
python3 hasher.py test --archive tor-browser-linux-x86_64-16.0a4.tar.xz --version 16.0a4 --data-dir ./data
```

## Building

```bash
podman build -t hashgen .
podman build -f Containerfile.homebrew -t hashgen-homebrew .   # Homebrew peer
```

Or push to main and GitHub Actions will build and push to GHCR automatically.

## What Gets Hashed

All ELF binaries in the Tor Browser bundle, detected dynamically. For a typical version this includes:

- `firefox.real` — the browser binary
- `tor` — the Tor daemon
- `lyrebird`, `conjure-client` — pluggable transports
- `libxul.so` — core rendering engine
- ~20 shared libraries (NSS, NSPR, OpenSSL, codec libs, etc.)
- Utility binaries (`updater`, `abicheck`, `glxtest`, `vaapitest`)

These are Tor Browser's **bundled copies** — they have different hashes from system-installed libraries with the same name, so blocking them does not affect other applications.

## Windows AppLocker output (opt-in)

The existing commands still default to Linux. Upgrading the image does not
change `versions.json`, the format or location of `manifest.rules`, or the
Linux client's configuration. Existing Linux state requires no migration.

Windows processing runs in the same Linux container and never executes the
downloaded Windows programs. It inventories official Windows Tor Browser and
Tor Expert Bundles, including historical `tor-win32`/`tor-win64` ZIP packages,
stable and alpha releases, and both x86 and x86_64 distributions. All available
language variants recognized in the archive are included. Full packages are
processed; source, debug, signature, and incremental update files are excluded.

```bash
# Windows only; attempt up to 10 unprocessed packages per invocation
podman run --rm -v hashgen-data:/data ghcr.io/bruglet/hashgen:latest \
  update --platform windows --max-windows-artifacts 10

# Publish the usual Linux manifest first, then process Windows
podman run --rm -v hashgen-data:/data ghcr.io/bruglet/hashgen:latest \
  update --platform all --max-windows-artifacts 10

# Historical Windows backfill (resumable)
podman run --rm -v hashgen-data:/data ghcr.io/bruglet/hashgen:latest \
  backfill --platform windows --max-windows-artifacts 50
```

As with Linux, `update` processes all discovered packages absent from its state,
including history on the first run. `backfill` has the same incremental behavior.
Use the limit to bound **package attempts**, including failed downloads. Omit it
to process all pending packages. Historical language variants can make a full
backfill large. Completed packages are skipped on subsequent runs; failures are
retried. Directory listings are revisited so a package published later can be
discovered. Windows does not share Linux's version-completion flags.

### Package verification

Hashgen only hashes a Windows package if it matches the release's
`sha256sums-signed-build.txt`. The checksum list must have a valid signature by
the Tor Browser Developers signing key
(`EF6E286DDA85EA2A4BA7DE684E2C6E8793298290`), checked with `gpgv` against
[`tor-browser-developers.gpg`](tor-browser-developers.gpg). That keyring is the
key from keys.openpgp.org, including expired signing subkeys that signed older
releases. The key Tor publishes by WKD contains only the current subkey.

This keeps a corrupted or tampered package from putting unrelated hashes on the
deny list. If a download does not match, it is downloaded again:

- **The same wrong bytes twice:** Tor's archive serves a bad copy. The package
  is recorded under `rejected` in `versions.json`, with both hashes, and skipped
  on later runs. This is not an error. Some 2019 `9.0a1` installers are like
  this.
- **Different bytes each time:** a download problem. The run reports an error
  and retries next time.
- **Missing or invalid signature, or a package not in the list:** an error.

To try a rejected package again, remove its entry from `rejected`.

### Output files

All new files live under `/data/windows/`:

| File | Purpose |
|---|---|
| `versions.json` | Schema-versioned package state and per-file inventory |
| `manifest.json` | Unique AppLocker hashes grouped by EXE/DLL, retaining all source paths and raw hashes |
| `applocker-exe.xml` | Standalone executable blocklist, with no DLL collection |
| `applocker-dll.xml` | Standalone DLL blocklist, with no executable collection |
| `applocker-exe-dll.xml` | Combined executable and DLL blocklist |
| `status.json` | Completed and rejected package counts, unique-file counts, errors, batch-limit status, and output checksums |

The server **always hashes EXEs and DLLs** for Windows. The future client can
choose executable-only enforcement without repeating downloads or hashing to
enable DLL enforcement later. PE headers identify executable images and DLLs,
including renamed files and DLL-form OCX components. Drivers are excluded.
Inventory includes the executable package itself and supported PE files in the
extracted bundle: the browser, `tor.exe`, transports such as Lyrebird and
Conjure, historical transport programs, helpers, and bundled libraries.

Each file has a raw `sha256` and a separate `applocker_sha256`. AppLocker uses
the **Authenticode** digest; the raw hash must not be substituted into its rules.
The Windows state schema is version 1, with `schema_version` and an `artifacts`
map keyed by relative archive URL. Each artifact records its URL, version,
channel, architecture, bundle type, processing timestamp, package hash, and
`files` list. Each file records `path`, `collection` (`Exe`/`Dll`), `size`,
`sha256`, and `applocker_sha256`. Manifest entries deduplicate by collection and
Authenticode digest, with a `sources` list preserving package/file provenance.

### Policy semantics and publication

Each included collection has an `Allow *` rule and explicit hash deny rules for
Everyone (`S-1-1-0`). Rule GUIDs remain stable across runs. **These are standalone
blocklist policies, not deny-only fragments.** Do not blindly merge their broad
allow rules into an existing restrictive policy. A future policy-composing
client can consume the deny records in `manifest.json` instead.

DLL enforcement is activated only if a client applies a policy containing the
DLL collection. Generating the files does not activate any client enforcement.
DLL checking can incur performance and compatibility costs. Exact copies of
libraries or helpers may also occur in unrelated applications; these hashes
block the same binary wherever it occurs, not only inside a Tor directory.

State and each output are replaced atomically. All documents are constructed
and validated before publication. `status.json` is written last, with SHA-256
checksums of the manifest and XML files, so future consumers can detect mixed
generations if a run is interrupted between file replacements. Run one writer
per data directory, as with the existing Linux deployment.

Successfully processed packages remain available even if other packages fail.
Windows processing returns a nonzero exit code for discovery, processing, or
publication failures; reaching a requested batch limit is not a failure.
Top-level failures retain previous outputs. Partial processing publishes the
accumulated successful inventory and reports errors in `status.json`. In `all`
mode, the Linux pipeline finishes and publishes first; Windows failures do not
roll back its manifest. The overall combined command then reports failure.

The server image generates files only. A separate downloadable
[Windows client script](client/windows/README.md) installs scheduled updates and
applies local AppLocker rules; it is excluded from the build context and image.
Serve these additional files using your existing static-file server. The blocklist
covers known official distributions, not modified builds or arbitrary VPNs and
third-party proxy software.

### Standalone use and local package testing

Linux standalone use still needs only the Python standard library (signing the
v2 manifest also needs `requirements.txt`). Windows
processing additionally needs Python 3.12+, the pinned dependencies, 7-Zip
(`7zz` or `7z`) for self-extracting executable packages, and `gpgv` to verify
Tor's signed checksums:

```bash
python3 -m pip install -r requirements-windows.txt
python3 hasher.py update --platform windows --data-dir ./data --max-windows-artifacts 10

python3 hasher.py test --platform windows \
  --archive tor-expert-bundle-windows-x86_64-15.0.24.tar.gz \
  --version 15.0.24 --bundle expert --data-dir ./test-data
```

Local tests use independent `local/` artifact IDs and label package architecture
as `local`. A failed local rerun preserves its previous completed record.
`test --platform all` is rejected because one archive belongs to one platform.

### Validation

```bash
python3 -m pip install -r requirements.txt -r requirements-windows.txt
python3 -m unittest discover -s tests -v
```

`tests/test_v2.py` covers the v2 format and strict parsing, signatures (tampering,
truncation, wrong key, OpenSSL interoperability), sequence/rollback and shrink
protection, Linux size recording and `backfill-sizes`, deduplication across
platforms, deb/rpm/Arch/Alpine package reading, current and archive index parsing
(snapshot.debian.org, Koji, Arch Linux Archive, old-releases.ubuntu.com),
unavailable versions, and the Windows Authenticode cache. `tests/test_peer.py`
covers the Homebrew peer (with a fake `brew`), concurrent publishers in separate
processes, lock timeouts and the producer lock. CI also builds the Homebrew peer
image, installs a real formula, signs the merged manifest with a throwaway key and
verifies it with `verify-v2` and OpenSSL.

The offline tests cover legacy Linux commands/state, Windows inventory and
hashing, separate XML collections, stable rules, batching/retries, extraction
path safety, publication failures, and package verification (real Tor checksum
lists and signatures from two signing subkeys are in `tests/fixtures/`). The CI Windows job runs
`tests/verify_applocker.ps1` in Windows PowerShell: it compares generated hashes
against native AppLocker for signed/unsigned x86/x64 EXEs and DLLs, and evaluates
the policies with `Test-AppLockerPolicy`. It also downloads fixed-version
official Browser and Expert Bundles to validate their files. It does **not**
install a policy. Pass `-TorVersion ''` to run native fixture checks without
downloading Tor packages. Image publishing waits for both CI jobs to pass.
Native comparison is required before treating Windows output as deployment
validated; Linux/container tests alone do not establish AppLocker compatibility.

## Hashgen v2 manifest (BPF LSM)

Every command ends by writing `manifest-v2.txt` (and `manifest-v2.sig` if a
signing key is configured) to the data directory. `publish-v2` writes only the
manifest. The manifest is built from the saved state of every producer, so
writing it hashes nothing again:

| State file | Producer | Rows |
|---|---|---|
| `versions.json` | main image, `--platform linux` | `elf`: Linux Tor Browser |
| `windows/versions.json` | main image, `--platform windows` | `pe`: Windows Tor Browser and Expert Bundle |
| `packages/versions.json` | main image, `--platform packages` | `elf`: distro `tor`/`arti`/transport packages |
| `homebrew/versions.json` | Homebrew peer image | `elf`: files installed by `brew install` |
 `manifest.rules`
and the Windows AppLocker outputs do not change. v1 (fapolicyd) machines keep
working during the migration.

```
hashgen-manifest 2
generated_at 2026-12-20T04:00:00Z
sequence 1797739200
count 3
elf 178360 039e223a4e75f33bd4184f940ad8c812c3a97766bc0d03c32afc61d459dcf5fb
elf 3466920 14a2b8e615be06268fba8e3e9f51252c53ed98cf9eef2e3cf0f8572f47e19760
pe 1048576 7b12092c0e3a51b933bb9bbc00c065793d356f0d201cf37c39315fdbec8d281c
```

- The file is ASCII with LF line endings, and ends with a newline. The four header lines always come in this order.
- `elf` rows are for `bprm_check_security` and `mmap_file` (`PROT_EXEC`). `pe` rows are for `file_open`.
- The size is the exact `st_size`, for the kernel's size prefilter. The SHA-256
  is of the full file contents, the same value that `bpf_ima_file_hash` gives with
  IMA set to SHA-256. For PE files it is the **raw** SHA-256 from
  `windows/versions.json`, not the Authenticode digest that AppLocker uses.
- Rows are unique and sorted by kind, size, then hash. `count` is the number of rows.
- `sequence` goes up every time the manifest is published. It is
  `max(previous + 1, unix time)`, so it keeps going up if the clock goes back or
  the previous manifest is lost.
- `manifest-v2.sig` is the raw 64-byte Ed25519 (RFC 8032) signature of the
  exact bytes of `manifest-v2.txt`.

The server keeps the previous manifest if the new one has no rows, or has fewer
rows than the previous one. State only grows, so fewer rows means data was lost.
To publish fewer rows on purpose, pass `--allow-manifest-shrink`.

### What clients must do

1. Download `manifest-v2.txt` and `manifest-v2.sig`. Verify the signature with
   the public key that is pinned on the client, **before** you parse the file.
   If verification fails, keep the current maps and try again later. (The server
   replaces the two files one after the other, so a download made between the two
   replacements fails verification once.)
2. Parse strictly. Reject the manifest if the format is wrong, if the number of
   rows differs from `count`, or if rows are unsorted or duplicated.
3. Reject it if `sequence` is lower than the last sequence you applied. An equal
   sequence is the same manifest again. Save the sequence only after the maps are
   updated.
4. Replace the BPF maps atomically. For example, fill new maps, then swap them in.

`manifest_v2.verify()` is a reference implementation of steps 1–3. To check by hand:

```bash
python3 hasher.py verify-v2 --manifest manifest-v2.txt --signature manifest-v2.sig \
  --public-key hashgen-manifest.pub [--last-sequence N]
# or with OpenSSL 3:
openssl pkeyutl -verify -pubin -inkey hashgen-manifest.pub -rawin \
  -in manifest-v2.txt -sigfile manifest-v2.sig
```

### Signing key

The server signs with one Ed25519 key, given to the container as the podman secret
`hashgen-signing-key`. Podman mounts it at `/run/secrets/hashgen-signing-key`,
where the server looks by default. Only the main image's units get the secret.
The Homebrew peer runs third-party Homebrew code and never sees it.

1. Make the key in a directory that only you can read, on a trusted machine:

   ```bash
   umask 077
   openssl genpkey -algorithm ed25519 -out hashgen-manifest.key
   openssl pkey -in hashgen-manifest.key -pubout -out hashgen-manifest.pub
   openssl pkey -pubin -in hashgen-manifest.pub -outform DER | sha256sum   # key fingerprint
   ```

2. Make an offline backup. Without it, a lost server means you must replace the
   pinned public key on every client.

   ```bash
   gpg --symmetric --cipher-algo AES256 -o hashgen-manifest.key.gpg hashgen-manifest.key
   ```

   Copy `hashgen-manifest.key.gpg` to two removable media that you store apart,
   offline. Keep the passphrase separately, for example in a password manager or
   a sealed envelope. Record the fingerprint with the backup. Check once that the
   backup decrypts (`gpg -d hashgen-manifest.key.gpg | openssl pkey -noout`).

3. Store the key as a secret for the user that runs the units, then delete the
   plaintext copy:

   ```bash
   podman secret create hashgen-signing-key hashgen-manifest.key
   shred -u hashgen-manifest.key
   ```

4. Pin `hashgen-manifest.pub` (or its fingerprint) on every `hashgen-lsm` client.
   It is safe to publish.

Never commit a key. `*.key` and `*.pem` are in `.gitignore` and `.dockerignore`.
The units in `deploy/quadlet/` mount the secret with
`Secret=hashgen-signing-key,type=mount,mode=0400`. By hand, use
`podman run --secret hashgen-signing-key ...`. Do not put the key itself in an
environment variable, because `podman inspect` shows environment variables. For
other setups, `HASHGEN_SIGNING_KEY_FILE` can name a different PEM (PKCS#8) key file.
If there is no key, the manifest is published **unsigned** with a warning, and
any old `manifest-v2.sig` is deleted. Clients reject an unsigned manifest.

To rotate the key, give clients the new public key alongside the old one first.
Then replace the secret (`podman secret rm hashgen-signing-key`, then
`podman secret create ...`) and run `systemctl --user start hashgen-manifest`.
Remove the old key from clients last. If the key is compromised, rotate at once:
the sequence continues, so clients do not need to reset rollback state.

### Migrating existing data

Linux versions hashed before v2 have hashes but no sizes. They stay in
`manifest.rules` but are left out of the v2 manifest (with a warning that gives
the count) until you run:

```bash
podman run --rm -v hashgen-data:/data ghcr.io/bruglet/hashgen:latest \
  backfill-sizes --max-linux-versions 50        # resumable; repeat until done
```

A size is taken from any other record of the same hash first. Otherwise,
`backfill-sizes` downloads the archive once and reads it as a stream: nothing is
extracted to disk. Every recorded hash must be found again, which also confirms
that the archive is the one that was hashed before. A full backfill downloads
each tracked Linux release once (about 150 MB each). Windows state already has
sizes and needs no migration. New versions get sizes automatically.

### Standalone packages (`--platform packages`)

This closes the gap where someone runs Tor in a Distrobox, Toolbox or Podman
container. The server hashes the ELF files in the x86_64 binary packages of
`tor`, `arti`, `obfs4proxy` (Fedora: `obfs4`), `lyrebird`, `snowflake-client`
(Alpine ≤ 3.22: `snowflake`) and `webtunnel`.

`update` reads the current repositories. New releases are found automatically:

| Source | Releases |
|---|---|
| Debian | oldoldstable, oldstable, stable (and their backports), testing, unstable |
| Ubuntu | every release since 18.04 that is still on archive.ubuntu.com, with `-updates`, and `devel` |
| Tor Project apt repository | each release codename and its `tor-experimental-*` suite |
| Fedora | newest two releases with `updates`, and rawhide |
| Arch Linux | core, extra |
| Alpine | newest four v3.x branches and edge (main, community; testing on edge) |

`backfill` also reads the history archives:

| Archive | What it adds | Download checked against |
|---|---|---|
| snapshot.debian.org | every Debian upload of these packages | SHA-1 (snapshot stores files by SHA-1) |
| old-releases.ubuntu.com | end-of-life Ubuntu releases, back to 2006 | SHA-256 (or SHA-1/MD5 in very old indexes) |
| Fedora Koji | every Fedora build, also on archive volumes | Koji `payloadhash` (MD5 of the RPM header and payload) |
| Arch Linux Archive | every Arch package version | HTTPS only: the archive lists no digests |
| Alpine | every v3.x branch, including end-of-life ones | control-segment SHA-1 from `APKINDEX` |

A processed package is never forgotten. Current and archived copies of the same
file have the same ID (for example `debian/pool/main/t/tor/...deb`), so neither is
downloaded twice. If an archive lists a version but no longer serves it (HTTP 404
or 410, such as a Koji build that was garbage-collected), the version is recorded
under `unavailable` and skipped from then on. This is not an error. Lookups that
never change (one Debian version's files, one Koji build's RPMs) are cached in
`packages/archive-index.json`, so a later backfill does not repeat them.
snapshot.debian.org asks clients to be gentle, so its API calls are spaced 0.5 s
apart. The first full backfill downloads about 2,000 packages. It can be stopped
and restarted with `--max-packages N`:

```bash
podman run --rm -v hashgen-data:/data ghcr.io/bruglet/hashgen:latest \
  backfill --platform packages --max-packages 300      # repeat until status shows no limit_reached
```

Repository index signatures are **not** checked (by decision): indexes come over
HTTPS, and each download is checked against the digest the index lists. Arch
Linux Archive packages rely on HTTPS alone. They are marked
`"verification": "https"`, and `packages/status.json` counts them in `https_only`.
Packages are read in memory (deb, rpm, Arch and Alpine formats), and nothing is
run. Python 3.14+ is needed for zstd.

The hashes were checked against files installed by `apk`, `apt` and `dnf` in
Alpine 3.25, Debian trixie and Fedora 45 containers. All of them matched.

### Homebrew peer container

Homebrew changes each dynamically linked ELF file (interpreter and RPATH) when
it installs a bottle, so bottle bytes never match the installed files. The
Homebrew peer (`Containerfile.homebrew`, `homebrew_hasher.py`) does what a user
does:

1. Runs `brew update`.
2. Runs `brew install --force-bottle` for `tor`, `arti`, `obfs4proxy`, `lyrebird`
   and `snowflake` in the default prefix `/home/linuxbrew/.linuxbrew`. Formulae
   that Homebrew does not have (currently `lyrebird`) are skipped.
3. Hashes the ELF files in each formula's own keg. Dependencies such as openssl
   are never hashed, because blocking them would break other Homebrew software.

Tracking rolls forward only. A formula version that is already recorded is not
installed again, and every version seen is kept in `homebrew/versions.json`.
Installed files were checked to be byte-for-byte the same in two fresh
containers. brew runs as the image's `linuxbrew` user. The script runs as
container root only to write the shared volume.

```bash
podman run --rm -v hashgen-data:/data ghcr.io/bruglet/hashgen-homebrew:latest
podman run --rm --secret hashgen-signing-key -v hashgen-data:/data \
  ghcr.io/bruglet/hashgen:latest publish-v2
```

Hashes match installs into the default prefix with a current Homebrew. An install
into another prefix, or by a much older `brew`, can differ.

### Concurrency

- Each producer writes only its own state files, by atomic rename: the main
  image writes `versions.json`, `windows/` and `packages/`, and the peer writes
  `homebrew/`. A reader never sees a partly written file.
- A producer takes a non-blocking flock before it starts: `.hashgen.lock` for the
  main image, `homebrew/.lock` for the peer. A second run of the same producer
  exits with code 75 and changes nothing. The units treat 75 as success.
- Publication holds `.manifest-v2.lock` while it reads all state, picks the
  sequence and replaces `manifest-v2.txt` and `manifest-v2.sig`. Publishers in
  different containers that share the volume run one after the other. Each one
  waits up to 30 minutes. `sequence` is strictly increasing (tested with
  concurrent publishers).
- flock works because all containers share one volume on one host. Do not put
  `/data` on NFS.

### Hashing time

- The v2 manifest is made from saved state. Nothing is hashed again.
- Windows: an Authenticode digest is computed once for each unique file content
  (raw SHA-256). Language variants and later packages that contain the same file
  use that digest again, and the cache starts with the saved state. AppLocker
  outputs are byte-for-byte the same. A package's SHA-256 is computed once, when
  it is verified.
- Packages: the SHA-256 is computed while the package downloads, and the same
  bytes listed under another release are not downloaded again.

### Deployment with Podman Quadlets

`deploy/quadlet/` has systemd units for a rootless deployment:

| Unit | Runs | When |
|---|---|---|
| `hashgen-data.volume` | the shared volume `hashgen-data` | dependency of all containers |
| `hashgen.container` + `hashgen.timer` | `update --platform all`, with the signing key | daily, 03:00 (randomized up to 45 min) |
| `hashgen-homebrew.container` + `hashgen-homebrew.timer` | the Homebrew peer, no key | daily, 06:00 (randomized up to 45 min) |
| `hashgen-manifest.container` | `publish-v2`, with the key, no network | `OnSuccess=` of the Homebrew peer, or by hand |

The main job publishes its own manifest at the end. After the peer succeeds,
`hashgen-manifest.service` signs a manifest that includes the new Homebrew rows.
That unit is ordered `After=` both producers, so if both are queued it waits
for them. The publication lock makes overlapping runs safe anyway.

```bash
# As the user that runs the service (rootless):
loginctl enable-linger "$USER"                    # run timers without a login session
podman secret create hashgen-signing-key hashgen-manifest.key && shred -u hashgen-manifest.key
mkdir -p ~/.config/containers/systemd
cp deploy/quadlet/* ~/.config/containers/systemd/
systemctl --user daemon-reload
systemctl --user enable --now hashgen.timer hashgen-homebrew.timer

# First run and history (each is resumable; repeat until done):
systemctl --user start hashgen.service
podman run --rm --secret hashgen-signing-key -v hashgen-data:/data \
  ghcr.io/bruglet/hashgen:latest backfill --platform all --max-windows-artifacts 50 --max-packages 300
podman run --rm --secret hashgen-signing-key -v hashgen-data:/data \
  ghcr.io/bruglet/hashgen:latest backfill-sizes --max-linux-versions 50
systemctl --user start hashgen-homebrew.service  # also starts hashgen-manifest.service

journalctl --user -u hashgen -u hashgen-homebrew -u hashgen-manifest
```

For a root deployment, copy the units to `/etc/containers/systemd/`, create the
secret as root, and use `systemctl` without `--user`. Serve the data directory
read-only with your existing static file server. Clients need `manifest-v2.txt`
and `manifest-v2.sig` (v2), `manifest.rules` (v1) and `windows/` (AppLocker).

`--platform all` processes Linux, Windows and standalone packages, in that
order. If one platform fails, the others still run, and the v2 manifest is
published from all saved state. The exit code is then nonzero.
