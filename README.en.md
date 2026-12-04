# fnsync-linux

An **unofficial Linux client for fnOS Sync** (飞牛同步). It computes `x-sign` itself, performs the
X25519 handshake, and supports real byte-level resumable uploads — no Windows client, no browser
extension, no relay.

![main window](deliverables/gui-main.png)

## Disclaimer

- Not affiliated with, authorized by, or endorsed by the fnOS/Feiniu vendor.
- Every protocol detail here was recovered by black-box analysis of the official Windows client
  `fn-sync_0.2.3` and the NAS-side `sync_server` (packets, logs, strings, differential probing).
  No vendor binaries are distributed; `artifacts/` is git-ignored.
- Intended for interoperability research and for your **own** NAS and account. Use at your own risk.
- Licensed GPL-3.0-or-later, see [LICENSE](LICENSE).

## What works

| Capability | Status |
|---|---|
| Login + self-computed `x-sign` (ChaCha20-Poly1305 wrapped) | verified |
| X25519 handshake, session key over `wss://NAS:5667/sync/event/register` | verified |
| `travel` manifest (decrypt + parse) | verified |
| Download via `gendiff`, atomic `.lnxpart` commit | verified |
| Upload via `genapply` (chunked, `x-offset`/`x-fmtime`/`x-version`) | verified |
| **Byte-level resumable upload** — checksum is `md5(last 4096 bytes of uploaded prefix)` | verified |
| Directory creation via `gendir` (empty folders included) | verified |
| Delete with a guard (refuses > 5 files or > 20% of the tree) | verified |
| WebSocket event channel (`AddWatch` + `NasEvent`, reconnect with backoff) | verified |
| two-way / upload-only / download-only, conflict copies | verified |
| Filters (size range, dotfiles, extensions, path prefixes) | verified |
| On-demand sync (pull individual files or a subtree from the GUI) | verified |
| Progress reporting with a resume marker | verified |

Known gaps: no post-upload read-back verification, no resumable download, no permission/xattr/
symlink sync, directory deletes are not propagated, selective sync is a prefix list rather than a
checkbox tree, no multi-device discovery.

## Install

```bash
# no NAS yet? offline self-check first
pipx run --spec git+https://github.com/CMD128/fnsync-cli fnsync demo

pipx install git+https://github.com/CMD128/fnsync-cli-cli
cp config.example.json config.json && $EDITOR config.json
fnsync serve --config config.json      # http://127.0.0.1:8787/
```

Requires Python >= 3.10 on Linux, with `5666` (login) and `5667` (data/events) reachable on the NAS.

**Never reuse a `connid` that the official client is using.** The server treats `connid` as the
client-instance identity; a collision makes both sides evict each other and every later request
fails with `494 decrypt_http_header_u8: Decryption failed`. `connid` is auto-generated and cached in
`~/.lnxsync/client.json`.

## Tests

```bash
pip install -e ".[dev]"
pytest                 # 93 tests, no network
fnsync demo            # offline self-check
```

Real-device scripts live in `lab/oracle/` and require your own NAS.

## Docs

Chinese protocol notes are in [`docs/`](docs/); the engineering log with evidence is in
[STATUS.md](STATUS.md).
