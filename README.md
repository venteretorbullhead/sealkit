# sealkit

**Offline licence tokens bound to a machine.** One small library, no server round trip, no
monthly fee.

[![crate](https://img.shields.io/badge/rust-2021-orange)](Cargo.toml)
[![dll](https://img.shields.io/badge/windows-x64-0078d4)](#build)
[![licence](https://img.shields.io/badge/licence-MIT-2ea44f)](LICENSE)

Your application ships a **public** key. A token is a signed statement: this key, for this
machine, until this time, at this tier. Verification is a signature check and two compares
— no network call, so the application starts at the same speed online and offline.

The signing seed never leaves your machine.

```text
$ sealkit-cli keygen
seed    a3f1...64 hex
public  9c02...64 hex

$ sealkit-cli machine
02b2dc18acd87b28d068a19e73523ad7

$ sealkit-cli issue --seed a3f1... --key BUYER-1 --hwid 02b2dc18... --days 30 --tier pro
eyJrZXkiOiJCVVlFUi0xIiwiaHdpZCI6IjAyYjJkYzE4IiwidGllciI6InBybyIsImV4cCI6MTc5OTA3MTk3NH0.pXk...

$ sealkit-cli check eyJrZXki... --public 9c02...
valid
  key     BUYER-1
  tier    pro
  hwid    02b2dc18acd87b28d068a19e73523ad7
  expires 1799071974
```

## Why

Most licensing services want a subscription and a live connection. For a desktop tool sold
to a few hundred people, that is a server you have to keep up, and a startup path that
fails when the network does.

A signed token removes both. Revocation is the one thing you give up, which is why the
paid panel exists: it hands out short-lived tokens and refuses to renew the ones you
cancelled. If you never revoke, you never need the panel, and the free library is the whole
product.

## Install

Rust:

```toml
[dependencies]
sealkit = { path = "sealkit" }
```

Everything else: copy `sealkit.dll` and `include/sealkit.h` next to the binary. The API is
four functions, documented in the header.

```c
int32_t rc = sealkit_verify(token, PUBLIC_KEY, machine_id, now, 3600, tier, sizeof tier);
if (rc != 0) { /* sealkit_strerror(rc) says why */ }
```

Worked examples: [`examples/example.cpp`](examples/example.cpp),
[`examples/verify.py`](examples/verify.py).

## What is in a token

Two base64url segments, joined by a dot:

```text
eyJrZXkiOiJCVVlFUi0xIiwiaHdpZCI6IjAyYjIiLCJ0aWVyIjoicHJvIiwiZXhwIjoxNzk5MDcxOTc0fQ . pXk...
        claims JSON                                                          Ed25519
```

The signature covers the raw JSON, so re-encoding the claims breaks it.

| Field | Meaning |
|---|---|
| `key` | the licence key you gave the buyer |
| `hwid` | 32 hex machine id, or empty for an unbound token |
| `exp` | unix seconds; the token is dead after this |
| `tier` | free-form; your application decides what it unlocks |

## Machine id

`MachineGuid` + the CPU brand string, hashed with SHA-256, first 16 bytes, hex. Stable
across reboots, changes when the machine is rebuilt — which is the behaviour you want when
a key is bound to one computer.

If neither value can be read, `sealkit_machine_id` returns an error rather than a constant.
A silent constant would bind every such machine to one identity.

## What verification does and does not stop

Stops: editing the token, moving it to another machine, using it after `exp`, using a token
signed by anyone else.

Does not stop: patching the binary to skip the check. Nothing local can. If that matters,
put something the cracker needs behind the server — and accept that the offline path is
gone for that feature.

## Build

```console
$ cargo build --release
```

Produces `sealkit.dll` (for C, C++, C#, Python, anything with FFI) and `sealkit.exe` (the
seller tool). Two dependencies that matter: `ed25519-dalek` for signatures, `winreg` for
the machine id.

## Licence

MIT. Use it in commercial software, closed source included.

---

**Panel** — hosted key management, revocation, per-buyer issuance, webhook on purchase —
is a separate product. Everything in this repository works without it.
