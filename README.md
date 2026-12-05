<div align="center">

# sealkit

**A licence key is a signed statement. This is the smallest honest way to say it.**

[![crate](https://img.shields.io/badge/rust-1.75%2B-dea584?logo=rust&logoColor=white)](Cargo.toml)
[![build](https://github.com/venteretorbullhead/sealkit/actions/workflows/build.yml/badge.svg)](https://github.com/venteretorbullhead/sealkit/actions/workflows/build.yml)
[![licence](https://img.shields.io/badge/licence-MIT-2ea44f)](LICENSE)
[![platform](https://img.shields.io/badge/platform-windows%20x64-0078d4)](#install)
[![runtime](https://img.shields.io/badge/runtime-none-brightgreen)](#install)

</div>

---

Your application ships a **public** key. A token is Ed25519 over a few bytes of JSON:
*this key, for this machine, until this time, at this tier.* Verification is one signature
check and two comparisons — **31 µs, measured**, with no network call, so the application
opens at the same speed online and offline.

The signing seed never leaves your machine.

<br>

```console
$ sealkit-cli keygen
seed    a3f1c0…   ← stays on your build machine
public  9c02b7…   ← compiled into the application

$ sealkit-cli machine
02b2dc18acd87b28d068a19e73523ad7

$ sealkit-cli issue --seed a3f1c0… --key BUYER-1 --hwid 02b2dc18… --days 30 --tier pro
eyJrZXkiOiJCVVlFUi0xIiwiaHdpZCI6Ii4uLiJ9.pXk…

$ sealkit-cli check … --public 9c02b7…
valid
  key     BUYER-1
  tier    pro
  expires 1799071974
```

<br>

## The problem with the obvious answer

Every hosted licensing service does the same thing: your software asks a server, the server
says yes. It works. It also means:

- a server you now operate, patch and pay for;
- a startup path that fails when the network does, or when the vendor has an outage;
- every launch is a phone call you did not ask for.

For a desktop tool sold to a few hundred people, that is a lot of machinery for the answer
to a question that fits in 203 bytes.

## What this does instead

| | Hosted service | sealkit |
|---|---|---|
| Startup cost | network round trip | **31 µs** |
| Works offline | no | yes |
| Server to run | yes | none |
| Signing key on the client | n/a | never |
| Revocation | instant | needs the panel |
| Token size | — | 203 bytes |

The one thing you give up is revocation: an offline token cannot be un-issued. That is a
real trade, not a footnote — which is why short expiry dates exist, and why the paid panel
is a separate product rather than a requirement.

<br>

## Install

**Rust**

```console
$ cargo add sealkit
```

**Everything else** — drop `sealkit.dll` and `include/sealkit.h` next to your binary. Four
functions, documented in the header, no runtime, no installer.

```c
int32_t rc = sealkit_verify(token, PUBLIC_KEY, machine_id, now, 3600, tier, sizeof tier);
if (rc != 0) {
    /* sealkit_strerror(rc) — "token expired", "bound to another machine", … */
}
```

| File | What it is |
|---|---|
| `sealkit.dll` — 369 KB | the library, C ABI |
| `sealkit-cli.exe` — 380 KB | seller tool: keygen, issue, check, machine |
| `include/sealkit.h` | the four functions |

Worked examples: [C++](examples/example.cpp) · [Python](examples/verify.py) · [benchmark](examples/bench.rs)

<br>

## What is inside a token

```text
eyJrZXkiOiJCVVlFUi0xIiwiaHdpZCI6IjAyYjIiLCJ0aWVyIjoicHJvIiwiZXhwIjoxNzk5MDcxOTc0fQ . pXk…
└──────────────────────── claims JSON, base64url ────────────────────────────┘   └ signature ┘
```

The signature covers the raw JSON, so re-encoding the claims breaks it. There is no header,
no algorithm field, no `alg: none` to negotiate down to.

| Field | Meaning |
|---|---|
| `key` | the licence key you gave the buyer |
| `hwid` | 32 hex machine id, or empty for an unbound token |
| `exp` | unix seconds; the token is dead after this |
| `tier` | free-form string; your application decides what it unlocks |

## Machine id

`MachineGuid` + the CPU brand string, SHA-256, first 16 bytes, hex. Stable across reboots,
changes when the machine is rebuilt — which is what you want when a key is bound to one
computer. If neither can be read the call fails; a constant would bind every such machine
to the same identity.

<br>

## What verification stops, and what it does not

**Stops**

- editing a token — the signature covers the bytes
- copying it to another machine — the hwid is inside the signed payload
- using it after `exp`
- minting your own — that needs the seed, which is not on the client

**Does not stop**

- patching the binary to skip the check. Nothing local can. If that matters, put something
  the cracker actually needs behind a server, and accept that the offline path is gone for
  that feature.

Being clear about this costs nothing and saves an argument later.

<br>

## Numbers

```
verify              31.3 µs
token               203 bytes
machine id          32 hex chars
C functions         4
runtime deps        0
dll                 369 KB
library             900 lines
```

Reproduce the timing yourself:

```console
$ cargo run --release --example bench
```

## Build

```console
$ cargo build --release
```

Two dependencies that matter: `ed25519-dalek` for RFC 8032 signatures, `winreg` for the
machine id. Everything else is `serde`, `hex` and `base64`.

<br>

## FAQ

**Can a user just delete the token file and run?**
Not if the check gates something. The library tells you *yes* or *no*; what you do with the
answer is the application's design.

**What happens when the clock is rolled back?**
`verify` takes `now` as an argument. Pass a stored timestamp you refuse to go below, and a
clock roll-back is a refusal rather than a free extension.

**Why not a JWT?**
JWTs carry an algorithm field the verifier is expected to trust. That field has produced
more CVEs than the rest of the format combined. This has no field to trust.

**Is the panel required?**
No. The library is the whole product until you need revocation.

<br>

## Licence

MIT. Commercial software, closed source, whatever you are shipping — it is fine.

---

**panel** — hosted key management, revocation, per-buyer issuance — is the paid part, and it
is optional. [Buy it for $29](https://buy.polar.sh/polar_cl_PTeXORKLRNXy2LZa17zylqOkmdxpwOgGbQDoF4JA9yr). Everything above works without it.
