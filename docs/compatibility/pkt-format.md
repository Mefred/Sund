# Packet Tracer Container Format — Observations

Date: 2026-12-13. Target: Packet Tracer 9.0.1 sample files.
Provenance: byte-level inspection of files shipped inside the product's
own AppImage (`opt/pt/saves`, `opt/pt/templates`). No proprietary bytes
are reproduced here beyond 16-byte header prefixes of generic samples.

## Container types inspected [observed]

| Type | Sample count inspected | First bytes (hex) | ZIP? | Plaintext? |
|---|---|---|---|---|
| `.pkt` (topology) | several | `59 bf f4 06 …` (varies) | no | no |
| `.pka` (activity) | one | `ac 6f 00 6d …` (varies) | no | no |
| `.ptd` (device template) | several | `1a ed 56 1c …` (varies) | no | no |

Notes:

* First bytes differ between files of the same type: there is no fixed
  magic at offset 0.
* Entropy across the first kilobyte is uniformly high (no header
  structure, no length fields apparent).
* Standard zlib/gzip decompression fails at every offset 0–63.
* `.pkz` samples were not found in the shipped set (documented as
  "expected ZIP container" from public knowledge — [hypothesis]).

## Conclusions [observed]

1. `.pkt`/`.pka`/`.ptd` are encrypted (or transformed) containers; no
   structure is inspectable without the decryption path.
2. Any compatibility importer must first recover the container
   transformation — that work requires locating the loader in the binary
   (Zword), per `docs/re/pt-binary-survey.md`.
3. Sund's `sund-compat::inspect` therefore reports container statistics
   honestly and marks import as unsupported until the loader path is
   mapped.

## Ethical scope

Understanding the container format for interoperability (importing
user-created topologies) is the goal. Assessment/authorization mechanics
inside `.pka` files are out of scope and will not be bypassed.
