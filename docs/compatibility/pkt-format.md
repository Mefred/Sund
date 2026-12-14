# Packet Tracer Container Format — Observations

Date: 2026-12-13. Target: Packet Tracer 9.0.1 (Linux AppImage).
Provenance: byte-level inspection of files shipped inside the product's
own AppImage (`opt/pt/saves`, `opt/pt/templates`), plus symbols, DWARF and
disassembly recovered from `opt/pt/bin/PacketTracer` with Zword. No
proprietary bytes are reproduced here beyond short generic prefixes.

## Container types inspected [observed]

| Type | Samples inspected | First bytes (hex) | ZIP? | Plaintext? |
|---|---|---|---|---|
| `.pkt` (topology) | 299 shipped samples | varies, no fixed magic | no | no |
| `.pka` (activity) | several | varies | no | no |
| `.ptd` (device template) | several | varies | no | no |

Notes:

* First bytes differ between files of the same type: no fixed magic at 0.
* Entropy across the file is uniformly high (≈7.95 bits/byte over 4 KiB).
* No zlib/gzip/ZIP header appears at offset 0 of any sample.
* `.pkz` samples were not found in the shipped set; `unzipPkz` renames
  `.pkz`→`.zip` and shells out to an external helper, so `.pkz` really is a
  ZIP wrapper around a saved `.pkt` (`tmpOfflineSave.pkt`). [observed]

## Save/load pipeline [decompiled — symbol + callee evidence]

`CNetworkFile::saveFileStream` (0x420a300) calls, in the save path:

1. `QDomDocument::toByteArray()` — serialised network XML
2. `qCompress()` — Qt compression (4-byte big-endian length ‖ zlib stream)
3. `Util::encryptPTSave()` — Twofish-EAX + byte obfuscation

`CNetworkFile::openFile` (0x420a9e0) calls, in the load path:

1. `QFile::readAll()`
2. `Util::decryptPTSave()` — reverse obfuscation + Twofish-EAX
3. `qUncompress()` — Qt decompression
4. `QDomDocument::setContent()` — parse XML

`CActivityFile::saveFileStream` / `openFile` use the same crypto calls.

## Cipher parameters [confirmed empirically]

The file transform is `CryptoPP::EAX_Final<Twofish, true>` via
`Util::encrypt<Twofish>` (0x3a9ce90) → `Util::cipher<Twofish>` (0x3a9ec90):

* key = 16 bytes, each `0x89`
* nonce/IV = 16 bytes, each `0x10`
* set with `SimpleKeyingInterface::SetKeyWithIV(key, 16, iv, 16)`
* EAX MAC is computed over ciphertext (`AuthenticationIsOnPlaintext() == false`)

EAX domain separation (standard EAX, matching Crypto++ `eax.cpp`):

```
N  = CMAC(key, 0^16 || nonce)
H  = CMAC(key, block 0x00..01)          # empty header/AAD
C' = CMAC(key, block 0x00..02 || ciphertext)
tag = N XOR H XOR C'
```

Ciphertext is `EAX_CTR(key, N) XOR message`; Crypto++ derives the CTR
counter from `N` (big-endian increment).

### Post-cipher obfuscation [confirmed empirically]

After EAX the output (ciphertext ‖ 16-byte tag) is written reversed with a
position-dependent XOR. With `n = file length` and `0 <= i < n`:

```
file[n-1-i] = cipher[i] XOR ((n - n*i) mod 256)
```

Decryption reverses this: `cipher[i] = file[n-1-i] XOR ((n - n*i) mod 256)`.
The 16-byte EAX tag is the **last** 16 bytes of the recovered `cipher`.

**Tag verification confirmed:** for shipped sample
`01 Networking/8200/8200.pkt` (65,153 bytes) the recomputed EAX tag equals
the recovered trailing 16 bytes (a 128-bit match, so the cipher, key, IV,
EAX/MAC construction and obfuscation are all correct).

## Current status of the inner format [open]

The load path tells us the decrypted plaintext *should* be a `qCompress`
stream (first 4 bytes big-endian uncompressed length, then `0x78 0x9c …`).
The independently re-derived EAX decryption currently yields a high-entropy
body that does **not** begin with a qCompress/zlib header (and does not
decompress with zlib/raw-deflate/gzip/bz2/lzma/zstd at offsets 0–16).

Because the EAX tag already proves the ciphertext and key are correct, the
only undetermined variable is the CTR counter convention. This is being
resolved by differential testing against a locally built upstream Crypto++
(ground truth) rather than by guesswork. Until that comparison succeeds and
the resulting qCompress stream inflates to XML, `.pkt` import remains
**unsupported**:

* `sund-compat::inspect` reports container statistics and the confirmed
  transform, and marks import as unsupported.
* No claim of `.pkt`/`.pka`/`.ptd` import support is made anywhere.

## Other cipher paths (not used for save files) [decompiled]

* `Util::encryptPKCSave` / `decryptPKCSave` — Serpent-EAX, key `0xab`,
  IV `0x23`; these wrappers have no indexed callers.
* `Util::encryptPta` / `decryptPta` — Serpent-EAX (`0xab`/`0x23`).
* `Util::encryptLog` / `decryptLog` — Twofish-EAX (`0xba`/`0xbe`).
* A `CryptoPP::DataDecryptor<DES_EDE2, SHA1, …>` symbol is present in the
  binary but is **not** on the save path (earlier DES-EDE2 lead withdrawn).

## Ethical scope

Understanding the container format for interoperability (importing
user-created topologies) is the goal. Assessment/authorization mechanics
inside `.pka` files are out of scope and will not be bypassed.
