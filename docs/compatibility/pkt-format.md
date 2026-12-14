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

### Post-cipher obfuscation, inner XOR and compression [confirmed empirically]

The on-disk transform is composed of **two** XOR passes around Twofish-EAX
plus Qt compression. Let `n = file length`, `N = inflated-body length`
(the length of the `qCompress` stream after decryption).

Encryption (`CNetworkFile::saveFileStream`, 0x420a300):

```
xml    = QDomDocument::toByteArray()          # <PACKETTRACER5> …
qc     = qCompress(xml)                        # 4-byte BE length ‖ zlib
inner[i] = qc[i] XOR ((N - i) & 0xff)          # inner XOR loop in saveFileStream
cipher = Twofish_EAX_encrypt(inner)            # ct ‖ 16-byte tag
file[n-1-i] = cipher[i] XOR ((n - n*i) & 0xff) # outer reverse-XOR obfuscation
```

Decryption (`CNetworkFile::openFile`, 0x420a9e0):

```
cipher[i] = file[n-1-i] XOR ((n - n*i) & 0xff) # undo outer obfuscation
inner     = Twofish_EAX_decrypt(cipher)        # verify/strip trailing tag
qc[i]     = inner[i] XOR ((N - i) & 0xff)      # undo inner XOR loop
xml       = qUncompress(qc)                    # strip 4-byte length, inflate zlib
```

Notes confirmed from disassembly:

* The inner XOR loop in both `saveFileStream` and `openFile` uses the
  sequence `N, N-1, N-2, …` (byte counter starting at `N`, decremented),
  i.e. key byte `(N - i) & 0xff`.
* The outer transform (in `Util::encrypt<Twofish>` / `decrypt<Twofish>`) is
  the reversed byte order with key `(n - n*i) & 0xff`.
* `openFile` first tries to parse the raw bytes as XML (plain `.xml`);
  only if that fails does it run the decrypt → inner-XOR → `qUncompress`
  path.

**End-to-end verified:** five shipped samples of different sizes decrypt,
un-XOR and inflate to well-formed XML with root `<PACKETTRACER5>` and
`<VERSION>9.0.0.0000</VERSION>` (e.g. `8200.pkt` → 976,137 bytes). The
recomputed 128-bit EAX tag matches on every sample, so cipher, key, IV,
EAX/MAC construction, both XOR passes and compression are all confirmed.

### Decrypted XML shape [observed]

The inflated document is Packet Tracer's network XML: a `<PACKETTRACER5>`
root with `<VERSION>`, `<PIXMAPBANK>`, `<NETWORK>` → `<DEVICES>` →
`<DEVICE>`/`<ENGINE>`, links, and activity blocks. Mapping this schema to
Sund's native model is the next step; it is **not** yet implemented, so
`.pkt` *import* is still not offered. Only inspection (container detection,
decryption, and read-only XML reporting) is supported.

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
