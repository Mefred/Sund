# Packet Tracer Binary Survey (initial)

Date: 2026-12-13. Target: Packet Tracer 9.0.1 (Linux AppImage).

## Environment findings [observed]

* The product ships as a single AppImage (~403 MB). The payload extracts to
  `opt/pt/` with the main binary at `opt/pt/bin/PacketTracer`.
* Main binary: ELF x86-64, PIE, **105,635,184 bytes, not stripped, with
  DWARF debug info**. This is unusually favorable for behavioral analysis:
  class and function names from the debug info are recoverable with Zword.
* The application is Qt 6-based (libQt6* shared objects ship alongside);
  a JS engine (V8 snapshot) is present, consistent with PT's
  JavaScript-programmable device/feature layer.
* Sample artifacts ship in `opt/pt/saves/` and `opt/pt/templates/`:
  `.pkt` topologies, `.pka` activities, `.ptd` device templates.

## File container observations [observed]

Byte-level inspection of shipped files (see
`docs/compatibility/pkt-format.md` for details):

* `.pkt`, `.pka`, `.ptd` all begin with high-entropy bytes — no plaintext
  header, no ZIP magic, no recognizable compression signature. Zlib
  decompression from any offset in the first 64 bytes fails.
* Conclusion: containers are encrypted (or compressed with a custom
  transform) before any structure is visible. Format mapping therefore
  requires locating the load path in the binary. No format documentation
  can be honestly written before that step.

## Analysis tooling state

* Zword imported the binary (`binary_id
  3e871b6463798076e4c26adfc2bb4820b9a7822b18bf1cdb33d949048fd3a9db`,
  x86-64 ELF, entry 0x4a9e50). The symbol/function index builds
  incrementally and persists across sessions (`zword list_store`).
* The index is *partial* (bounded): ~4.4 MB of executable bytes are
  reachable only indirectly and are not yet function-indexed; queries
  over those regions need additional passes.

## Survey findings (initial pass)

### Class inventory [decompiled — symbol table]

The binary retains C++ symbols with a `C`-prefix class convention:

* **Application/file layer**: `CAppWindow` with methods
  `fileOpenFolder(QString)`, `fileOpenZip(QString)`, `unzipPkz(QString)`,
  `fileSaveAs(QString)`, `deleteTmpPkzFiles()`; `CActivityWizard` with
  import/export network buttons; `CommonCartridgeExporter`.
* **Simulation layer**: namespace `Simulation` with `CSimulation`
  (exposes an IPC `parse`/`getApi` surface), `CSimulationPanel` (event
  list UI, uses `Traffic::CFrameInstance`), `CSimulationToolbar`.
* **Network/device layer**: `CNetwork` (held via `pt::safe_ptr<CNetwork>`,
  registered as a Qt metatype), `Device::CDeviceDescriptor`,
  `Port::CExternalPortAccessManager`, `CNetworkModuleFactory`,
  `CNetworkControllerDialog`, `CNetworkControllerRealWorld` (real-equipment
  integration).
* **Crypto**: Crypto++ is statically linked with symbols. Save files use
  `CryptoPP::EAX_Final<Twofish, true>` (`Util::encrypt<Twofish>`
  0x3a9ce90 → `Util::cipher<Twofish>` 0x3a9ec90; `Util::decrypt<Twofish>`
  0x3a9d010). Key = 16×`0x89`, IV = 16×`0x10`. Confirmed by recovering the
  EAX tag from a shipped sample: the recomputed 128-bit tag matches.
  `CNetworkFile::saveFileStream` 0x420a300 / `openFile` 0x420a9e0 wrap
  `toByteArray`/`qCompress`/`encryptPTSave` and
  `readAll`/`decryptPTSave`/`qUncompress`/`setContent`. A
  `CryptoPP::DataDecryptor<DES_EDE2, SHA1, …>` symbol exists but is **not**
  on the save path — the earlier DES-EDE2/SHA1 lead is withdrawn.
  [decompiled + confirmed empirically]

### Container handling [observed — strings + symbols]

* `.pkz` files are ZIP containers: `CAppWindow::fileOpenZip` +
  `unzipPkz(QString)` extract to a temp file named `tmpOfflineSave.pkt`
  before opening. So the *inner* `.pkt` format is the single target for
  the format reader.
* File-type filters confirm the association: `(*.pka *.pkt *.pkz)`,
  `%1 Network File (*.pkt)`, `%1 Activity (*.pkz *.pka *.pkt)`.

### Not yet located

* The `.pkt` container transform is fully mapped and verified (see
  `docs/compatibility/pkt-format.md`): Twofish-EAX (key 16×`0x89`, IV
  16×`0x10`) between an outer reverse-XOR `(n-n*i)` and an inner XOR
  `(N-i)`, wrapping `qCompress`→XML. Five shipped samples decrypt and
  inflate to well-formed `<PACKETTRACER5>` XML with matching 128-bit EAX
  tags. Remaining work is mapping the XML schema to the native model, not
  the transport.
* Simulation event-ordering internals (`Simulation::CSimulation` parse/API
  is IPC-oriented; the actual scheduler classes remain to be identified —
  maybe named differently, e.g. around `CPTPClock`, `CPTPPacket`,
  `CPTPProcess`, which look like the "PT Protocol" control plane).

## Planned survey order (next sessions)

1. **File load path (in progress)**: finish the EAX CTR / qCompress step so
   the decrypted XML can be read; then document the XML schema and wire an
   honest `.pkt` reader into `sund-compat`.
2. **Simulation core**: identify the event scheduler classes (likely near
   `Traffic::CFrameInstance` and the `Simulation` namespace internals);
   determine event ordering semantics and timing units for differential
   testing.
3. **CLI engine**: locate command tables and error rendering to compare
   our IOS interpreter's messages against the real ones.
4. **Device defaults**: recover default timers (ARP timeout, MAC aging,
   STP timers) as constants near their uses.

Each finding will be recorded with an [observed]/[decompiled]/[hypothesis]
label per `docs/re/methodology.md`.
