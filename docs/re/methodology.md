# Reverse-Engineering Methodology

## Goals and ground rules

Sund reverse-engineers Cisco Packet Tracer to understand *behavior* —
file formats, simulation semantics, device behavior, CLI responses — and
reimplements that behavior independently in Rust. The reference is
behavioral, not architectural: we do not translate decompiled C++ into
Rust.

Rules:

1. **No proprietary material in the repository.** Binaries, decompiled
   code, extracted assets, and credentials stay outside the repo (the
   local analysis area is `~/.sund-re/`). Only *documented findings* —
   behavioral descriptions, byte-level format observations, and
   generalizations — are committed, clearly marked with provenance.
2. **Distinguish evidence from inference.** Every RE-derived statement in
   `docs/` carries a confidence label:
   * **[observed]** — verified by direct experiment (byte inspection,
     running the product, controlled probes).
   * **[decompiled]** — read from the binary's code/data; not yet probed
     dynamically.
   * **[hypothesis]** — inference from evidence; needs validation.
3. **Prefer controlled experiments.** Wherever a question can be answered
   by running Packet Tracer and observing (e.g. "does the first ping
   succeed while ARP resolves?"), do that before or after decompiling.
4. **No bypassing.** Licensing, authentication, and protected assessment
   controls are not circumvented, and activity evaluation is tested only
   with independently created fixtures.
5. **Standards first.** Where behavior matches a public standard
   (IEEE, RFC), cite the standard rather than the binary.

## Tooling

* **Zword** (local binary analysis): imports the Packet Tracer binary,
  builds function indexes, decompiles, and traces. Packet Tracer 9.0.1
  (Linux, x86-64) ships **with DWARF debug info and symbols**, which makes
  class/function names recoverable and dramatically increases the value of
  static analysis.
* **Byte-level artifact inspection**: Packet Tracer ships many `.pkt`,
  `.pka`, `.ptd` sample files inside its AppImage; their headers are
  inspectable without any decompilation (see
  `docs/compatibility/pkt-format.md`).
* **Behavioral probes**: scripted interactions with a running Packet
  Tracer instance (where licensing terms permit local use) to capture
  observable behavior: ping timings, ARP behavior, CLI error text.

## Workflow for a compatibility question

1. Define the observable question precisely ("what does the switch do
   when it receives a tagged frame on an access port?").
2. Check public standards first.
3. Attempt a controlled experiment with the product.
4. If the behavior is not observable or not reproducible, locate the
   relevant code with Zword: strings → functions → decompilation →
   focused reading of the specific decision.
5. Record the finding with its confidence label and provenance (binary
   version, function/class names — but not code listings).
6. Implement independently; add a differential test when a fixture can be
   produced legitimately.

## Session log discipline

Each development session appends findings to `docs/re/findings-*.md` with
date, target version, and method. Findings graduate from `[hypothesis]` to
`[observed]` only after an experiment.
