const engine = fetch(globalThis.sundBinary || "sund_web.wasm")
  .then((r) => r.arrayBuffer())
  .then((bytes) => WebAssembly.instantiate(bytes))
  .then((r) => r.instance.exports);
const encoder = new TextEncoder(),
  decoder = new TextDecoder();
onmessage = async ({ data: { file, ...request } }) => {
  try {
    const w = await engine;
    function copy(bytes, slot) {
      const p = w.reserve(bytes.length, slot);
      new Uint8Array(w.memory.buffer, p, bytes.length).set(bytes);
    }
    if (file) copy(new Uint8Array(file), 1);
    copy(encoder.encode(JSON.stringify(request)), 0);
    const ptr = w.dispatch();
    const reply = JSON.parse(
      decoder.decode(new Uint8Array(w.memory.buffer, ptr, w.output_size())),
    );
    if (reply.size) {
      const p = w.binary_ptr();
      const file = w.memory.buffer.slice(p, p + reply.size);
      postMessage({ request, file }, [file]);
    } else postMessage({ request, ...reply });
  } catch (e) {
    postMessage({ request, error: String(e) });
  }
};
