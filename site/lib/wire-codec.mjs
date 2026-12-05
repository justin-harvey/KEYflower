// wire-codec.mjs — the byte plumbing shared by every QR transport skin.
//
// gzip/gunzip (native Compression Streams — Node 24 + modern browsers, no dep) and
// a byte-faithful base64 (btoa/atob are latin1, so bytes map 1:1). The indexed path
// (qr-transport.mjs) and the fountain path (qr-fountain.mjs) both lean on these;
// keeping one copy stops the two skins drifting on the parts that must agree.
//
// Pure: no DOM, no vendored code — round-trips headlessly under Node too.

async function pipeThrough(bytes, transform) {
  const writer = transform.writable.getWriter();
  writer.write(bytes);
  writer.close();
  const reader = transform.readable.getReader();
  const chunks = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
  }
  let len = 0;
  for (const c of chunks) len += c.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}

export const gzip = (b) => pipeThrough(b, new CompressionStream("gzip"));
export const gunzip = (b) => pipeThrough(b, new DecompressionStream("gzip"));

export function bytesToB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function b64ToBytes(b64) {
  const s = atob(b64);
  const bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
  return bytes;
}
