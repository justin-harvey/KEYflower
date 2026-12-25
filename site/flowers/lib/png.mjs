// PNG in and out without the browser's canvas (D14).
//
// A canvas is not a faithful container: Brave adds small noise to every
// canvas read and to canvas.toBlob's PNG ("farbling"), and other browsers
// may colour-manage. The stall picture is the message, so it never passes
// through one: encodePng writes our RGBA straight into a PNG, decodePng reads
// one straight back. Compression is the platform's own zlib
// (CompressionStream / DecompressionStream, in every current browser and in
// Node 18+), which is lossless by definition; only the pixels matter, not
// whether two encoders pick the same bytes.
//
// encodePng writes 8-bit RGB (the stall has no transparency). decodePng
// reads what any lossless re-save might produce: 8-bit greyscale, RGB,
// palette, grey + alpha and RGBA, every filter type, no interlacing.

const SIG = [137, 80, 78, 71, 13, 10, 26, 10];

const CRC = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
function crc32(bytes, start = 0, end = bytes.length) {
  let c = 0xffffffff;
  for (let i = start; i < end; i++) c = CRC[(c ^ bytes[i]) & 255] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

async function deflate(bytes) {
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream("deflate"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

// A PNG is somebody else's file. Its header says exactly how many bytes the
// pixels take, so unpacking stops there: a few kilobytes that would unpack to
// gigabytes cost no more than an honest picture of that size.
async function inflate(bytes, size) {
  const out = new Uint8Array(size);
  const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("deflate")).getReader();
  let at = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (at + value.length > size) throw pngError("PNG holds more data than its size allows");
      out.set(value, at);
      at += value.length;
    }
  } catch (e) {
    reader.cancel().catch(() => {});
    throw e?.code === "STEGO_PNG" ? e : pngError("PNG image data is damaged");
  }
  if (at < size) throw pngError("PNG image data is short");
  return out;
}

// Four times the largest stall (9 bouquets, about 10 million pixels), and
// enough for a phone screenshot or a scaled copy.
export const MAX_PNG_PIXELS = 40_000_000;

function paeth(a, b, c) {
  const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
  return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
}

/** RGBA pixels ({ width, height, data }) to PNG bytes (Uint8Array). */
export async function encodePng({ width, height, data }) {
  const bpp = 3, stride = width * bpp;
  const raw = new Uint8Array((stride + 1) * height);
  let prev = new Uint8Array(stride), line = new Uint8Array(stride);
  const trial = new Uint8Array(stride), best = new Uint8Array(stride);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const o = (y * width + x) * 4;
      line[x * 3] = data[o]; line[x * 3 + 1] = data[o + 1]; line[x * 3 + 2] = data[o + 2];
    }
    // per row the filter with the smallest sum of absolute values (libpng's rule)
    let bestF = 0, bestSum = Infinity;
    for (const f of [0, 1, 2, 4]) {
      let sum = 0;
      for (let i = 0; i < stride; i++) {
        const a = i >= bpp ? line[i - bpp] : 0, b = prev[i], c = i >= bpp ? prev[i - bpp] : 0;
        const v = (line[i] - (f === 0 ? 0 : f === 1 ? a : f === 2 ? b : paeth(a, b, c))) & 255;
        trial[i] = v;
        sum += v < 128 ? v : 256 - v;
      }
      if (sum < bestSum) { bestSum = sum; bestF = f; best.set(trial); }
    }
    raw[y * (stride + 1)] = bestF;
    raw.set(best, y * (stride + 1) + 1);
    [prev, line] = [line, prev];
  }
  const idat = await deflate(raw);
  const chunks = [];
  const chunk = (type, body) => {
    const out = new Uint8Array(12 + body.length);
    const dv = new DataView(out.buffer);
    dv.setUint32(0, body.length);
    for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
    out.set(body, 8);
    dv.setUint32(8 + body.length, crc32(out, 4, 8 + body.length));
    chunks.push(out);
  };
  const ihdr = new Uint8Array(13);
  const hv = new DataView(ihdr.buffer);
  hv.setUint32(0, width); hv.setUint32(4, height);
  ihdr[8] = 8; ihdr[9] = 2; // 8-bit RGB, deflate, adaptive filtering, no interlace
  chunk("IHDR", ihdr);
  chunk("IDAT", idat);
  chunk("IEND", new Uint8Array(0));
  const total = SIG.length + chunks.reduce((s, c) => s + c.length, 0);
  const png = new Uint8Array(total);
  png.set(SIG, 0);
  let off = SIG.length;
  for (const c of chunks) { png.set(c, off); off += c.length; }
  return png;
}

function pngError(msg) {
  const e = new Error(msg);
  e.code = "STEGO_PNG";
  return e;
}

/** PNG bytes (Uint8Array or ArrayBuffer) to RGBA pixels ({ width, height, data }). */
export async function decodePng(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (bytes.length < 8 || SIG.some((v, i) => bytes[i] !== v)) throw pngError("not a PNG file");
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let off = 8, width = 0, height = 0, depth = 0, type = -1, interlace = 0, palette = null, trns = null;
  const idat = [];
  while (off + 12 <= bytes.length) {
    const len = dv.getUint32(off);
    const kind = String.fromCharCode(bytes[off + 4], bytes[off + 5], bytes[off + 6], bytes[off + 7]);
    const body = bytes.subarray(off + 8, off + 8 + len);
    if (off + 12 + len > bytes.length) throw pngError("truncated PNG");
    if (crc32(bytes, off + 4, off + 8 + len) !== dv.getUint32(off + 8 + len)) throw pngError(`bad checksum in ${kind}`);
    if (kind === "IHDR") {
      if (len !== 13 || off !== 8) throw pngError("bad PNG header");
      const h = new DataView(body.buffer, body.byteOffset, body.byteLength);
      width = h.getUint32(0); height = h.getUint32(4); depth = body[8]; type = body[9]; interlace = body[12];
    } else if (kind === "PLTE") palette = body.slice();
    else if (kind === "tRNS") trns = body.slice();
    else if (kind === "IDAT") idat.push(body);
    else if (kind === "IEND") break;
    off += 12 + len;
  }
  const channels = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[type];
  if (!width || !height || !channels) throw pngError("unsupported PNG colour type");
  if (depth !== 8) throw pngError("only 8-bit PNGs are supported");
  if (interlace) throw pngError("interlaced PNGs are not supported");
  if (type === 3 && !palette) throw pngError("palette PNG without a palette");
  if (width * height > MAX_PNG_PIXELS) throw pngError("the picture is too large");
  const joined = new Uint8Array(idat.reduce((s, c) => s + c.length, 0));
  { let o = 0; for (const c of idat) { joined.set(c, o); o += c.length; } }
  const bpp = channels, stride = width * bpp;
  const raw = await inflate(joined, (stride + 1) * height);
  const data = new Uint8ClampedArray(width * height * 4);
  let prev = new Uint8Array(stride), line = new Uint8Array(stride);
  for (let y = 0; y < height; y++) {
    const f = raw[y * (stride + 1)], src = y * (stride + 1) + 1;
    for (let i = 0; i < stride; i++) {
      const a = i >= bpp ? line[i - bpp] : 0, b = prev[i], c = i >= bpp ? prev[i - bpp] : 0;
      const p = f === 0 ? 0 : f === 1 ? a : f === 2 ? b : f === 3 ? (a + b) >> 1 : f === 4 ? paeth(a, b, c) : -1;
      if (p < 0) throw pngError("unknown PNG filter");
      line[i] = (raw[src + i] + p) & 255;
    }
    for (let x = 0; x < width; x++) {
      const o = (y * width + x) * 4;
      if (type === 2 || type === 6) { data[o] = line[x * bpp]; data[o + 1] = line[x * bpp + 1]; data[o + 2] = line[x * bpp + 2]; data[o + 3] = type === 6 ? line[x * 4 + 3] : 255; }
      else if (type === 0 || type === 4) { data[o] = data[o + 1] = data[o + 2] = line[x * bpp]; data[o + 3] = type === 4 ? line[x * 2 + 1] : 255; }
      else {
        const k = line[x];
        if (3 * k + 2 >= palette.length) throw pngError("palette index out of range");
        data[o] = palette[3 * k]; data[o + 1] = palette[3 * k + 1]; data[o + 2] = palette[3 * k + 2];
        data[o + 3] = trns && k < trns.length ? trns[k] : 255;
      }
    }
    [prev, line] = [line, prev];
  }
  return { width, height, data };
}
