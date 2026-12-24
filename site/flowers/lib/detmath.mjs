// Deterministic maths for everything that draws a picture (D14).
//
// JavaScript only promises the same bits on every engine for + - * / and
// sqrt (and the integer helpers floor, round, abs, min, max, imul). Math.sin,
// cos, atan2, pow, exp and log are allowed to differ between Chrome, Safari
// and Firefox in the last bit, and one bit is enough to move an edge pixel.
// These versions are built from the exact operations only, so a stall drawn
// anywhere comes out byte for byte the same. They are accurate to about
// 1e-15 relative, which is far more than any picture needs; what matters is
// that they are the same everywhere.
//
// test/stego.mjs checks that site/flowers/lib calls none of the Math
// versions, and test/stego-browser.mjs that browsers give the same bytes.

export const PI = 3.141592653589793;
export const TAU = 6.283185307179586;
const PIO2_HI = 1.5707963267948966;     // pi/2 split for range reduction
const PIO2_LO = 6.123233995736766e-17;
const PIO4 = 0.7853981633974483;

// sin and cos of r in [-pi/4, pi/4] (Taylor; enough terms for double)
function sinPoly(r) {
  const z = r * r;
  return r * (1 + z * (-1 / 6 + z * (1 / 120 + z * (-1 / 5040 + z * (1 / 362880 + z * (-1 / 39916800 + z * (1 / 6227020800 + z * (-1 / 1307674368000))))))));
}
function cosPoly(r) {
  const z = r * r;
  return 1 + z * (-1 / 2 + z * (1 / 24 + z * (-1 / 720 + z * (1 / 40320 + z * (-1 / 3628800 + z * (1 / 479001600 + z * (-1 / 87178291200 + z * (1 / 20922789888000))))))));
}
function quadrant(x) {
  const k = Math.round(x / PIO2_HI);
  const r = (x - k * PIO2_HI) - k * PIO2_LO;
  return [((k % 4) + 4) % 4, r];
}
export function sin(x) {
  if (!Number.isFinite(x)) return NaN;
  const [q, r] = quadrant(x);
  return q === 0 ? sinPoly(r) : q === 1 ? cosPoly(r) : q === 2 ? -sinPoly(r) : -cosPoly(r);
}
export function cos(x) {
  if (!Number.isFinite(x)) return NaN;
  const [q, r] = quadrant(x);
  return q === 0 ? cosPoly(r) : q === 1 ? -sinPoly(r) : q === 2 ? -cosPoly(r) : sinPoly(r);
}

// atan of t in [0, 1]: reduce to |t| <= tan(pi/8) around pi/4, then series
function atanUnit(t) {
  let off = 0;
  if (t > 0.41421356237309503) { t = (t - 1) / (t + 1); off = PIO4; }
  const z = t * t;
  let s = 0;
  for (let k = 39; k >= 1; k -= 2) s = 1 / k - z * s;
  return off + t * s;
}
export function atan(x) {
  if (Number.isNaN(x)) return NaN;
  if (x < 0) return -atan(-x);
  return x <= 1 ? atanUnit(x) : PIO2_HI - atanUnit(1 / x) + PIO2_LO;
}
export function atan2(y, x) {
  if (Number.isNaN(x) || Number.isNaN(y)) return NaN;
  if (x === 0 && y === 0) return 0;
  const ax = Math.abs(x), ay = Math.abs(y);
  let a = ay <= ax ? atanUnit(ay / ax) : PIO2_HI - atanUnit(ax / ay) + PIO2_LO;
  if (x < 0) a = PI - a;
  return y < 0 ? -a : a;
}

// exp and log: exact scaling by powers of two, series on a small remainder
const LN2_HI = 0.6931471805599453;
const LN2_LO = 2.3190468138462996e-17;
function scale2(v, k) {
  // v * 2^k, one exact halving or doubling at a time
  while (k > 0) { v *= 2; k--; }
  while (k < 0) { v *= 0.5; k++; }
  return v;
}
export function exp(x) {
  if (Number.isNaN(x)) return NaN;
  if (x > 709.7) return Infinity;
  if (x < -745) return 0;
  const k = Math.round(x / LN2_HI);
  const r = (x - k * LN2_HI) - k * LN2_LO;   // |r| <= ln2 / 2
  let s = 1, term = 1;
  for (let n = 1; n <= 22; n++) { term = (term * r) / n; s += term; }
  return scale2(s, k);
}
export function log(x) {
  if (Number.isNaN(x) || x < 0) return NaN;
  if (x === 0) return -Infinity;
  if (x === Infinity) return Infinity;
  let k = 0, m = x;
  while (m >= 2) { m *= 0.5; k++; }
  while (m < 1) { m *= 2; k--; }
  if (m > 1.4142135623730951) { m *= 0.5; k++; }   // m in [0.707, 1.414]
  const u = (m - 1) / (m + 1), z = u * u;           // log m = 2 atanh u
  let s = 0;
  for (let n = 41; n >= 1; n -= 2) s = 1 / n + z * s;
  return k * LN2_HI + (2 * u * s + k * LN2_LO);
}
export function pow(x, y) {
  if (y === 0) return 1;
  if (Number.isInteger(y) && Math.abs(y) <= 64) {
    // repeated squaring: exact operation order
    let base = y < 0 ? 1 / x : x, n = Math.abs(y), out = 1;
    while (n > 0) { if (n & 1) out *= base; base *= base; n >>= 1; }
    return out;
  }
  if (x === 0) return y > 0 ? 0 : Infinity;
  if (x < 0) return NaN;
  return exp(y * log(x));
}
export function hypot(x, y) { return Math.sqrt(x * x + y * y); }
