// The shared field: a W x H grid of C channels, stored as one flat Float32Array
// in channel-last order (idx = (y*W + x)*C + c). Channel 0 is energy
// ("sunlight"); channels 1..C-1 are information particles can write/read.
//
// The field is the ONLY medium of interaction. Particles never touch each
// other; they only read from, drain, and write to this grid.

export class Field {
  constructor(W, H, C, rng, cfg) {
    this.W = W;
    this.H = H;
    this.C = C;
    this.rng = rng;
    this.cfg = cfg;
    this.data = new Float32Array(W * H * C);
    this.tmp = new Float32Array(W * H); // scratch for energy-channel diffusion
    this.t = 0; // field age in steps, drives the seasonal light swing

    // A handful of drifting Gaussian light sources.
    this.sources = [];
    for (let i = 0; i < cfg.numSources; i++) this.sources.push(this.newSource());
  }

  newSource() {
    return {
      x: this.rng.next() * this.W,
      y: this.rng.next() * this.H,
      vx: this.rng.gauss(0, 0.3),
      vy: this.rng.gauss(0, 0.3),
      sigma: this.cfg.sourceSigma * (0.6 + this.rng.next() * 0.8),
      strength: this.cfg.sourceStrength * (0.6 + this.rng.next() * 0.8),
      life: 400 + this.rng.int(800),
    };
  }

  idx(x, y) {
    return (y * this.W + x) * this.C;
  }

  // A slow global multiplier on incoming light: summers of plenty, winters of
  // scarcity. It is pure physics (no objective) — it just keeps the fitness
  // landscape moving so a strategy tuned to today starves tomorrow. Returns 1
  // (no change) when seasons are disabled.
  seasonFactor() {
    const amp = this.cfg.seasonAmp || 0;
    const per = this.cfg.seasonPeriod || 0;
    if (amp <= 0 || per <= 0) return 1;
    return 1 + amp * Math.sin((2 * Math.PI * this.t) / per);
  }

  // Toroidal cell lookup for a continuous position.
  cell(px, py) {
    let x = Math.floor(px) % this.W;
    let y = Math.floor(py) % this.H;
    if (x < 0) x += this.W;
    if (y < 0) y += this.H;
    return this.idx(x, y);
  }

  step() {
    const { W, H, C, data } = this;
    const cfg = this.cfg;
    this.t++;
    const season = this.seasonFactor();

    // 1. Global decay so signals (and uneaten light) fade over time.
    const decay = cfg.decay;
    for (let i = 0; i < data.length; i++) data[i] *= decay;

    // 2. Light diffusion on channel 0 only, cheap 4-neighbour blur. This turns
    //    point sources into gradients that particles can climb.
    const d = cfg.diffuse;
    if (d > 0) {
      const tmp = this.tmp;
      for (let y = 0; y < H; y++) {
        for (let x = 0; x < W; x++) {
          const c = (y * W + x) * C;
          const l = (y * W + ((x - 1 + W) % W)) * C;
          const r = (y * W + ((x + 1) % W)) * C;
          const u = (((y - 1 + H) % H) * W + x) * C;
          const dn = (((y + 1) % H) * W + x) * C;
          const avg = (data[l] + data[r] + data[u] + data[dn]) * 0.25;
          tmp[y * W + x] = data[c] + d * (avg - data[c]);
        }
      }
      for (let p = 0; p < W * H; p++) data[p * C] = tmp[p];
    }

    // 3. Inject sunlight from the drifting Gaussian sources.
    for (const s of this.sources) {
      s.x = (s.x + s.vx + W) % W;
      s.y = (s.y + s.vy + H) % H;
      s.vx += this.rng.gauss(0, 0.02);
      s.vy += this.rng.gauss(0, 0.02);
      s.vx *= 0.98;
      s.vy *= 0.98;

      const rad = Math.ceil(s.sigma * 2.5);
      const inv = 1 / (2 * s.sigma * s.sigma);
      const cx = Math.round(s.x);
      const cy = Math.round(s.y);
      for (let dy = -rad; dy <= rad; dy++) {
        const yy = ((cy + dy) % H + H) % H;
        for (let dx = -rad; dx <= rad; dx++) {
          const xx = ((cx + dx) % W + W) % W;
          const g = Math.exp(-(dx * dx + dy * dy) * inv);
          data[(yy * W + xx) * C] += s.strength * season * g;
        }
      }

      if (--s.life <= 0) Object.assign(s, this.newSource());
    }
  }
}
