// The World ties the field and the particle population together and advances
// the whole simulation one tick at a time. Selection is purely intrinsic:
// nothing scores particles. They persist only by keeping energy > 0 and
// replicate only when they have managed enough surplus to pay for a child.

import { Field } from "./field.js";
import { makeRng } from "./rng.js";
import {
  randomGenome,
  mutate,
  forward,
  inputSize,
  OUT,
  N_OUT,
} from "./genome.js";

export const DEFAULT_CFG = {
  // Field
  W: 128,
  H: 128,
  channels: 8,
  decay: 0.985,
  diffuse: 0.08,
  numSources: 3,
  sourceSigma: 7,
  sourceStrength: 0.35,

  // Seasons: a slow global swing in incoming light so the landscape never
  // settles. seasonAmp 0 (or seasonPeriod 0) disables it.
  seasonPeriod: 4000, // field-steps per full summer→winter→summer cycle
  seasonAmp: 0.4, // fractional light swing (±40%): range ~[0.6, 1.4]×

  // Controller
  hidden: 16,

  // Population
  initPop: 300,
  maxPop: 2500,
  startEnergy: 50,

  // Energy economy
  metabolic: 0.3, // flat cost of being alive, per tick (sets carrying capacity)
  moveCost: 0.03, // cost multiplier on acceleration^2
  absorbMax: 1.2, // cap on how much a particle can absorb per tick
  absorbDrain: 0.6, // fraction of the cell's energy removed when absorbing
  writeCost: 0.4, // cost multiplier on signal deposited
  writeScale: 1.5, // how much signal a full write deposits
  accelScale: 0.4,
  drag: 0.93, // momentum persistence: higher = smoother gliding, less jitter
  maxSpeed: 3,
  // Steering inertia: fraction of the controller's commanded thrust adopted per
  // tick. <1 means a cell eases into a new heading over several ticks (like a
  // real microswimmer) instead of snapping, which is what kills the per-tick
  // twitchiness. 1 = old instantaneous behavior.
  steerSmooth: 0.2,

  // Adhesion (M1 cohesion). A daughter that chooses to adhere stays bound to
  // its parent's body by a soft spring toward adhereRest, with short-range
  // repulsion so cells don't collapse to a point. This force is PASSIVE and
  // UNCHARGED in M1 (it is not added to the metabolic move cost): the milestone
  // makes bodies POSSIBLE, not yet profitable — organismal payoff arrives in
  // M2/M3. The spring is zero for singleton cells, so solitary dynamics are
  // unchanged. A bonded cell that drifts past adhereRange from ALL its kin has
  // physically left the body and detaches to its own organism.
  adhereRest: 3, // equilibrium spacing between bonded cells (grid units)
  adhereRange: 8, // bond search/break radius (> maxSpeed so a bond survives one
  // tick of motion; past it a stretched bond snaps and the cell detaches)
  adhereK: 0.3, // attraction stiffness (accel per grid-unit of over-stretch)
  adhereRepel: 2, // below this spacing bonded cells push apart
  adhereRepelK: 0.6, // repulsion stiffness
  adhereDamp: 0.3, // spring-damper: fraction of relative velocity along the bond
  // cancelled per tick, so kin stop flying apart (without it maxSpeed snaps bonds)
  adhereMax: 1.5, // clamp on total adhesion accel applied per cell per tick

  // Coupling (M2 division of labor). Bonded kin now sense one another and can
  // move energy between them, so an edge "forager" in good light can feed an
  // interior cell that can't harvest enough alone — the thing that makes a body
  // worth more than its cells apart. SHARE (evolvable output) sets the fraction
  // of a cell's energy pushed to in-range body-mates each tick; the transfer is
  // EXACTLY zero-sum minus shareLoss (a junction cost — energy destroyed, never
  // created), so no cell can manufacture energy by sharing or hoarding. SIGNAL
  // (evolvable output) is a short-range contact signal each cell emits to its
  // kin (read next tick), a juxtacrine channel for coordinating roles, separate
  // from the diffusing field. Both are selected, not imposed: a padded pre-M2
  // genome shares nothing and stays silent until mutation wires the new outputs.
  // Sensing + sharing reuse the M1 _orgMembers body scan, so cost stays low.
  shareMax: 0.1, // max fraction of a cell's energy shared per tick at full SHARE
  shareLoss: 0.1, // junction loss: fraction of each transfer destroyed (a cost)
  kinCountNorm: 8, // normalizer for the bonded-kin-count RNN input

  // Reproduction
  replicateThreshold: 100, // surplus needed before a split is even attempted
  replicateOverhead: 12, // thermodynamic cost of a split (child amount is evolved)
  maxEnergy: 300, // hard cap: no unbounded banking, so surplus must be spent

  // Organismal fitness (M3). The crux: adhesion + sharing alone still let a
  // cheater win (hog energy, shed attachment). These two OPTIONAL regimes change
  // the reproduction economics so a cooperative body can out-reproduce greedy
  // singletons — still through the energy account, never an imposed score. Both
  // default OFF (budEnabled false, sizeOverheadK 0) so runs stay comparable; flip
  // one on (like seasonAmp) and see which lets multicellularity rise and hold.
  //
  // Regime (a) — budding / propagule release. A multicellular body releases a
  // free disperser once its POOLED energy clears budThreshold and its members'
  // mean BUD vote clears 0.5. The body collectively funds the propagule: a levy
  // of (budPacket + budOverhead) is drawn across members in proportion to their
  // energy; the daughter leaves with budPacket, and budOverhead is destroyed (a
  // thermodynamic split cost, like replicateOverhead). Because the GATE reads the
  // body's pooled surplus — not one cell's — a cooperative body reproduces where
  // an equally-rich lone cell can't, and sharing (M2) is what builds that pool.
  // No free energy: the levy is conserving minus the overhead loss.
  budEnabled: false,
  budThreshold: 400, // pooled cluster energy a body needs before it may bud
  budPacket: 50, // starter energy a propagule leaves with (~startEnergy)
  budOverhead: 12, // thermodynamic loss of a budding event (matches replicateOverhead)

  // Regime (b) — size-dependent metabolic overhead. Per-cell living cost rises
  // gently super-linearly with body size, so a big body is only worth it if the
  // cells pay for themselves (e.g. sharing buffering a lean season). A real
  // trade-off — a tough pooled body vs nimble cheap singletons — set by one
  // exponent. The extra cost is energy DESTROYED (a metabolic drain), never a
  // transfer, so large bodies are never handed anything. K 0 disables it.
  sizeOverheadK: 0, // scale of the size penalty (0 = off)
  sizeOverheadExp: 1.5, // >1 makes the per-cell penalty super-linear in body size

  // Evolution. mutationRate is the heritable per-genome rate's FLOOR + starting
  // value (the UI slider drives it live); metaMutation is how fast that rate
  // itself drifts across a split; mutationCeil caps it against error catastrophe.
  mutationRate: 0.03,
  metaMutation: 0.08,
  mutationCeil: 0.3,

  seed: 12345,
};

// Named regime presets (M5). ONE source of truth shared by the UI selector
// (index.html / main.js) and the headless experiment harness (verify-m5.mjs),
// so a dish you run in the browser and a run you verify on the CLI are the same
// experiment. Each is a cfg OVERLAY on DEFAULT_CFG — only the regime knobs, never
// a fitness term (ruleset constraint 1). `stress` is the M5 payoff config: the
// M3-winning budding regime + the size tax that M3 found is a pure cost in a calm
// climate, now under deep seasons (seasonAmp 0.8) where bodies should buffer
// winter scarcity and finally earn that tax back.
export const REGIMES = {
  baseline: { label: "Baseline (both off)", cfg: {} },
  budding: { label: "Budding (regime a)", cfg: { budEnabled: true } },
  sizeTax: { label: "Size tax (regime b)", cfg: { sizeOverheadK: 0.15 } },
  stress: {
    label: "Stress (both + deep seasons)",
    cfg: { budEnabled: true, sizeOverheadK: 0.15, seasonAmp: 0.8 },
  },
};

export class World {
  constructor(cfg = {}) {
    this.cfg = { ...DEFAULT_CFG, ...cfg };
    this.rng = makeRng(this.cfg.seed);
    this.field = new Field(
      this.cfg.W,
      this.cfg.H,
      this.cfg.channels,
      this.rng,
      this.cfg
    );
    this.tick = 0;
    this.births = 0;
    this.deaths = 0;
    this.nextId = 1;
    this.nextLineage = 1; // founder id handed to each independently-seeded lineage

    this.particles = [];
    for (let i = 0; i < this.cfg.initPop; i++) {
      this.particles.push(this.spawnRandom());
    }

    // Reused scratch buffers for the RNN forward pass (avoids per-tick GC).
    const I = inputSize(this.cfg.channels);
    this._x = new Float32Array(I);
    this._out = new Float32Array(N_OUT);

    // Spatial hash for neighbor queries, rebuilt each step before the particle
    // loop. Used by neighborsOf(); M2 signaling/sharing is its first consumer.
    this._grid = new Map();
    this._nbrScratch = [];
    // organismId -> array of its living members, rebuilt alongside the grid.
    // Adhesion is an intra-body operation (bodies are small), so the spring pass
    // iterates a cell's own body directly instead of doing a wide spatial scan —
    // that keeps it cheap even when most of the population is multicellular.
    this._orgMembers = new Map();
  }

  // Bucket every living particle by its integer field cell AND group it by
  // organism. O(n), cheap: at maxPop 2500 over a 128x128 grid buckets stay tiny,
  // and bodies are small, so both structures stay light.
  buildNeighborIndex() {
    const W = this.cfg.W, H = this.cfg.H;
    const grid = this._grid;
    const members = this._orgMembers;
    grid.clear();
    members.clear();
    for (const p of this.particles) {
      if (p.energy <= 0) continue;
      // Wrap the bucket cell the SAME way neighborsOf() wraps its lookups, so a
      // coordinate that is momentarily out of [0,W)×[0,H) (not yet re-wrapped, or
      // numerically on the boundary) still indexes the cell a query will read,
      // instead of a phantom key the lookup can never hit. For already-wrapped
      // in-bounds coordinates this is byte-identical to `(p.y|0)*W+(p.x|0)`.
      const gx = (((p.x | 0) % W) + W) % W;
      const gy = (((p.y | 0) % H) + H) % H;
      const key = gy * W + gx;
      let b = grid.get(key);
      if (!b) { b = []; grid.set(key, b); }
      b.push(p);
      let m = members.get(p.organismId);
      if (!m) { m = []; members.set(p.organismId, m); }
      m.push(p);
    }
  }

  // Living particles within `radius` grid units of (x,y), using a toroidal
  // (wrapping) distance so the field's wrap-around edges are respected — matches
  // how step() wraps motion. Scans the ceil(radius) bucket ring around the cell.
  // Writes into (and returns) a reused scratch array; copy it if you need to
  // keep the result across calls. For M1+ cohesion/signaling.
  neighborsOf(x, y, radius, out = this._nbrScratch) {
    out.length = 0;
    const W = this.cfg.W, H = this.cfg.H;
    // Cap the scan ring at half the grid: beyond that a toroidal ring would wrap
    // onto the same cell twice and push a neighbor into `out` more than once. For
    // the normal small radii (adhereRange ≈ 8 on a 128×128 field) this never
    // binds, so the usual query is unchanged.
    const r = Math.min(Math.max(1, Math.ceil(radius)), (Math.min(W, H) / 2) | 0);
    const r2 = radius * radius;
    const cx = x | 0, cy = y | 0;
    for (let dy = -r; dy <= r; dy++) {
      const gy = ((cy + dy) % H + H) % H;
      for (let dx = -r; dx <= r; dx++) {
        const gx = ((cx + dx) % W + W) % W;
        const b = this._grid.get(gy * W + gx);
        if (!b) continue;
        for (const q of b) {
          let ddx = q.x - x;
          if (ddx > W / 2) ddx -= W; else if (ddx < -W / 2) ddx += W;
          let ddy = q.y - y;
          if (ddy > H / 2) ddy -= H; else if (ddy < -H / 2) ddy += H;
          if (ddx * ddx + ddy * ddy <= r2) out.push(q);
        }
      }
    }
    return out;
  }

  spawnRandom() {
    const g = randomGenome(this.rng, this.cfg);
    return this.makeParticle(
      g,
      this.rng.next() * this.cfg.W,
      this.rng.next() * this.cfg.H,
      this.cfg.startEnergy,
      this.nextLineage++ // a random founder starts its own lineage
    );
  }

  // lineage: the founding ancestor's id. Children inherit it, so lineage size
  // in the living population is the revealed result of intrinsic selection.
  // organismId: the body a cell currently belongs to. Orthogonal to lineage
  // (lineage = ancestry, organism = current attached cluster). In M0 every cell
  // is its own singleton organism (organismId = its own id); M1 lets an adhering
  // daughter inherit its parent's organismId so bound bodies share one.
  makeParticle(genome, x, y, energy, lineage, organismId) {
    const id = this.nextId++;
    return {
      id,
      genome,
      lineage,
      organismId: organismId ?? id,
      x,
      y,
      vx: 0,
      vy: 0,
      ax: 0, // applied (inertia-smoothed) acceleration, carried between ticks
      ay: 0,
      energy,
      age: 0,
      gained: 0, // cumulative energy absorbed (for the energy-ROI observable)
      spent: 0, // cumulative energy paid out (metabolism, movement, writing)
      signal: 0, // M2 juxtacrine contact signal emitted to kin (read next tick)
      _share: 0, // M2 last-tick SHARE fraction (cached for the sharing pass + metric)
      _bud: 0, // M3 last-tick BUD vote (cached for the organism-level budding pass)
      h: new Float32Array(genome.hidden), // recurrent state, resets at birth
      hNext: new Float32Array(genome.hidden),
    };
  }

  step() {
    this.field.step();
    this.buildNeighborIndex();

    const cfg = this.cfg;
    const field = this.field;
    const C = cfg.channels;
    const sigmoid = (v) => 1 / (1 + Math.exp(-v));
    const newborns = [];

    for (const p of this.particles) {
      if (p.energy <= 0) continue;

      // --- 1. Sense the local field cell + bonded body -------------------
      // Summarize in-range body-mates (M2): how many, their mean energy, and
      // their mean emitted contact SIGNAL from last tick. Zero for a singleton,
      // so a solitary cell's inputs are identical to pre-M2. Intra-body scan
      // (bodies are small) rather than a spatial query — same structure the M1
      // adhesion force walks, reused here before the controller runs.
      const body = this._orgMembers.get(p.organismId);
      const bonded = body !== undefined && body.length > 1;
      let kinCount = 0, kinEnergy = 0, kinSignal = 0;
      if (bonded) {
        const range2 = cfg.adhereRange * cfg.adhereRange;
        for (const q of body) {
          if (q === p) continue;
          let dx = q.x - p.x; if (dx > cfg.W / 2) dx -= cfg.W; else if (dx < -cfg.W / 2) dx += cfg.W;
          let dy = q.y - p.y; if (dy > cfg.H / 2) dy -= cfg.H; else if (dy < -cfg.H / 2) dy += cfg.H;
          if (dx * dx + dy * dy > range2) continue; // only actually-bonded kin
          kinCount++; kinEnergy += q.energy; kinSignal += q.signal;
        }
        if (kinCount > 0) { kinEnergy /= kinCount; kinSignal /= kinCount; }
      }

      const base = field.cell(p.x, p.y);
      const x = this._x;
      for (let c = 0; c < C; c++) x[c] = field.data[base + c];
      x[C] = p.energy / cfg.replicateThreshold; // energy, normalized
      x[C + 1] = p.vx;
      x[C + 2] = p.vy;
      x[C + 3] = kinCount / cfg.kinCountNorm; // bonded-kin count (normalized)
      x[C + 4] = kinEnergy / cfg.replicateThreshold; // mean bonded-kin energy
      x[C + 5] = kinSignal; // mean bonded-kin contact signal (juxtacrine)

      // --- 2. Think ------------------------------------------------------
      const out = forward(p.genome, x, p.h, p.hNext, this._out);
      const tmp = p.h;
      p.h = p.hNext;
      p.hNext = tmp;
      // Cache this tick's coupling outputs: SHARE fraction (applied in the 7b
      // sharing pass once every cell's energy is settled) and the contact SIGNAL
      // kin will read next tick. tanh keeps the signal bounded and sign-bearing.
      p._share = sigmoid(out[OUT.SHARE]);
      p.signal = Math.tanh(out[OUT.SIGNAL]);
      // M3 regime (a): cache the organism-level budding vote; consumed in the
      // post-loop 7c pass once the whole body's energy is settled. Neutral (0.5)
      // for a padded pre-M3 genome, so budding never fires until BUD is wired and
      // budEnabled is on.
      p._bud = sigmoid(out[OUT.BUD]);

      // --- 3. Act: move --------------------------------------------------
      // The controller COMMANDS a thrust; the cell can't apply it instantly.
      // Ease the applied acceleration toward the command (steering inertia), so
      // headings change over several ticks and motion reads as smooth runs.
      const cax = Math.tanh(out[OUT.AX]) * cfg.accelScale;
      const cay = Math.tanh(out[OUT.AY]) * cfg.accelScale;
      p.ax += (cax - p.ax) * cfg.steerSmooth;
      p.ay += (cay - p.ay) * cfg.steerSmooth;
      const ax = p.ax, ay = p.ay;
      p.vx = (p.vx + ax) * cfg.drag;
      p.vy = (p.vy + ay) * cfg.drag;

      // --- 3b. Adhesion: a soft spring binding same-organism kin ----------
      // Passive and UNCHARGED (not folded into the metabolic move cost), and
      // skipped entirely for singletons, so solitary motion is unchanged. A
      // bonded cell out of range of every body-mate has left the body → it
      // detaches. Iterates the cell's own body (small) rather than a spatial
      // scan, so cost stays low even when most of the population is clustered.
      if (bonded) {
        let sxx = 0, syy = 0, foundKin = false;
        for (const q of body) {
          if (q === p) continue;
          let dx = q.x - p.x;
          if (dx > cfg.W / 2) dx -= cfg.W; else if (dx < -cfg.W / 2) dx += cfg.W;
          let dy = q.y - p.y;
          if (dy > cfg.H / 2) dy -= cfg.H; else if (dy < -cfg.H / 2) dy += cfg.H;
          const d = Math.sqrt(dx * dx + dy * dy); // hot path: sqrt beats hypot
          if (d < 1e-4 || d > cfg.adhereRange) continue; // unbonded beyond range
          foundKin = true;
          const ux = dx / d, uy = dy / d;
          let f = 0;
          if (d > cfg.adhereRest) f = cfg.adhereK * (d - cfg.adhereRest); // pull in
          else if (d < cfg.adhereRepel) f = -cfg.adhereRepelK * (cfg.adhereRepel - d); // push off
          // Spring-damper: cancel the part of the relative velocity along the
          // bond, so bonded kin settle together instead of oscillating/escaping.
          const relv = (q.vx - p.vx) * ux + (q.vy - p.vy) * uy;
          const fd = cfg.adhereDamp * relv;
          sxx += (f + fd) * ux;
          syy += (f + fd) * uy;
        }
        const am = Math.sqrt(sxx * sxx + syy * syy);
        if (am > cfg.adhereMax) { sxx = (sxx / am) * cfg.adhereMax; syy = (syy / am) * cfg.adhereMax; }
        p.vx += sxx;
        p.vy += syy;
        if (!foundKin) p.organismId = p.id; // stretched past range: leave the body
      }

      const sp = Math.hypot(p.vx, p.vy);
      if (sp > cfg.maxSpeed) {
        p.vx = (p.vx / sp) * cfg.maxSpeed;
        p.vy = (p.vy / sp) * cfg.maxSpeed;
      }
      p.x = (p.x + p.vx + cfg.W) % cfg.W;
      p.y = (p.y + p.vy + cfg.H) % cfg.H;

      // --- 4. Act: absorb ------------------------------------------------
      const absorb = sigmoid(out[OUT.ABSORB]) * cfg.absorbMax;
      if (absorb > 0.001) {
        let gain = 0;
        const g = p.genome.chemGain;
        for (let c = 0; c < C; c++) gain += g[c] * field.data[base + c];
        const inflow = absorb * gain;
        p.energy += inflow;
        // Positive intake counts as energy gained; a net-poisonous absorption
        // (negative chemistry) counts as energy spent, for the ROI observable.
        if (inflow > 0) p.gained += inflow;
        else p.spent -= inflow;
        // Draining the energy channel makes light a depletable resource that
        // particles compete over indirectly.
        field.data[base] -= absorb * cfg.absorbDrain * field.data[base];
        if (field.data[base] < 0) field.data[base] = 0;
      }

      // --- 5. Act: write a signal into the field (stigmergy) -------------
      const write = sigmoid(out[OUT.WRITE]);
      if (write > 0.05) {
        const amt = write * cfg.writeScale;
        field.data[base + p.genome.writeChannel] += amt;
        const wc = write * cfg.writeCost;
        p.energy -= wc;
        p.spent += wc;
      }

      // --- 6. Pay the cost of living ------------------------------------
      // M3 regime (b): the metabolic term rises super-linearly with the cell's
      // in-range body size (kinCount+1), so being part of a big body costs more
      // per cell. This is a destroyed-energy drain (a cost, never a transfer), so
      // large bodies get no free ride; it only makes size worth paying for when
      // cooperation (sharing) earns it back. Off when sizeOverheadK is 0.
      let metabolic = cfg.metabolic;
      if (cfg.sizeOverheadK > 0 && kinCount > 0) {
        metabolic *= 1 + cfg.sizeOverheadK * Math.pow(kinCount, cfg.sizeOverheadExp);
      }
      const cost = metabolic + cfg.moveCost * (ax * ax + ay * ay);
      p.energy -= cost;
      p.spent += cost;
      if (p.energy > cfg.maxEnergy) p.energy = cfg.maxEnergy;
      p.age++;

      // --- 7. Replicate --------------------------------------------------
      if (
        p.energy > cfg.replicateThreshold &&
        sigmoid(out[OUT.REPLICATE]) > 0.5 &&
        this.particles.length + newborns.length < cfg.maxPop
      ) {
        // The parent chooses how much of its CURRENT energy to invest in the
        // child (nothing hardcoded). Overhead is a fixed thermodynamic loss of
        // the split itself. A too-stingy child dies young and a too-generous
        // split can kill the parent — the energy account punishes both, so the
        // investment strategy is evolved rather than set by the experimenter.
        const give = p.energy * sigmoid(out[OUT.SPLIT]);
        p.energy -= give + cfg.replicateOverhead;
        const childGenome = mutate(p.genome, this.rng, cfg);
        // ADHERE decides the daughter's fate: stay bound to the parent's body
        // (inherit organismId, spawn at ~rest distance so the spring starts near
        // equilibrium) or bud off as a free disperser (new organism, Gaussian
        // scatter = pre-M1 behavior). Evolved per the parent's controller.
        let cx, cy, childOrg;
        if (sigmoid(out[OUT.ADHERE]) > 0.5) {
          const ang = this.rng.next() * Math.PI * 2;
          cx = (p.x + Math.cos(ang) * cfg.adhereRest + cfg.W) % cfg.W;
          cy = (p.y + Math.sin(ang) * cfg.adhereRest + cfg.H) % cfg.H;
          childOrg = p.organismId;
        } else {
          cx = (p.x + this.rng.gauss(0, 2) + cfg.W) % cfg.W;
          cy = (p.y + this.rng.gauss(0, 2) + cfg.H) % cfg.H;
          childOrg = undefined; // makeParticle defaults to the child's own id
        }
        newborns.push(
          this.makeParticle(childGenome, cx, cy, give, p.lineage, childOrg)
        );
        this.births++;
      }
    }

    // --- 7b. Energy sharing across bonds (M2 coupling) -------------------
    // Now that every cell has sensed, moved, absorbed and paid metabolism, let
    // each push its evolved SHARE fraction of its remaining energy to in-range
    // body-mates. The transfer is EXACTLY zero-sum minus shareLoss — energy is
    // only ever moved or destroyed, never created — so a body can't out-earn
    // the field by trading internally; the only win is letting a cell that
    // harvested well subsidize one that couldn't. Intra-body, so most of the
    // population (singletons) is skipped. Transfers apply in iteration order;
    // deterministic, and each individual transfer conserves. Shared-in energy is
    // NOT booked as `gained` (that observable tracks environmental harvest only),
    // and a recipient driven over maxEnergy is capped by the standard banking
    // rule on its next tick, exactly like an over-successful solo absorber.
    if (cfg.shareMax > 0) {
      const range2 = cfg.adhereRange * cfg.adhereRange;
      const inRange = (a, b) => {
        let dx = b.x - a.x; if (dx > cfg.W / 2) dx -= cfg.W; else if (dx < -cfg.W / 2) dx += cfg.W;
        let dy = b.y - a.y; if (dy > cfg.H / 2) dy -= cfg.H; else if (dy < -cfg.H / 2) dy += cfg.H;
        return dx * dx + dy * dy <= range2;
      };
      for (const bodyGroup of this._orgMembers.values()) {
        if (bodyGroup.length <= 1) continue;
        for (const p of bodyGroup) {
          if (p.energy <= 0 || p._share <= 0) continue;
          let k = 0;
          for (const q of bodyGroup) if (q !== p && q.energy > 0 && inRange(p, q)) k++;
          if (k === 0) continue;
          const give = cfg.shareMax * p._share * p.energy;
          p.energy -= give;
          const each = (give * (1 - cfg.shareLoss)) / k;
          for (const q of bodyGroup) if (q !== p && q.energy > 0 && inRange(p, q)) q.energy += each;
        }
      }
    }

    // --- 7c. Budding: organism-level reproduction (M3 regime a) ----------
    // After sharing settles the body's energy, a multicellular body may release
    // a single free disperser. The decision is ORGANISMAL: the gate is the
    // body's POOLED energy (budThreshold) and its members' mean BUD vote — so a
    // cooperative body reproduces where an equally-rich lone cell (which has no
    // pool to read) cannot. The propagule is funded by a levy across the whole
    // body in proportion to each member's energy; the daughter leaves with
    // budPacket and budOverhead is destroyed (a thermodynamic split cost). The
    // levy only ever moves or destroys energy — never creates it — so size buys
    // a reproduction CHANNEL, not free energy. Singletons are skipped.
    if (cfg.budEnabled) {
      for (const [org, group] of this._orgMembers) {
        if (group.length <= 1) continue;
        if (this.particles.length + newborns.length >= cfg.maxPop) break;
        // Current members only: a cell that detached during the loop changed its
        // organismId and no longer belongs to this body.
        let clusterE = 0, budSum = 0, k = 0, germ = null;
        for (const q of group) {
          if (q.organismId !== org || q.energy <= 0) continue;
          clusterE += q.energy;
          budSum += q._bud;
          k++;
          if (!germ || q.energy > germ.energy) germ = q; // deterministic germ cell
        }
        if (k < 2) continue;
        const levy = cfg.budPacket + cfg.budOverhead;
        // Gate: pooled surplus clears the threshold (with enough to pay the levy
        // and leave every cell alive) and the body collectively votes to bud.
        if (clusterE <= cfg.budThreshold || clusterE <= levy || budSum / k <= 0.5) continue;
        // Levy the propagule's cost across the body, pro-rata by energy.
        for (const q of group) {
          if (q.organismId !== org || q.energy <= 0) continue;
          const pay = levy * (q.energy / clusterE);
          q.energy -= pay;
          q.spent += pay; // the overhead portion is a real thermodynamic loss
        }
        // Release a mutated disperser as a fresh singleton organism + lineage
        // member, scattered like a normal bud. budOverhead stays destroyed.
        const childGenome = mutate(germ.genome, this.rng, cfg);
        const cx = (germ.x + this.rng.gauss(0, 2) + cfg.W) % cfg.W;
        const cy = (germ.y + this.rng.gauss(0, 2) + cfg.H) % cfg.H;
        newborns.push(
          this.makeParticle(childGenome, cx, cy, cfg.budPacket, germ.lineage)
        );
        this.births++;
      }
    }

    // --- 8. Reap the dead, admit the newborns ----------------------------
    const alive = [];
    for (const p of this.particles) {
      if (p.energy > 0) alive.push(p);
      else this.deaths++;
    }
    for (const n of newborns) alive.push(n);
    this.particles = alive;

    this.tick++;
  }

  // Rebuild a genome's typed arrays from the plain-object form produced by
  // serializeGenome() (checkpoints and migrants travel as JSON).
  deserializeGenome(s) {
    const f = (arr) => Float32Array.from(arr);
    const H = s.hidden;
    // Genomes saved before SPLIT existed have fewer outputs. Pad the output
    // layer with zero weights/bias so every genome in a world shares the
    // current output count (the padded SPLIT output starts neutral, sigmoid≈0.5)
    // and the forward pass never reads a stale slot.
    const oldO = s.bo.length;
    let Woh = s.Woh, bo = s.bo;
    if (oldO < N_OUT) {
      Woh = Array.from(s.Woh).concat(new Array((N_OUT - oldO) * H).fill(0));
      bo = Array.from(s.bo).concat(new Array(N_OUT - oldO).fill(0));
    }
    // Symmetric story on the INPUT side: when a later milestone widens the input
    // layout (M2 adds attached-kin summaries to inputSize), older genomes carry
    // a narrower Wxh. Wxh is row-major [H rows x oldI cols] (see forward()), so
    // grow each row to the current input width with zero weights — a loaded old
    // cell ignores the new inputs until mutation wires them, exactly like SPLIT.
    const newI = inputSize(s.channels);
    const oldI = s.Wxh.length / H;
    let Wxh = s.Wxh;
    if (oldI < newI) {
      const grown = new Array(H * newI).fill(0);
      for (let j = 0; j < H; j++)
        for (let i = 0; i < oldI; i++)
          grown[j * newI + i] = s.Wxh[j * oldI + i];
      Wxh = grown;
    }
    return {
      channels: s.channels,
      input: Math.max(oldI, newI),
      hidden: H,
      output: Math.max(oldO, N_OUT),
      Wxh: f(Wxh),
      Whh: f(s.Whh),
      bh: f(s.bh),
      Woh: f(Woh),
      bo: f(bo),
      chemGain: f(s.chemGain),
      writeChannel: s.writeChannel,
      hue: s.hue,
      mutationRate: s.mutationRate ?? this.cfg.mutationRate,
    };
  }

  // Create a particle from a serialized genome at a random location. Used to
  // restore a checkpointed population; does NOT count as a birth.
  spawnGenome(s, energy = this.cfg.startEnergy) {
    return this.makeParticle(
      this.deserializeGenome(s),
      this.rng.next() * this.cfg.W,
      this.rng.next() * this.cfg.H,
      energy,
      this.nextLineage++ // a seeded/migrant genome founds a fresh lineage here
    );
  }

  // M3/M4: admit a serialized migrant genome as a new particle with a small
  // energy gift so it gets a fair chance to establish. Counts as a birth.
  injectMigrant(s) {
    if (this.particles.length >= this.cfg.maxPop) return;
    this.particles.push(this.spawnGenome(s, this.cfg.startEnergy));
    this.births++;
  }

  // Living-population count per lineage. The intrinsic energy rule already
  // decided these shares; we only read them off. Returned map is lineage→count.
  lineageCounts() {
    const counts = new Map();
    for (const p of this.particles) {
      counts.set(p.lineage, (counts.get(p.lineage) || 0) + 1);
    }
    return counts;
  }

  // The lineage with the most living members, or -1 if the world is empty.
  dominantLineage() {
    let best = -1, bestN = -1;
    for (const [lin, n] of this.lineageCounts()) {
      if (n > bestN) { bestN = n; best = lin; }
    }
    return best;
  }

  metrics() {
    let eSum = 0, ageSum = 0, effSum = 0, effN = 0, mutSum = 0;
    const counts = new Map();
    const orgs = new Map(); // organismId -> member count (body sizes)
    for (const p of this.particles) {
      eSum += p.energy;
      ageSum += p.age;
      // Energy ROI: an observable of the energy rule, not a second selector.
      if (p.spent > 0) { effSum += p.gained / p.spent; effN++; }
      mutSum += p.genome.mutationRate;
      counts.set(p.lineage, (counts.get(p.lineage) || 0) + 1);
      orgs.set(p.organismId, (orgs.get(p.organismId) || 0) + 1);
    }
    const n = this.particles.length || 1;
    let dom = 0;
    for (const c of counts.values()) if (c > dom) dom = c;
    // Organism-level observables (M1): bodies = distinct organismId groups.
    // meanClusterSize rising above 1 is the revealed signature of cohesion;
    // these are observables of the adhesion rule, not selectors.
    let maxC = 0, multiCell = 0, singletonBodies = 0;
    for (const c of orgs.values()) {
      if (c > maxC) maxC = c;
      if (c > 1) multiCell += c; else singletonBodies++;
    }
    // Role dispersion (M2): within-body spread of the evolved SHARE fraction,
    // RMS-averaged over multicellular bodies. Bodies are clonal, so genomic
    // variance is ~0 by construction — any spread here is BEHAVIORAL, cells in
    // the same body acting differently (givers vs keepers) because their local
    // inputs (edge vs interior position, kin energy/signal) differ. >0 is the
    // emergent-division-of-labor signal. An observable of the coupling rule,
    // never a selector.
    const shareByOrg = new Map();
    for (const p of this.particles) {
      let a = shareByOrg.get(p.organismId);
      if (!a) { a = []; shareByOrg.set(p.organismId, a); }
      a.push(p._share || 0);
    }
    let rdSum = 0, rdN = 0;
    for (const a of shareByOrg.values()) {
      if (a.length < 2) continue;
      let m = 0; for (const v of a) m += v; m /= a.length;
      let s = 0; for (const v of a) { const d = v - m; s += d * d; } s /= a.length;
      rdSum += s; rdN++;
    }
    const roleDispersion = rdN ? Math.sqrt(rdSum / rdN) : 0;
    return {
      tick: this.tick,
      population: this.particles.length,
      avgEnergy: eSum / n,
      avgAge: ageSum / n,
      births: this.births,
      deaths: this.deaths,
      efficiency: effN ? effSum / effN : 0, // mean energy ROI
      lineages: counts.size, // surviving lineage diversity
      dominantShare: this.particles.length ? dom / this.particles.length : 0,
      avgMutation: mutSum / n, // evolved mutation rate — watch it track seasons
      season: this.field.seasonFactor(), // current light multiplier
      organisms: orgs.size, // distinct bodies (singletons + clusters)
      meanClusterSize: this.particles.length / (orgs.size || 1), // avg body size (guard extinction 0/0)
      maxClusterSize: maxC, // largest body
      singletonBodies, // bodies of size 1 (solitary cells)
      multicellShare: this.particles.length ? multiCell / this.particles.length : 0,
      roleDispersion, // within-body behavioral spread (division-of-labor signal)
    };
  }
}
