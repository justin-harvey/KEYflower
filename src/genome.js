// A genome is everything heritable about a particle: a tiny RNN controller
// plus "chemistry" parameters that decide what absorbing the field does to it.
//
// The RNN is deliberately small (M0 defaults ~0.8k params). Scale HIDDEN and
// channel count up to reach the 10-50k range described in the large runs; the
// forward pass and mutation code do not change.

// Output indices produced by the controller each tick. SPLIT is the fraction
// of the parent's current energy handed to a child on replication — the parent
// decides it, so brood size / investment is evolved, not an experimenter knob.
// ADHERE (M1): at replication, >0.5 keeps the daughter bound to the parent's
// body (shared organismId, spring-held); ≤0.5 buds it off as a free disperser.
// SHARE (M2): fraction of the cell's energy pushed to in-range body-mates each
// tick (scaled by cfg.shareMax); the transfer is zero-sum minus a junction loss,
// so cooperation is evolved, never free. SIGNAL (M2): a contact signal the cell
// emits to its bonded kin (read next tick), a juxtacrine channel distinct from
// the diffusing field — the substrate a body can coordinate roles over.
// BUD (M3, regime a): an organism-level reproduction vote. When budding is
// enabled, a multicellular body whose MEMBERS' mean BUD vote clears 0.5 AND
// whose pooled (cluster-summed) energy clears cfg.budThreshold releases a free
// disperser, funded by a levy across the whole body (see world.js step 7c). The
// gate reads the body's pooled surplus, so a cooperative body can reproduce when
// an equally-energetic lone cell cannot — the organismal-fitness pressure M3
// adds. The levy is conserving (packet + a thermodynamic overhead), so it is not
// a free gift. Singletons never bud; it is purely a body-level channel.
// Padded genomes (pre-feature) start every new output at 0 ⇒ sigmoid 0.5 /
// tanh 0 ⇒ old behavior (bud off vote-neutral, no sharing, silent) until
// mutation wires them.
export const OUT = { AX: 0, AY: 1, ABSORB: 2, WRITE: 3, REPLICATE: 4, SPLIT: 5, ADHERE: 6, SHARE: 7, SIGNAL: 8, BUD: 9 };
export const N_OUT = 10;

// Input layout fed to the RNN each tick:
//   [ field[0..C-1] at the particle's cell, energyNorm, vx, vy,
//     bondedKinCount(norm), meanBondedKinEnergy(norm), meanBondedKinSignal ]
// The last three (M2) are zero for a singleton, so a solitary cell's inputs are
// unchanged from pre-M2; old narrower genomes load with zero weights on these
// columns via deserializeGenome's input padding, ignoring them until mutation
// discovers the wiring.
export function inputSize(channels) {
  return channels + 6;
}

export function randomGenome(rng, cfg) {
  const C = cfg.channels;
  const I = inputSize(C);
  const H = cfg.hidden;
  const O = N_OUT;

  const fill = (n, std) => {
    const a = new Float32Array(n);
    for (let i = 0; i < n; i++) a[i] = rng.gauss(0, std);
    return a;
  };

  // Xavier-ish init keeps early activations in a sane range.
  const g = {
    channels: C,
    input: I,
    hidden: H,
    output: O,
    Wxh: fill(H * I, 1 / Math.sqrt(I)),
    Whh: fill(H * H, 1 / Math.sqrt(H)),
    bh: new Float32Array(H),
    Woh: fill(O * H, 1 / Math.sqrt(H)),
    bo: new Float32Array(O),

    // Chemistry: per-channel energy effect of absorbing. Channel 0 (the energy
    // "sunlight" channel) is biased positive so life is possible at all; the
    // information channels are zero-mean, so the same signal helps some
    // lineages and poisons others. This is where the trade-offs live.
    chemGain: new Float32Array(C),

    // Which info channel this lineage writes its signal into (stigmergy).
    writeChannel: 1 + rng.int(Math.max(1, C - 1)),

    // Hue for rendering; drifts slightly on mutation so lineages are visible.
    hue: rng.next() * 360,

    // Heritable mutation rate (self-adaptive). Starts at the configured
    // baseline; evolves per-lineage thereafter (see mutate()).
    mutationRate: cfg.mutationRate ?? 0.03,
  };

  g.chemGain[0] = 0.25 + rng.next() * 0.9;
  for (let c = 1; c < C; c++) g.chemGain[c] = rng.gauss(0, 0.35);

  return g;
}

// Deep copy + Gaussian perturbation. The mutation rate is itself a heritable
// trait (evolution-strategies style self-adaptation): it drifts log-normally
// each split and then sets the std of the weight noise. The cfg.mutationRate
// slider acts as a live FLOOR (and the random seed value), so a static world
// lets rates relax toward the floor while a moving one (seasons, coevolution)
// rewards keeping them high — that's what keeps traits developing.
export function mutate(g, rng, cfg) {
  const meta = cfg.metaMutation ?? 0.08; // log-normal drift of the rate itself
  const floor = cfg.mutationRate ?? 0.03;
  const ceil = cfg.mutationCeil ?? 0.3; // guard against error catastrophe
  let rate = (g.mutationRate ?? floor) * Math.exp(rng.gauss(0, meta));
  if (rate < floor) rate = floor;
  if (rate > ceil) rate = ceil;

  const pert = (src) => {
    const a = new Float32Array(src.length);
    for (let i = 0; i < src.length; i++) a[i] = src[i] + rng.gauss(0, rate);
    return a;
  };

  const child = {
    channels: g.channels,
    input: g.input,
    hidden: g.hidden,
    output: g.output,
    Wxh: pert(g.Wxh),
    Whh: pert(g.Whh),
    bh: pert(g.bh),
    Woh: pert(g.Woh),
    bo: pert(g.bo),
    chemGain: pert(g.chemGain),
    writeChannel: g.writeChannel,
    hue: (g.hue + rng.gauss(0, 6) + 360) % 360,
    mutationRate: rate,
  };

  // Rarely, a lineage switches which channel it broadcasts on.
  if (rng.next() < 0.03) {
    child.writeChannel = 1 + rng.int(Math.max(1, g.channels - 1));
  }

  return child;
}

export function paramCount(g) {
  return (
    g.Wxh.length + g.Whh.length + g.bh.length + g.Woh.length + g.bo.length
  );
}

// One RNN step. Reads input x (length g.input) and previous hidden state h
// (length g.hidden), writes the new hidden state into hOut, returns outputs.
export function forward(g, x, h, hOut, out) {
  const I = g.input, H = g.hidden, O = g.output;
  for (let j = 0; j < H; j++) {
    let s = g.bh[j];
    const wx = j * I;
    for (let i = 0; i < I; i++) s += g.Wxh[wx + i] * x[i];
    const wh = j * H;
    for (let k = 0; k < H; k++) s += g.Whh[wh + k] * h[k];
    hOut[j] = Math.tanh(s);
  }
  for (let o = 0; o < O; o++) {
    let s = g.bo[o];
    const wo = o * H;
    for (let j = 0; j < H; j++) s += g.Woh[wo + j] * hOut[j];
    out[o] = s;
  }
  return out;
}
