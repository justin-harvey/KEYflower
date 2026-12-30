// KEYflower evolving genome, milestone E4: the six words that go with a picture.
//
// Always made here, never chosen by a person: six words drawn at random from the
// EFF's list of 7,776 (words.txt), which is 77 bits. Every guess also costs a full
// PBKDF2 run, and guessing needs both the kit and the picture to begin with.
//
// words.txt: the EFF large word list for passphrases, by Joseph Bonneau and the
// Electronic Frontier Foundation, https://www.eff.org/dice, CC BY 3.0 US. Unchanged.

import { readFileSync } from "node:fs";
import { randomBytes } from "../src/suite.mjs";

export const PHRASE_WORDS = 6;
export const WORDS = Object.freeze(readFileSync(new URL("./words.txt", import.meta.url), "utf8").trim().split(/\r?\n/));
const KNOWN = new Set(WORDS);
if (WORDS.length !== 7776 || KNOWN.size !== 7776) throw new Error("evolve/words.txt is damaged");

function randomWord() {
  const limit = 65536 - (65536 % WORDS.length); // so that every word is equally likely
  for (;;) { const x = randomBytes(2).readUInt16LE(0); if (x < limit) return WORDS[x % WORDS.length]; }
}
export const newPhrase = () => Array.from({ length: PHRASE_WORDS }, randomWord).join(" ");

// Edits between two words, counting two swapped letters as one.
function distance(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) {
    d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
  }
  return d[a.length][b.length];
}
const near = (w) => WORDS.filter((k) => Math.abs(k.length - w.length) <= 1 && distance(w, k) === 1).slice(0, 3);

/**
 * What someone typed, as the one spelling that is used for keys. Capitals, commas
 * and extra spaces don't matter. A word that is not on the list is named, which
 * gives nothing away: the list is public, and this never says that a word is right.
 */
export function parsePhrase(text) {
  const words = String(text ?? "").toLowerCase().split(/[\s,]+/).filter(Boolean);
  if (words.length !== PHRASE_WORDS) throw new Error(`the recovery phrase is ${PHRASE_WORDS} words, and this is ${words.length}`);
  words.forEach((w, i) => {
    if (KNOWN.has(w)) return;
    const like = near(w);
    throw new Error(`word ${i + 1} is not on the word list${like.length ? `; did you mean ${like.join(" or ")}?` : ""}`);
  });
  return words.join(" ");
}
