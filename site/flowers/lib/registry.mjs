// Every species module, keyed by its name, for pages that draw any bouquet
// (the stall view, the hidden-bouquet tool). bundle.html keeps its own list.

import rose from "./rose.mjs";
import sunflower from "./sunflower.mjs";
import tulips from "./tulips.mjs";
import daisy from "./daisy.mjs";
import gerbera from "./gerbera.mjs";
import carnation from "./carnation.mjs";
import lilies from "./lilies.mjs";
import cosmos from "./cosmos.mjs";
import zinnia from "./zinnia.mjs";
import peony from "./peony.mjs";
import chrysanthemum from "./chrysanthemum.mjs";
import aster from "./aster.mjs";
import ranunculus from "./ranunculus.mjs";
import scabiosa from "./scabiosa.mjs";
import lisianthus from "./lisianthus.mjs";
import periwinkle from "./periwinkle.mjs";
import orchid from "./orchid.mjs";
import callaLily from "./calla-lily.mjs";
import hydrangea from "./hydrangea.mjs";
import delphinium from "./delphinium.mjs";
import mimosa from "./mimosa.mjs";
import babysBreath from "./babys-breath.mjs";
import lilyOfTheValley from "./lily-of-the-valley.mjs";
import snapdragon from "./snapdragon.mjs";

export const REGISTRY = Object.freeze({
  rose: rose,
  sunflower: sunflower,
  tulips: tulips,
  daisy: daisy,
  gerbera: gerbera,
  carnation: carnation,
  lilies: lilies,
  cosmos: cosmos,
  zinnia: zinnia,
  peony: peony,
  chrysanthemum: chrysanthemum,
  aster: aster,
  ranunculus: ranunculus,
  scabiosa: scabiosa,
  lisianthus: lisianthus,
  periwinkle: periwinkle,
  orchid: orchid,
  "calla-lily": callaLily,
  hydrangea: hydrangea,
  delphinium: delphinium,
  mimosa: mimosa,
  "babys-breath": babysBreath,
  "lily-of-the-valley": lilyOfTheValley,
  snapdragon: snapdragon,
});
