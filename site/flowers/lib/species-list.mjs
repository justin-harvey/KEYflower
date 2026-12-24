// The 24 species KEYflower draws, with their display names. Its own module so
// that phenotype.mjs and the bouquet rule pack can both import it without an
// import cycle (the pack reads it at load time).

export const ALL_SPECIES = Object.freeze([
  ["rose", "Rose"],
  ["sunflower", "Sunflower"],
  ["tulips", "Tulips"],
  ["daisy", "Shasta daisies"],
  ["gerbera", "Gerbera daisies"],
  ["carnation", "Carnations"],
  ["lilies", "Lilies"],
  ["cosmos", "Cosmos"],
  ["zinnia", "Zinnias"],
  ["peony", "Peony"],
  ["chrysanthemum", "Chrysanthemum"],
  ["aster", "Asters"],
  ["ranunculus", "Ranunculus"],
  ["scabiosa", "Scabiosa"],
  ["lisianthus", "Lisianthus"],
  ["periwinkle", "Periwinkle"],
  ["orchid", "Moth orchid"],
  ["calla-lily", "Calla lilies"],
  ["hydrangea", "Hydrangea"],
  ["delphinium", "Delphinium"],
  ["mimosa", "Mimosa"],
  ["babys-breath", "Baby's breath"],
  ["lily-of-the-valley", "Lily of the valley"],
  ["snapdragon", "Snapdragons"],
]);
