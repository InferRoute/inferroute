# INVENTION DISCLOSURE FORM — CONFIDENTIAL

**Title:** Low-temperature direct regeneration of lithium iron phosphate cathode material using a deep eutectic solvent with a reducing additive

**Submitted by:** Process Chemistry Group
**Date of conception:** Q2 this year (lab notebook PC-114, pages 33–71)

## 1. Technical field

The invention relates to the recycling of spent lithium-ion batteries, in particular to restoring the electrochemical capacity of lithium iron phosphate (LiFePO4, "LFP") cathode material recovered from end-of-life cells, without dissolving the material and re-precipitating it.

## 2. Background and problem

LFP cells are now the dominant chemistry in stationary storage and in a large share of new electric vehicles. LFP contains no cobalt or nickel, so the hydrometallurgical recycling routes used for NMC cells are poorly suited economically: the value of the recovered metals barely covers the reagent and energy costs.

"Direct recycling" keeps the olivine crystal structure and only replaces the lithium that was lost during cycling (lithium inventory loss) and repairs Fe(III) defects. Known direct routes include:

- solid-state relithiation: mixing with Li2CO3 and firing at 600–800 °C under inert gas;
- hydrothermal relithiation: aqueous LiOH at 180–220 °C in an autoclave, followed by annealing;
- eutectic molten-salt relithiation (LiNO3–LiOH) at ~300 °C.

All of these need either high temperature, pressure vessels, or a separate reduction step to convert Fe(III) back to Fe(II). Pressure vessels are expensive at scale and high-temperature firing consumes most of the energy saving of direct recycling.

## 3. Summary of the invention

We regenerate spent LFP in a deep eutectic solvent (DES) made of choline chloride and ethylene glycol (1:2 molar), to which a lithium salt and a mild reducing agent are added, at ambient pressure and 120–160 °C. The DES acts simultaneously as:

(a) a solvent with high lithium-ion mobility, so that Li+ diffuses back into the vacant sites of the olivine lattice;
(b) a medium in which the reducing agent (we used ascorbic acid, also tested citric acid and glucose) reduces surface Fe(III) to Fe(II);
(c) a medium that dissolves residual PVDF binder fragments and surface fluoride species, which otherwise block the lithium pathways.

After 2–6 h the solid is filtered, washed with ethanol, and given a short anneal (450 °C, 1 h, Ar/H2 5%) to restore the carbon coating conductivity. The DES is recovered by evaporating water and ethanol and re-used.

## 4. Results

| Sample | Li:Fe (ICP) | Discharge capacity 0.1C (mAh/g) | Capacity retention, 100 cycles 1C |
|---|---|---|---|
| Spent LFP (as received) | 0.82 | 118 | 91% |
| Commercial fresh LFP | 1.00 | 158 | 98% |
| DES, no reducing agent, 140 °C 4 h | 0.93 | 137 | 95% |
| DES + ascorbic acid, 140 °C 4 h | 0.99 | 155 | 98% |
| DES + ascorbic acid, 120 °C 6 h | 0.98 | 152 | 97% |
| DES re-used 5th time + ascorbic | 0.98 | 153 | 97% |

The DES was re-used five times with lithium salt top-up only; no loss of performance.

## 5. What we believe is novel

1. Using a DES as the relithiation medium for LFP at ambient pressure below 160 °C.
2. Combining relithiation and Fe(III) reduction in one step by adding an organic reducing agent to the DES.
3. The DES removing binder residues in the same step, so no separate binder-removal calcination is needed before relithiation.
4. Closed-loop reuse of the DES with lithium salt top-up.

## 6. Prior work we know of

- Papers on DES leaching of NMC (dissolving the metals) — that is the opposite of what we do; we keep the structure.
- Hydrothermal relithiation patents (autoclave).
- One paper on DES relithiation of LiCoO2 at 180 °C — no reducing agent, no Fe chemistry.

## 7. Commercial relevance

Estimated process energy 30–40% lower than hydrothermal route; no pressure equipment. Partner pilot line interested for 2nd half of next year.

## 8. Planned disclosures

Conference abstract submitted for the spring meeting — DEADLINE: must file before the abstract goes public.

## Appendix A — Experimental procedures (copied from notebook PC-114, lightly edited)

### A.1 Source material
Spent cells: 32 prismatic LFP cells (nominal 105 Ah) removed from a stationary storage installation after roughly 4,200 cycles, state of health 71–78% by capacity. Cells were discharged to 0 V through a resistive load over 48 h, then opened in a dry room (dew point below −40 °C). Cathode sheets were separated by hand, rinsed in dimethyl carbonate to remove electrolyte salts, and dried at 80 °C under vacuum for 12 h.

Delamination from the aluminium foil was done in two ways and both were carried forward:
- (i) ultrasonic bath in N-methyl-2-pyrrolidone (NMP), 30 min, 60 °C — this removes most of the PVDF but uses NMP, which we would like to avoid industrially;
- (ii) dry mechanical scraping after a 10 s flex over a 3 mm mandrel — leaves 3–5 wt.% binder on the powder.

Route (ii) is the one we want to protect, because the DES step removes the remaining binder (see section 3(c)). Route (i) was used only as a control to show that the DES step works even when binder is not present.

### A.2 DES preparation
Choline chloride (dried 24 h at 100 °C) and ethylene glycol were mixed in a 1:2 molar ratio and stirred at 80 °C until a clear liquid formed (about 40 min). Water content after preparation was 0.3–0.6 wt.% by Karl Fischer titration. We also tested:

| DES | Molar ratio | Viscosity at 140 °C (mPa·s) | Outcome |
|---|---|---|---|
| ChCl : ethylene glycol | 1 : 2 | 4.1 | best overall |
| ChCl : glycerol | 1 : 2 | 9.8 | slower relithiation, Li:Fe 0.95 after 4 h |
| ChCl : urea | 1 : 2 | 6.2 | ammonia smell above 130 °C, partial decomposition |
| ChCl : lactic acid | 1 : 2 | 5.5 | dissolved some Fe — not acceptable |

### A.3 Relithiation step
For each run, 20 g of black mass (cathode powder) was added to 200 mL of DES containing LiCl (0.5–2.0 mol/kg DES) and the reducing agent. Standard conditions: LiCl 1.0 mol/kg, ascorbic acid 0.1 mol/kg, 140 °C, 4 h, stirring 400 rpm, under a nitrogen blanket at atmospheric pressure. Heating by oil bath. Temperature was held to ±2 °C.

Variations tested (one factor at a time):
- temperature 100, 120, 140, 160 °C — at 100 °C Li:Fe only reached 0.90 after 8 h; at 160 °C we saw slight darkening of the DES (glycol oxidation);
- time 1, 2, 4, 6, 8 h — plateau after 4 h at 140 °C;
- LiCl concentration — below 0.5 mol/kg relithiation incomplete; above 1.5 mol/kg no further gain;
- LiOH instead of LiCl — works, but the DES becomes basic and slowly degrades (colour change after 3 reuses);
- reducing agents: ascorbic acid (best), citric acid (Li:Fe 0.97), glucose (0.96, slower), sodium thiosulfate (0.98 but leaves sulfur on surface — XPS — not acceptable);
- solid:liquid ratio 1:5 to 1:20 — 1:10 was the best compromise.

### A.4 Work-up
The hot slurry was filtered through a sintered glass funnel (porosity 4), the cake was washed three times with ethanol (3 × 50 mL) and once with deionised water (50 mL), then dried at 100 °C under vacuum for 6 h. Washing with water alone left choline chloride residues (seen by TGA as a mass loss at 300 °C).

The short anneal: 450 °C for 1 h under Ar/H2 (95/5), heating ramp 5 °C/min. We tried skipping it: capacity at 0.1C was then 149 mAh/g instead of 155 mAh/g and rate capability was clearly worse (at 5C, 88 vs 118 mAh/g). We believe the DES step leaves a thin organic film on the carbon coating that the anneal converts back to conductive carbon. An anneal under pure Ar also works but needs 550 °C.

### A.5 DES recovery
Filtrate (DES + dissolved fluoride species + ethanol from the first wash) was rotary-evaporated at 80 °C under reduced pressure to remove ethanol and water. Fluoride builds up in the DES over the cycles; after 5 cycles we measured 0.8 wt.% F by ion chromatography with no effect on performance. We think a simple CaCl2 treatment to precipitate CaF2 every ~5 cycles will be needed at scale (not tested yet).

LiCl consumption per cycle matched the lithium taken up by the cathode within 10%, so top-up can be calculated from the Li:Fe ratio of the incoming black mass.

### A.6 Characterisation
- ICP-OES for Li, Fe, P, Al, Cu (Al and Cu impurities stayed below 0.1 wt.% for scraped material).
- XRD: olivine phase only; FePO4 heterosite peaks of the spent material disappear after treatment. Lattice parameters return to within 0.1% of fresh material.
- Mössbauer spectroscopy (two samples, external lab): Fe(III) content reduced from 9% (spent) to below 1% (treated with ascorbic acid) vs. 4% (treated without reducing agent). This is the key evidence for the combined reduction claim.
- SEM: particle size and morphology unchanged; no dissolution/re-precipitation features.
- Electrochemistry: CR2032 coin half-cells, 90:5:5 active:carbon black:PVDF, loading 8 mg/cm², 1 M LiPF6 in EC/DMC, 2.5–4.2 V.

## Appendix B — Variants we have thought about but not tested

1. The same DES approach for LiMn0.6Fe0.4PO4 (LMFP) — should work in principle, Mn(III) reduction may need a stronger reducing agent.
2. Continuous process: a heated screw reactor with the DES flowing counter-current to the powder, so that fresh DES meets the most lithiated powder.
3. Microwave heating of the DES slurry — DES couple well with microwaves, could cut the time from 4 h to under 1 h.
4. Recovering the graphite anode in the same DES line in a separate vessel (graphite purification) — very speculative.
5. Doping during regeneration: adding small amounts of a Mg or Ti salt to the DES so that the regenerated LFP is slightly doped and performs better than the original. One quick test with MgCl2 0.02 mol/kg showed 157 mAh/g, so maybe.

## Appendix C — Notes from the meeting with the business unit

- They asked whether the DES is "green": choline chloride is a feed additive, ethylene glycol is toxic but fully recycled in our loop. Alternative glycerol DES is slower but non-toxic — we should probably claim both.
- Pilot scale needs ~200 L vessel; the material of construction must withstand chloride at 140 °C (Hastelloy or glass-lined).
- They want to know if this works on black mass from shredded cells (mixed with anode graphite and copper). Not tested. Graphite should be inert in the DES; copper might dissolve slightly — needs a test before filing if we want to claim shredded feed.
