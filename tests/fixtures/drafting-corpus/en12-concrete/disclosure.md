# Disclosure: Self-sensing concrete repair mortar with embedded conductive fibre network and patch-wise resistance mapping

## 1. Field
Civil engineering — repair of concrete structures (bridges, parking decks, tunnels) and monitoring of the repaired zone after the repair.

## 2. The problem
Concrete repairs often fail at the interface between old concrete and new repair mortar: the repair debonds, cracks around the edge, or chloride-induced corrosion restarts under it ("incipient anode" effect). Owners only find out at the next visual inspection, typically every 2–6 years, when the patch is already spalling.

Embedded sensors (strain gauges, corrosion probes) exist but must be wired individually, are expensive per point, and monitor only one point each.

## 3. Description

### 3.1 Material
The repair mortar is a polymer-modified cementitious mortar containing 0.4–0.8 vol.% of short carbon fibres (6 mm) and 0.1–0.3 wt.% of carbon black. At this dosage the mortar is above the percolation threshold, so the whole patch is an electrically conductive body whose resistance changes measurably with:
- micro-cracking (crack opening breaks fibre contacts — resistance rises),
- moisture content,
- debonding at the interface (changes the current path when current is injected through the substrate reinforcement).

### 3.2 Electrodes
Before the mortar is applied, a grid of stainless steel mesh strips (electrodes) is fixed around the perimeter of the repair area, at the interface. Typically 8–16 electrode strips per patch. Each strip has a lead brought out to a small junction box. The reinforcing steel in the old concrete is used as an additional common electrode.

### 3.3 Measurement
A battery-powered logger in the junction box performs electrical resistance tomography (ERT): current is injected between pairs of electrodes and voltages are measured on the other pairs; a reconstruction algorithm produces a 2D map of resistivity over the patch. The logger repeats the measurement once a day and sends the result by a low-power wide-area radio link.

### 3.4 Interpretation
- Baseline map recorded after curing (28 days).
- A local rise in resistivity concentrated at the perimeter = debonding/edge cracking.
- A local drop in resistivity near the reinforcement electrode combined with an increase in current between reinforcement and perimeter electrodes = increased moisture / possible corrosion activity.
- The logger also measures the half-cell potential of the reinforcement against an embedded reference electrode (MnO2) at the same time, which helps separate moisture effects from corrosion.

## 4. Test results
- Lab slabs (1 m x 1 m) with induced debonding (thin plastic film placed at the interface over 10% of the area) — the debonded region was located within ±5 cm on the ERT map.
- Cyclic loading of repaired beams: resistivity increase detected at a crack width of 0.05 mm, while visual detection needed ~0.2 mm.
- One field installation on a parking deck, 6 patches, 9 months of data so far — one patch shows a growing high-resistivity zone at its north edge; core taken, confirmed partial debonding.

## 5. Advantages
- the repair itself is the sensor; no separate sensor installation;
- area-wide map, not point measurement;
- cost per patch ~120 EUR for electrodes and logger.

## 6. What may be new
- Conductive repair mortar used as an ERT body for monitoring the repair interface;
- perimeter electrode arrangement at the interface + reinforcement as common electrode;
- combined ERT + half-cell potential to separate moisture from corrosion activity.

## 7. Known related work
- Self-sensing concrete with carbon fibres is widely published (mostly strain sensing on whole elements, lab scale).
- ERT is used in geophysics and for monitoring moisture in concrete in research.
- We don't know of anyone using the repair mortar itself, with interface electrodes, to monitor the repair.
