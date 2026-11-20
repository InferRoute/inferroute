# Invention disclosure — Heat pump defrost using stored latent heat from the compressor discharge

## Background
Air-source heat pumps running in winter accumulate frost on the outdoor coil. To defrost, most units reverse the cycle: they take heat from the house to melt the ice, which makes the indoor air go cold for several minutes and costs energy. Some units use electric heaters instead, which is worse for efficiency.

## Idea
A small phase-change thermal store (PCM) sits on the compressor discharge line. During normal heating operation, a fraction of the hot discharge gas passes through a coil in the PCM store and melts the PCM (we use a paraffin with a melt point of about 58 °C, 2–3 kg). When a defrost is needed, the refrigerant circuit is switched with a three-way valve so that, instead of reversing the whole cycle, the refrigerant leaving the outdoor coil passes through the PCM store and picks up its stored heat, then goes to the compressor. The hot discharge gas is sent straight to the outdoor coil to melt the ice. The house side (indoor condenser) is bypassed for the 2–4 minutes of the defrost, but it is not cooled — it just stops heating briefly.

So the energy for defrost comes from heat that was collected during normal running, at a moment when the compressor had spare capacity.

## Control
- The controller tracks how "charged" the PCM is from the store temperature.
- Defrost is started on the usual frost-detection signal (pressure drop across coil / coil temperature).
- If the PCM is not charged enough, the unit falls back to normal reverse-cycle defrost.
- The charging fraction is varied with outdoor humidity and temperature, since frosting is fastest around 0 to +3 °C at high humidity; on dry cold days the store is charged less to keep efficiency up.

## Test results
Lab unit, 8 kW, -2 °C / 85% RH test condition:
- indoor supply air temperature never dropped below 31 °C during defrost (reverse-cycle: dropped to 18 °C)
- seasonal COP improvement estimated 6–8% vs. reverse-cycle defrost.

## Possibly new
- PCM store on discharge line used as heat source for defrost while house side is bypassed, not cooled
- charging fraction adapted to frost risk
- fallback logic

## Related
Hot-gas bypass defrost exists. PCM storage for defrost has been studied in papers but usually on the indoor side.
