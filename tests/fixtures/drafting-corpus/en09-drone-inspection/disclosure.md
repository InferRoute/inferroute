# Drone for inspecting the inside of wind turbine blades — brain dump

OK so I'm writing everything down before the call with the patent attorney on Thursday. Sorry it's long.

Background: wind turbine blades are hollow, 60–100 m long, and get internal damage — adhesive joint cracks along the shear webs, delamination, lightning damage on the down conductor, water ingress. Today inspection of the inside means a person crawling in (only for the first ~15 m near the root because the blade gets too narrow), or a little crawler robot on tracks that gets stuck on the adhesive drips and the shear web flanges. Nobody gets data from the tip half of the blade from the inside at all.

What we built: a small drone (about 25 cm across) in a protective cage — think of the cage drones used in mines and chimneys but much narrower and longer, more like a cylinder of 22 cm diameter. It flies down the inside of the blade from the root while the turbine is stopped and the blade is pointing horizontally or slightly downwards.

The problems we had to solve and how:

1) No GPS, no light, tight space, walls very close. We use the blade itself as the map. Before the flight we load the blade's design model (the manufacturer gives the internal geometry: chord, thickness, web positions along the span). The drone has 4 time-of-flight distance sensors around the cage and fuses them with the IMU, and localises itself by matching the measured cross-section against the expected cross-section at each span position. Because blade cross-sections change continuously along the span this gives a unique position estimate to within about 10 cm. That's the bit I think is the most clever.

2) Propwash. In a narrow blade the drone's own downwash bounces off the walls and makes it unstable. We tilt the cage so it flies "nose first" along the span and use the air flow — and we found that if you open the root hatch AND the tip drain hole, the natural chimney draft (blade is warmer than air inside the hub) gives a gentle air flow along the blade that the drone can actually use. We added a little anemometer on the cage and the controller compensates for the draft.

3) Communication. Carbon spar caps block radio badly. Drone drags a fibre optic tether (0.5 mm) off a spool on board, unspooling as it goes, ~100 m. Tether also gives us a fallback: if anything goes wrong the drone lands and we pull it back out by the tether.

4) Inspection sensors: 4K camera with ring light, and a small thermal camera. For the adhesive joint we do something new-ish: the drone carries a tiny tapping device (a solenoid with a hammer tip) and a microphone; it lands on the shear web flange, taps 5 times, records the sound, and the software classifies "good bond / disbond" from the frequency response. Tap testing is old (people do it by hand with a coin), but doing it with a drone that lands inside a blade at a mapped position, I haven't seen.

5) The report gives every finding with its span position (from the localisation in point 1), so the repair crew knows exactly where to cut the access hole.

Trials: 3 blades on a decommissioned turbine at the test site (we had them on the ground, so not quite real) and 1 blade on an operating turbine in the field (stopped, blade horizontal). Reached 71 m on the field blade, the tip section beyond that is too narrow (<22 cm).

Things we want to protect, I guess:
- localisation by matching measured cross-section to blade design model
- using the natural draft through root hatch + tip hole, with anemometer compensation
- landing + tap testing inside the blade
- maybe the tether arrangement (on-board spool, not ground spool — ground spool drags along the inside and snags)

What I don't know: whether the cross-section matching is already known from pipe inspection robots. Pipes have constant cross-section though so it wouldn't work the same way, which is kind of the point.

## More detail on the localisation (for the attorney, since I think it's the core)

The blade design model we get from the manufacturer is a set of airfoil sections at stations along the span — typically every 0.5 m near the root and every 1–2 m further out — each section giving the outer aerodynamic profile, the shell thickness at a number of points around the profile, and the position and thickness of the shear webs (most blades have two webs, some have one or three). We convert this into an "internal free-space" profile per station: the closed curve of the inside of the shell, split into the cells formed by the webs (leading-edge cell, middle box, trailing-edge cell). The drone flies in one cell, usually the middle box between the webs because it's the biggest and has the fewest obstructions.

Onboard we interpolate this model into a continuous description: for any span position s and any direction θ in the cross-section plane, the expected distance from the cell centre to the wall, d_model(s, θ). The four ToF sensors measure d_meas(θ_i) at four fixed angles around the cage (up, down, left, right relative to the cage). Because the drone can also be rotated (roll) and offset from the cell centre, the state we estimate is (s, y, z, roll, pitch, yaw) — span position, lateral offset, vertical offset, and orientation. We run a particle filter with ~2000 particles; the IMU gives the motion model and the ToF readings give the measurement model by comparing d_meas with d_model for each particle's hypothesised state.

Why it works: the cell narrows continuously and the web spacing changes along the span, and close to the root the transition from the circular root to the airfoil shape is very distinctive. Each span position has a slightly different combination of (cell width, cell height, web angle). In the parts of the blade where the cross-section changes very slowly (mid-span, where it's nearly constant over a few metres), the filter keeps a wider uncertainty along s, and we tighten it with two extra cues:

- the adhesive "drips" and bond-line beads at the web flanges are visible in the camera and appear at irregular positions; on the way IN we record them, on the way OUT we use them as landmarks (a sort of visual odometry against our own map);
- the tether length paid out is measured by an encoder on the spool — it is an upper bound on the span position (tether can sag but can't be shorter than the path), which removes the ambiguity of the filter jumping ahead.

Measured accuracy on the ground blades (where we could check with a tape measure through cut-outs): median error 6 cm, worst case 23 cm at mid-span before the bond-line landmarks were added, 11 cm after.

## More on the tap test

Hammer: 3 g brass tip on a 12 V pull solenoid, stroke 4 mm, energy per tap roughly 2 mJ. Microphone: MEMS, 48 kHz sampling, mounted 15 mm from the tap point inside a foam cup to cut propeller noise (props are stopped anyway while landed, but the cage resonates). For each tap we take the first 20 ms after impact, compute the spectrum, and extract: dominant frequency, decay time of the dominant mode, and the ratio of energy above/below 2 kHz. A disbond under the flange makes the flange area "drummier": lower dominant frequency, longer decay. We trained a small classifier (gradient-boosted trees) on 600 taps on the ground blades where we had cut out sections afterwards to see the truth. Accuracy 93% good/disbond, most errors at the edges of disbonds.

Landing on the flange: the cage has two small rubber feet with a magnetic... no, sorry, the flange is glass fibre so no magnets. The cage has two foam pads and the drone just sits on the flange with a little downward thrust while tapping. The tap reaction is tiny.

## Things that went wrong (might be useful for the attorney to know what we tried)

- First version had a ground-side tether spool. The tether dragged along the shell, caught on bond-line beads and pulled the drone backwards. Moved the spool onto the drone (adds 140 g).
- We tried LiDAR (a small 2D scanner) instead of 4 ToF sensors: better data but 3x the weight and the drone could not carry it with the spool.
- Ultrasonic distance sensors interfered with each other in the closed cell (echoes everywhere). ToF optical works fine.
- Dust inside old blades: the props raise a lot of dust (glass fibre dust and sanding residue). We added a cover over the camera lens that opens only for the inspection shots.
