# pallet tilt thing — notes for patent person

- warehouse forklifts drop pallets, nobody knows which ones got dropped till the customer opens the box
- idea: cheap sticker sensor on pallet wrap, records max tilt + max shock, shows red if over limit
- NOT electronic in v1 — uses a ball in a tapered channel w/ a one-way flap, ball passes flap if tilt > 30deg, cant go back
- second channel for shock: small mass on a frangible tab, tab snaps above ~15g
- both visible thru window. red = bad.
- v2 has NFC tag that reads the ball position?? (capacitive pad under channel) so scanner at dock can read it without looking

why better than existing: existing tilt indicators are one-shot glass ampoules w/ dye, expensive (~2 EUR), ours is injection moulded, ~0.15 EUR at volume. also ours can do both tilt AND shock in one sticker.

open questions: does the flap need a spring? tested w/ living hinge, seems ok at -20C

Joe tested 40 units on the line in March, 3 false positives from vibration on the conveyor — maybe add damping grease in channel
