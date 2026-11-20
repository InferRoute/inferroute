Title: Rear bicycle light that brightens when the rider brakes, with no wire to the brake

Problem: brake lights on bikes usually need a switch on the brake lever and a cable back to the light. Nobody fits them.

Our idea: the light contains a 3-axis accelerometer and a small microcontroller. It learns the "cruising" vibration pattern over the first 30 seconds of riding, then detects deceleration above 0.15 g that lasts at least 250 ms and is not explained by road bumps (bumps show as short vertical spikes, braking is a longitudinal change). On braking the LED goes from 20% to 100% for as long as deceleration lasts plus 1 s.

Mounting problem: the light can be mounted at any angle on the seat post. On power-up and whenever the bike is stationary for more than 10 s, the light measures the gravity vector and redefines its axes, so "longitudinal" is always correct.

Extra: if the light sees no motion for 3 minutes it switches off; if it then sees a sudden jolt while off, it flashes for 10 s (theft alert).

Status: two prototypes ridden ~200 km. False brake triggers about once per 10 km on cobblestones.
