# Invention Disclosure: Predictive preemption-aware scheduling of GPU training jobs on spot capacity

## Problem

Large machine-learning training jobs are increasingly run on "spot" or "preemptible" cloud GPUs, which cost 60–80% less than on-demand instances but can be reclaimed by the provider with as little as 30 seconds' notice. Today, training frameworks handle this by checkpointing at a fixed interval (for example every 30 minutes). That interval is a compromise:

- checkpoint too often and you waste GPU time writing hundreds of gigabytes of optimizer state;
- checkpoint too rarely and a preemption throws away up to the whole interval of work.

Schedulers also place jobs on spot pools without any idea of how likely each pool is to be reclaimed in the next hour.

## Our approach (in plain words)

We built a scheduler that does three things together:

1. **Learns a preemption hazard per pool.** For each combination of region, instance type and time of day, it keeps a survival model (we use a piecewise-exponential model, refit every hour) fed by the preemption notices it observes across all its jobs, plus the provider's published price history as a covariate. Output: the probability that an instance in that pool is reclaimed in the next N minutes.

2. **Sets the checkpoint interval per job, continuously.** Given the hazard h(t), the checkpoint cost C (measured from the job's own last checkpoint write time) and the job's useful throughput, the scheduler chooses the next checkpoint time to minimise expected lost work plus checkpoint overhead. In practice this means jobs on a "calm" pool at 3 am checkpoint every ~70 minutes, and the same job on a "hot" pool at 6 pm checkpoints every ~8 minutes.

3. **Moves jobs before they are preempted.** When the hazard for a job's current pool crosses a threshold and a calmer pool has free capacity, the scheduler triggers an immediate checkpoint and migrates the job, instead of waiting for a preemption notice.

We also do something we haven't seen elsewhere: **partial checkpoints**. Optimizer state (e.g. Adam moments) changes slowly compared with weights. Our scheduler writes weights at every checkpoint but optimizer state only every k-th checkpoint, where k is chosen from the hazard too. On restore after a preemption, slightly stale optimizer moments are combined with fresh weights; we measured no loss in final accuracy for k ≤ 4 on our language-model runs.

## Results so far

Internal cluster, 6 weeks, ~900 training jobs:

- GPU-hours lost to preemption down 71% vs fixed 30-minute checkpoints;
- checkpoint overhead down 38%;
- total cost per completed job down 22% (because more jobs could be safely put on spot).

## Pieces that might be patentable (our guess)

- hazard model per pool driving the checkpoint interval of each job;
- proactive migration triggered by predicted hazard rather than by the preemption notice;
- decoupled checkpoint cadence for weights and optimizer state, with the cadence ratio driven by hazard.

## Implementation notes

Python service, talks to Kubernetes; jobs use a small client library that exposes "checkpoint_now()" and reports checkpoint durations. Hazard model state is stored in Postgres. Rough pseudocode for the interval choice:

    next_ckpt = argmin_tau [ C + integral_0^tau h(t) * t dt ]

(approximately — the real implementation discretises into 1-minute steps).

## Not done yet

- multi-cloud (only one provider tested)
- jobs using pipeline parallelism across >1 node (checkpoint coordination is harder)
