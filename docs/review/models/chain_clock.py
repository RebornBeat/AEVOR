"""How can a chain know how much time has passed? (29 §1.8, F-14)        about half a minute

No outside clock decides anything. Every validator runs a timer of its own and says, with each
confirmation, what its reading of the chain's time is. A checkpoint carries the confirmations of
more than half of the list, and its proposer chooses which. From these the chain works out its
time, which never goes back.

  middle   the middle one of those it carries
  third    the latest reading that validators with more than a third of the WHOLE list have
           reached: one of them at least is honest, so it is never ahead of all honest ones
Clocks of the honest: 'timer' runs up to 100 parts in a million wrong; 'utc' is set from outside,
within a second, but a tenth of them are wrong by up to an hour, as happens in practice.
The liars say a year ahead, or stand still; a lying proposer carries all liars and as few honest
ones as it can.

Result (2026-12-26): with 30% liars the middle is a year ahead; a third stays within a second with
timers and is up to 34 minutes ahead with outside clocks. If the liars stand still, time is about
20 seconds late at worst, which is the safe side.
"""
import random
N, STEPS = 60, 4000

def run(rule, clocks, liars, lie, seed):
    r = random.Random(seed); true = 0.0; chain = 0.0; bad = set(range(int(N * liars)))
    rate = [1 + r.uniform(-1e-4, 1e-4) for _ in range(N)]
    off = [0.0 if clocks == 'timer' else (r.uniform(-3600, 3600) if r.random() < .1 else r.uniform(-1, 1)) for _ in range(N)]
    ahead = behind = 0.0
    for step in range(STEPS):
        true += r.choice([.3, 1, 5])
        say = [(true + 3.15e7 if lie == 'ahead' else 0.0) if v in bad else true * rate[v] + off[v] - r.uniform(0, .3) for v in range(N)]
        p = r.randrange(N); need = N // 2 + 1
        if p in bad:
            honest = [v for v in range(N) if v not in bad]; r.shuffle(honest)
            carried = list(bad)[:need] + honest[:max(0, need - len(bad))]
        else:
            carried = [v for v in range(N) if r.random() < .95 or v == p]
            if len(carried) < need: continue
        s = sorted((say[v] for v in carried), reverse=True)
        t = s[len(s) // 2] if rule == 'middle' else s[N // 3] if len(s) > N // 3 else chain
        chain = max(chain, t)
        ahead = max(ahead, chain - true); behind = max(behind, true - chain)
    return ahead, behind

print(f"{N} validators, {STEPS} checkpoints, about {STEPS * 2.1 / 3600:.1f} hours. Worst of 10 runs, in seconds.")
print(f"{'rule':8}{'clocks':8}{'liars':>6}{'they say':>10} | {'ahead of the truth':>20} {'behind it':>12}")
for clocks in ('timer', 'utc'):
    for rule in ('middle', 'third'):
        for liars, lie in ((0, 'ahead'), (.2, 'ahead'), (.3, 'ahead'), (.3, 'stand')):
            out = [run(rule, clocks, liars, lie, s) for s in range(10)]
            print(f"{rule:8}{clocks:8}{liars:6.0%}{lie:>10} | {max(o[0] for o in out):20,.1f} {max(o[1] for o in out):12,.1f}")
