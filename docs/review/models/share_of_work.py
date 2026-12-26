"""Does work move to the faster machine? (29 §2.6, P-10)

Validators have different speeds. Each partition has a demand of its own, a few very much. In
each checkpoint a validator does what its partitions ask for, but no more than its speed.
Compared: rules by which a few partitions move at each checkpoint.

  certified  as 29 says it: the share of partitions follows the share of certified work
  behind     from whoever has work left over to whoever has none and did most for its share
  nothing    the shares stay equal, as today

A validator can send itself transactions up to its speed: `slow` is the slowest doing so, `fast` the
fastest. More it cannot fake, because the evidence proves the work.
"""
import random, statistics, sys

V, P, STEPS, MOVES = 20, 1000, 160, 10

def run(rule, load, fake, seed):
    r = random.Random(seed)
    speed = [r.choice([1, 1, 2, 4, 8]) for _ in range(V)]
    cheat = {None: None, 'slow': min(range(V), key=lambda v: speed[v]), 'fast': max(range(V), key=lambda v: speed[v])}[fake]
    demand = [r.paretovariate(1.3) for _ in range(P)]
    scale = load * sum(speed) / sum(demand)
    demand = [min(d * scale, 1.0) for d in demand]          # one partition fits on any machine
    home = [p % V for p in range(P)]
    r.shuffle(home)
    cap = 2 * P // V
    done_late, share = [], 0
    for step in range(STEPS):
        asked = [0.0] * V
        held = [[] for _ in range(V)]
        for p, v in enumerate(home):
            asked[v] += demand[p]; held[v].append(p)
        real = [min(asked[v], speed[v]) for v in range(V)]
        told = [speed[v] if v == cheat else real[v] for v in range(V)]
        left = [asked[v] - real[v] for v in range(V)]
        if step >= STEPS // 2:
            done_late.append(sum(real)); share += 0 if cheat is None else len(held[cheat])
        for _ in range(MOVES if rule != 'nothing' else 0):
            if rule == 'certified':
                total = sum(told) or 1
                over = [len(held[v]) - P * told[v] / total for v in range(V)]
                a = max(range(V), key=lambda v: over[v])
                b = min((v for v in range(V) if len(held[v]) < cap), key=lambda v: over[v])
                if over[a] < 1: break
            else:
                behind = [v for v in range(V) if left[v] > 1e-9 and len(held[v]) > 1]
                free = [v for v in range(V) if left[v] <= 1e-9 and v != cheat and len(held[v]) < cap or v == cheat and len(held[v]) < cap and told[v] < speed[v]]
                if not behind or not free: break
                a = max(behind, key=lambda v: left[v] / speed[v] if speed[v] else 0)
                b = max(free, key=lambda v: told[v] / max(1, len(held[v])))
            p = held[a].pop(r.randrange(len(held[a])))
            held[b].append(p); home[p] = b
            if rule == 'behind':
                left[a] -= demand[p]
    could = min(sum(demand), sum(speed))
    return statistics.mean(done_late) / could, share / max(1, len(done_late)) / (P / V)

print(f"{'rule':10} {'load':>5} | work done of what could be: honest, slow cheat, fast cheat | the cheat holds, of an equal share: slow, fast")
for load in (0.4, 0.8, 1.2):
    for rule in ('nothing', 'certified', 'behind'):
        all_ = {fake: [run(rule, load, fake, s) for s in range(6)] for fake in (None, 'slow', 'fast')}
        work = [statistics.mean(f[0] for f in all_[fake]) for fake in all_]
        held = [statistics.mean(f[1] for f in all_[fake]) for fake in ('slow', 'fast')]
        print(f"{rule:10} {load:5} | " + ' '.join(f"{w:6.0%}" for w in work) + '  | ' + ' '.join(f"{h:5.1f}" for h in held))
