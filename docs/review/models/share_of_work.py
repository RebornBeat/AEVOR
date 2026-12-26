"""How should work move to the faster machine? (29 §2.6, P-10)     about a minute

Validators have different speeds; each partition has a demand of its own, a few very much, and
demand wanders. In each checkpoint a validator does what its partitions ask for, but no more than
its speed. The cap is twice an equal share. Users' work only counts; the rest is lost time.

Rules, each moving at most 1% of the partitions for each checkpoint:
  equal      nothing moves, as today
  certified  as 29 says: the share of partitions follows the share of certified work
  waiting    from whoever has work left over to whoever has none and did most for its share
  drawn      from whoever has work left over to one drawn by lot among those who have none
  proven     as 'waiting', but nobody is given more than one and a half times the share that the
             most work it ever proved would justify
  price      from the dearest lane to the cheapest; a price rises an eighth while work is left
             over and falls while none is (29 §5.1 has such a price already)
  speed      the share follows the most a validator ever did in one checkpoint
The share of the same machine when it is honest stands beside each cheat: a fast one is meant to
hold more. Only the difference is what cheating gains.
Cheats, one validator each:
  self       the fastest sends itself work up to its speed
  hide       the slowest keeps waiting work from its enclave, so that nothing seems left over
"""
import random, statistics as st
from multiprocessing import Pool
V, P, STEPS, CAP = 16, 800, 240, 2 * 800 // 16

def run(a):
    rule, load, cheat, seed = a
    r = random.Random(seed)
    speed = [1, 1, 1, 1, 2, 2, 2, 2, 2, 4, 4, 4, 4, 8, 8, 8]; r.shuffle(speed)
    bad = speed.index(8) if cheat in ('self', 'fast') else speed.index(1)
    d = [r.paretovariate(1.3) for _ in range(P)]; k = load * sum(speed) / sum(d); d = [min(x * k, .9) for x in d]
    home = [p % V for p in range(P)]; r.shuffle(home)
    held = [[p for p in range(P) if home[p] == v] for v in range(V)]
    price, best = [1.0] * V, [0.0] * V
    served, moved, share = [], 0, 0
    for step in range(STEPS):
        for p in r.sample(range(P), 8): d[p] = min(.9, max(.001, d[p] * r.choice([.5, 2])))
        asked = [sum(d[p] for p in h) for h in held]
        real = [min(asked[v], speed[v]) for v in range(V)]
        told = [speed[v] if cheat == 'self' and v == bad else real[v] for v in range(V)]
        left = [0 if cheat == 'hide' and v == bad else asked[v] - real[v] for v in range(V)]
        best = [max(b, t) for b, t in zip(best, told)]
        price = [min(64, x * 1.125) if left[v] > 1e-9 else max(1, x * .875) for v, x in enumerate(price)]
        if step >= STEPS // 2:
            served.append(sum(real) / min(sum(d), sum(speed))); share += len(held[bad])
        room = lambda v: len(held[v]) < CAP
        for _ in range(P // 100):
            if rule == 'equal': break
            if rule in ('certified', 'speed'):
                w = told if rule == 'certified' else best
                over = [len(held[v]) - P * w[v] / (sum(w) or 1) for v in range(V)]
                a_ = max(range(V), key=lambda v: over[v]); to = [v for v in range(V) if room(v)]
                b_ = min(to, key=lambda v: over[v])
                if over[a_] < 1 or over[b_] > -1: break
            elif rule in ('waiting', 'drawn', 'proven'):
                src = [v for v in range(V) if left[v] > 1e-9 and len(held[v]) > 1]
                to = [v for v in range(V) if left[v] <= 1e-9 and room(v) and (rule != 'proven' or len(held[v]) + 1 <= 1.5 * P * best[v] / sum(best))]
                if not src or not to: break
                a_ = max(src, key=lambda v: left[v] / asked[v]); b_ = r.choice(to) if rule == 'drawn' else max(to, key=lambda v: told[v] / max(1, len(held[v])))
            else:
                src = [v for v in range(V) if price[v] > 1.2 and len(held[v]) > 1]
                to = [v for v in range(V) if price[v] <= 1.0 and room(v)]
                if not src or not to: break
                a_ = max(src, key=lambda v: price[v]); b_ = max(to, key=lambda v: told[v] / max(1, len(held[v])))
            p = held[a_].pop(r.randrange(len(held[a_]))); held[b_].append(p); moved += 1
            left[a_] -= d[p]
    return st.mean(served), moved / STEPS / P, share / (STEPS - STEPS // 2) / (P / V)

if __name__ == '__main__':
    N = 8
    print("users' work done, of what the machines could do; partitions moved for each checkpoint; share the cheat holds (1 = equal)")
    print(f"{'':16}| honest: work, moved | the fastest: honest, sending itself work | the slowest: honest, hiding what waits (work done then)")
    with Pool() as pool:
        for load in (.4, .8, 1.2):
            for rule in ('equal', 'certified', 'speed', 'price', 'waiting', 'drawn', 'proven'):
                got = {}
                for cheat in ('fast', 'self', 'small', 'hide'):
                    out = pool.map(run, [(rule, load, cheat, s) for s in range(N)])
                    got[cheat] = [st.mean(x[i] for x in out) for i in range(3)]
                print(f"{rule:10}{load:5} | {got['fast'][0]:6.0%}{got['fast'][1]:12.2%} |{got['fast'][2]:12.1f}{got['self'][2]:12.1f}{'':14} |{got['small'][2]:12.1f}{got['hide'][2]:10.1f}{got['hide'][0]:12.0%}", flush=True)
