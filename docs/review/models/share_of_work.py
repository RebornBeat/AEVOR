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
  flood      one of middling speed sends paid work to the others, half its own speed in all, so that they seem behind
  many       the slowest machine poses as four validators, each with a quarter of its speed
  gang       the four slowest hide what waits together
  hide       the slowest keeps waiting work from its enclave, so that nothing seems left over

Results (2026-12-26) for `proven`, the rule accepted by the owner: 97 to 100% of the possible work.
Sending itself work, flooding rivals and hiding work alone gain nothing or next to nothing. One
machine as four validators holds 1.6 times its honest share with little work about, and no more
with much. Four of sixteen that hide work together keep an equal share, but users lose 10 to 13%
of the work: that is what the rule against holding back (29 §1.5, O-1) is for.
"""
import random, statistics as st
from multiprocessing import Pool
V, P, STEPS, CAP = 16, 800, 240, 2 * 800 // 16

def run(a):
    rule, load, cheat, seed = a
    r = random.Random(seed)
    speed = [1, 1, 1, 1, 2, 2, 2, 2, 2, 4, 4, 4, 4, 8, 8, 8]; r.shuffle(speed)
    bad = speed.index({'self': 8, 'fast': 8, 'flood': 2, 'middle': 2}.get(cheat, 1))
    gang = [v for v in range(V) if speed[v] == 1] if cheat in ('gang', 'many', 'four') else [bad]
    if cheat == 'many':
        for v in gang: speed[v] = .25
    d = [r.paretovariate(1.3) for _ in range(P)]; k = load * sum(speed) / sum(d); d = [min(x * k, .9) for x in d]
    home = [p % V for p in range(P)]; r.shuffle(home)
    held = [[p for p in range(P) if home[p] == v] for v in range(V)]
    price, best = [1.0] * V, [0.0] * V
    served, moved, share = [], 0, 0
    for step in range(STEPS):
        for p in r.sample(range(P), 8): d[p] = min(.9, max(.001, d[p] * r.choice([.5, 2])))
        asked = [sum(d[p] for p in h) for h in held]
        if cheat == 'flood':
            asked = [a + (0 if v == bad else speed[bad] / 2 / (V - 1)) for v, a in enumerate(asked)]
        real = [min(asked[v], speed[v]) for v in range(V)]
        told = [speed[v] if cheat == 'self' and v == bad else real[v] for v in range(V)]
        left = [0 if cheat in ('hide', 'gang') and v in gang else asked[v] - real[v] for v in range(V)]
        best = [max(b, t) for b, t in zip(best, told)]
        price = [min(64, x * 1.125) if left[v] > 1e-9 else max(1, x * .875) for v, x in enumerate(price)]
        if step >= STEPS // 2:
            served.append(min(1, sum(real) / min(sum(d), sum(speed)))); share += sum(len(held[v]) for v in gang) / len(gang)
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
    import sys
    if len(sys.argv) > 1:
        # python3 share_of_work.py more : the attacks tried last, on the rule that was accepted
        print("rule 'proven': load, cheat | users' work done | share of the cheat, each validator | the same when honest")
        with Pool() as pool:
            for load in (.4, .8, 1.2):
                for cheat, honest in (('flood', 'middle'), ('many', 'four'), ('gang', 'four')):
                    a, b = ([st.mean(x[i] for x in out) for i in (0, 2)] for out in (pool.map(run, [('proven', load, c, s) for s in range(8)]) for c in (cheat, honest)))
                    print(f"{load:5} {cheat:6} | {a[0]:5.0%} | {a[1]:4.1f} | {b[1]:4.1f}", flush=True)
        sys.exit()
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
