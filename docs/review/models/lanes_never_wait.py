"""`29` §1.7 and §1.8: lanes and checkpoints never wait.

A home always goes on with its partitions, on its own proof. Two thirds of the checkers settle a position.
What must happen once needs more than half of the previous list: a new list, and moving a partition, for
which more than half of its checkers must also have closed the old home. A partition that comes back to an
earlier home starts there anew: what that home had not settled before is given back (without this rule 74 of
400 networks settled a position twice). Whoever has been silent for LONG
steps no longer counts. Looked for: a settled position that gets a second result.
Usage: lanes_never_wait.py <networks>"""
import random, sys

def run(seed, steps=70, n=12, k=5, long_=10**9, scenario='splits'):
    R = random.Random(seed); ALL = frozenset(range(n)); stake = [R.randint(1, 9) for _ in ALL]
    W = lambda s: sum(stake[i] for i in s)
    draw = lambda l: frozenset(R.sample(sorted(l), min(k, len(l))))
    view = {v: (0, ALL, {p: (p, 0, draw(ALL), 0) for p in ALL}) for v in ALL}   # version, list, partition -> home, term, checkers, home since
    # Every partition begins with the same checkers everywhere.
    view = {v: view[0] for v in ALL}
    closed = {v: set() for v in ALL}; seen = {v: [0] * n for v in ALL}
    settled = {}; known = {v: [0] * n for v in ALL}; tail = {v: {} for v in ALL}   # tail: proven, not settled
    twice = working = at_settled = total = again = 0; groups = [ALL]
    order = sorted(ALL, key=lambda _: R.random())
    for s in range(1, steps):
        if scenario == 'splits' and R.random() < .35:
            up = {v for v in ALL if R.random() > R.choice([0, .1, .3, .5])} or {0}
            parts = [set() for _ in range(R.choice([1, 1, 2, 3]))]
            for v in up: R.choice(parts).add(v)
            groups = [frozenset(g) for g in parts if g]
        elif scenario == 'one split' and s == 5: groups = [frozenset(order[:6]), frozenset(order[6:])]
        elif scenario == 'one split' and s == 45: groups = [ALL]
        elif isinstance(scenario, int) and s == 5: groups = [frozenset(order[scenario:])]
        elif scenario == 'gradual' and s % 5 == 4 and len(groups[0]) > 1: groups = [frozenset(sorted(groups[0])[1:])]
        for g in groups:
            ver, lst, at = max((view[v] for v in g), key=lambda x: x[0])
            pos = [max(known[v][p] for v in g) for p in ALL]
            for v in g:
                known[v] = list(pos)
                for u in g: seen[v][u] = s
            gone = {u for u in ALL - g if all(s - seen[v][u] >= long_ for v in g)}
            old = lst - gone
            if 2 * W(old & g) > W(old) and g != lst:
                at = dict(at); ver += 1
                for p, (home, term, chk, since) in at.items():
                    c = chk - gone
                    if home in g: at[p] = (home, term + 1, draw(g), since)          # the home itself goes over to new checkers
                    elif not c or 2 * len(c & g) > len(c): at[p] = (R.choice(sorted(g)), term + 1, draw(g), ver)
                    else: continue
                    for v in chk & g: closed[v].add((p, term))
                lst = g
            for v in g: view[v] = (ver, lst, at)
            for v in g:                                                     # whoever is no longer the home gives its tail back
                for p in [p for p in tail[v] if (at[p][0], at[p][3]) != (v, tail[v][p][2])]: again += len(tail[v].pop(p)[1])
            for p, (home, term, chk, since) in at.items():
                total += 1
                if home not in g: continue
                start, work, _ = tail[home].get(p, (pos[p], [], since))
                work = work + [(home, term, s)]; working += 1               # never waits
                if 3 * sum((p, term) not in closed[c] for c in chk & g) >= 2 * len(chk):
                    for i, result in enumerate(work):
                        twice += settled.setdefault((p, start + i), result) != result
                    for v in g: known[v][p] = start + len(work)
                    at_settled += 1; tail[home].pop(p, None)
                else: tail[home][p] = (start, work, since)
    return twice, working / total, at_settled / total, again

if __name__ == '__main__':
    N = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    for name, scenario, long_ in (('splits and losses at random', 'splits', 10**9), ('one after another, down to one', 'gradual', 10**9),
            ('5 of 12 at once, for good', 5, 10**9), ('8 of 12 at once, for good', 8, 10**9),
            ('8 of 12 at once, silent ones out after 20', 8, 20), ('split in half for 40, silent out after 50', 'one split', 50),
            ('split in half for 40, silent out after 20', 'one split', 20)):
        r = [run(i, scenario=scenario, long_=long_) for i in range(N)]
        m = lambda j: 100 * sum(x[j] for x in r) / N
        print(f'{name:42} settled twice in {sum(x[0] > 0 for x in r):4} of {N}   at work {m(1):3.0f}%  settled at once {m(2):3.0f}%  run again {m(3)/100:.1f}')
