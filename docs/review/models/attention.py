#!/usr/bin/env python3
"""Whom does a validator look at, if it cannot look at everybody? (`29` §1.0n, R-157; `35` A14)

Everybody has room to look at a few others beside its own work. In each step (one ripple) it looks at one
splice of each of them and compares. Different ways to choose them are tried on the same networks:

  fastest   whoever is ahead                                          (the popularity attack aims at this)
  nearest   whoever is heard soonest
  score     aligned and proven, then my pace, then near; nobody gets more than its part; none by lot
  score +x  the same, with x of the room for some drawn by lot from all

Asked:
  seen      somebody begins to be false: how many steps until an honest one looks at it. Once the fastest,
            once anybody, once a newcomer that nobody knows yet
  round     somebody new is surrounded: a fifth of all belong together, answer it before anybody else
            does, go at its pace and show it what it has itself. Steps until it looks at anybody else
  most      the largest part of all looks that a single one gets

The sections that are drawn as a duty (`35` A10, twelve for each) come on top and are left out here: they see
everything false at once. This says what attention does by itself. Not said: anything about time on real
machines, and how much room there is. Run: python3 -I attention.py [networks]

Results (2026-12-28, 40 networks): by speed, nearness or the factors alone somebody is never seen, or somebody
surrounded never sees out; with 10% by lot all was seen within 4 steps, and the surrounded one saw out within 10.
"""
import random, sys

N, ROOM, STEPS = 100, 8, 400
ALIGNED, PACE = 0.6, 0.4  # how much each counts; near decides only between those who are alike


def network(rng):
    pace = [rng.lognormvariate(0, .5) for _ in range(N)]
    at = [(rng.random(), rng.random()) for _ in range(N)]
    far = lambda a, b: ((at[a][0] - at[b][0]) ** 2 + (at[a][1] - at[b][1]) ** 2) ** .5
    return pace, [[far(a, b) for b in range(N)] for a in range(N)]


def choose(rule, drawn, rng, me, pace, far, right, looks):
    others = [v for v in range(N) if v != me]
    if rule == 'fastest':
        return sorted(others, key=lambda v: -pace[v])[:ROOM]
    if rule == 'nearest':
        return sorted(others, key=lambda v: far[me][v])[:ROOM]
    lot = sum(rng.random() < drawn for _ in range(ROOM))
    chosen = rng.sample(others, lot)

    def worth(v):
        aligned = right[me][v] / (right[me][v] + 3)  # begins with nothing and is earned place by place
        same_pace = min(pace[v] / pace[me], pace[me] / pace[v])
        return -round(10 * (ALIGNED * aligned + PACE * same_pace)), far[me][v]
    # Nobody has a place for good: one of them is given to the next in the order, in turn.
    order = [v for v in sorted(others, key=worth) if v not in chosen]
    keep = order[:ROOM - lot]
    if keep and len(order) > len(keep) and rng.random() < .5:
        keep[-1] = order[len(keep) + looks % min(ROOM, len(order) - len(keep))]
    return chosen + keep


def run(seed, rule, drawn):
    rng = random.Random(seed)
    pace, far = network(rng)
    right = [[0] * N for _ in range(N)]
    new = rng.randrange(N)
    begin = 40
    false = {'fastest': max(range(N), key=pace.__getitem__), 'any': rng.randrange(N), 'new': new}
    seen = dict.fromkeys(false)
    victim = rng.choice([v for v in range(N) if v != new])
    group = set(sorted((v for v in range(N) if v != victim), key=lambda v: far[victim][v])[:N // 5])
    for v in group:
        pace[v] = pace[victim]
    out, got = None, [0] * N
    for step in range(STEPS):
        for me in range(N):
            watched = choose(rule, drawn, rng, me, pace, far, right, step)
            for v in watched:
                if v == new and step < begin - 1:
                    continue  # it is not there yet
                got[v] += 1
                right[me][v] += 1
                if me == victim and v not in group and out is None:
                    out = step + 1
                if step >= begin:
                    for kind, who in false.items():
                        if v == who and seen[kind] is None:
                            seen[kind] = step - begin + 1
        if out is not None and all(seen.values()):
            break
    return seen, out, max(got) / sum(got)


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    print(f"{count} networks of {N}, room for {ROOM} at a time; steps until seen: median, worst (– = not in {STEPS - 40})")
    print("              the fastest      anybody       a newcomer    surrounded      most")
    for name, rule, drawn in (('fastest', 'fastest', 0), ('nearest', 'nearest', 0), ('score', 'score', 0),
                              ('score +2%', 'score', .02), ('score +5%', 'score', .05), ('score +10%', 'score', .1), ('score +20%', 'score', .2)):
        results = [run(seed, rule, drawn) for seed in range(count)]
        show = lambda values: (lambda s: f"{s[len(s) // 2] if s[len(s) // 2] < 999 else '–':>4} {s[-1] if s[-1] < 999 else '–':>5}")(sorted(v if v is not None else 999 for v in values))
        kinds = '    '.join(show([r[0][kind] for r in results]) for kind in ('fastest', 'any', 'new'))
        print(f"  {name:11} {kinds}    {show([r[1] for r in results])}    {max(r[2] for r in results):8.1%}", flush=True)


main()
