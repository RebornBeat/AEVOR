#!/usr/bin/env python3
"""Coming in at a checkpoint side by side (docs/review/29, 1.8e).

A checkpoint is established by the first. It covers strands: sections of the homes' lanes, each with the
fingerprint at its end. Every other validator comes in when it gets there and brings the strands it has
calculated on its way. Two questions:

1. Does the order in which they come in change anything? Tried by laying the same strands together in
   many random orders and groupings.
2. How long does somebody who comes in need, in steps of one strand, if what it has already is only
   compared and what is missing is calculated side by side; against going over all, one after the other;
   and against coming in only when the one before it is done?

What it does not say: anything about time on a real machine or between machines. One strand is one step,
comparing costs nothing, and every validator has the same number of cores.
"""
import random


def lay(picture, strands):
    """Lay strands on a picture: place -> fingerprint -> who has calculated it."""
    out = {place: {mark: set(who) for mark, who in marks.items()} for place, marks in picture.items()}
    for place, mark, who in strands:
        out.setdefault(place, {}).setdefault(mark, set()).add(who)
    return out


def join(a, b):
    return lay(a, [(place, mark, who) for place, marks in b.items() for mark, all_ in marks.items() for who in all_])


def order_changes_nothing(rounds, rng):
    different = missed = blamed = 0
    for _ in range(rounds):
        validators, places = rng.randint(4, 20), rng.randint(5, 60)
        false_place = rng.randrange(places)
        cheat = rng.randrange(validators)
        bring = []
        for v in range(validators):
            mine = rng.sample(range(places), rng.randint(1, places))
            if v == cheat and false_place not in mine:
                mine.append(false_place)
            bring.append([(p, "false" if (v == cheat and p == false_place) else "true", v) for p in mine])
        results = []
        for _ in range(6):
            order = bring[:]
            rng.shuffle(order)
            cut = rng.randint(0, validators)
            left, right = {}, {}
            for strands in order[:cut]:
                left = lay(left, strands)
            for strands in order[cut:]:
                right = lay(right, strands + strands)  # heard twice
            results.append(join(left, right))
        different += any(r != results[0] for r in results)
        divided = {p for p, marks in results[0].items() if len(marks) > 1}
        others = any(p == false_place and v != cheat for strands in bring for p, _, v in strands)
        missed += others and false_place not in divided
        blamed += bool(divided - {false_place})
    return different, missed, blamed


def steps(validators, strands, cores, share, rounds, rng):
    """share: how much of what the checkpoint covers one has calculated on the way."""
    side, alone, queue = [], [], []
    for _ in range(rounds):
        need = []
        for _ in range(validators):
            missing = sum(rng.random() >= share for _ in range(strands))
            need.append(-(-missing // cores))
        side.append(max(need))
        alone.append(strands)
        queue.append(sum(need))
    mean = lambda values: sum(values) / len(values)
    return mean(side), mean(alone), mean(queue)


if __name__ == "__main__":
    rng = random.Random(28)
    rounds = 2000
    different, missed, blamed = order_changes_nothing(rounds, rng)
    print(f"{rounds} networks, each laid together in six random orders, some strands heard twice:")
    print(f"  another result: {different}; a false strand not seen though somebody else had it: {missed}; a true one doubted: {blamed}")
    print("steps until the last of 100 validators is in, 400 strands, 8 cores:")
    print("  has already | side by side | goes over all, one by one | one validator after the other")
    for share in (0.0, 0.5, 0.9, 0.99):
        a, b, c = steps(100, 400, 8, share, 50, rng)
        print(f"  {share:10.0%}  | {a:12.0f} | {b:25.0f} | {c:29.0f}")
