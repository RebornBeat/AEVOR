"""How far before a checkpoint must the candidate line lie? (29 §1.8c, F-43, R-169)    some seconds

Validators run at paces of their own. Shortly before each checkpoint lies a line. Whoever crosses
it without having heard of another is a candidate, and its preview tells everybody. Whoever has
heard of one trails behind. If several cross before they have heard of each other, a value fixed
beforehand picks one of them, the same for everybody who knows them all.

It goes wrong when somebody reaches the checkpoint before it has heard of the one that would have
been picked: then two are established for one height. What decides is how long the way from the
line to the checkpoint takes, against the longest way a preview has round the world.

  way        from the line to the checkpoint, in ripples (1 = the longest way of a preview)
  candidates how many cross before they have heard of another
  two        share of checkpoints that two or more establish
  late       with a third of the validators silent as soon as they are picked: ripples lost until
             the next in line has taken over (one ripple to notice each)
What it does not say: how long a ripple is in a real network, and nothing about cheats who say
they have crossed and have not. Their place is checked like every other (§1.0c).
"""
import random

RIPPLE = 150.0  # milliseconds


def race(dice, n, way, spread):
    """Times at which each crosses the line; a preview takes up to one ripple to each other."""
    cross = [dice.random() * spread for _ in range(n)]
    hear = [[0 if a == b else RIPPLE * (0.1 + 0.9 * dice.random()) for b in range(n)] for a in range(n)]
    order = sorted(range(n), key=cross.__getitem__)
    candidates = []
    for v in order:
        if all(cross[c] + hear[c][v] > cross[v] for c in candidates):
            candidates.append(v)
    value = {c: dice.random() for c in candidates}
    leads = 0
    for c in candidates:
        there = cross[c] + way * RIPPLE
        known = [d for d in candidates if cross[d] + hear[d][c] <= there]
        leads += max(known, key=value.__getitem__) == c
    return len(candidates), leads


if __name__ == "__main__":
    for n in (4, 20, 100):
        print(f"{n} validators   way  candidates      two")
        for way in (0.0, 0.07, 0.25, 0.5, 1.0, 1.5, 2.0):
            dice, rounds = random.Random(7), 4000 if n < 100 else 600
            got = [race(dice, n, way, RIPPLE) for _ in range(rounds)]
            assert all(leads >= 1 for _, leads in got), "somebody always goes on"
            print(f"{way:>19.2f} {sum(c for c, _ in got) / rounds:>11.1f} {sum(l > 1 for _, l in got) / rounds:>8.1%}")
    dice = random.Random(3)
    lost = []
    for _ in range(100_000):
        k = 0
        while dice.random() < 1 / 3:
            k += 1
        lost.append(k)
    print(f"\na third silent when picked: {sum(lost) / len(lost):.2f} ripples lost on average, more than 3 in {sum(k > 3 for k in lost) / len(lost):.1%}")
    print("1% of a checkpoint that takes one second is 10 ms, 0.07 of a ripple of 150 ms")
