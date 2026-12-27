"""How many calculate each section of a lane? (29 §1.8b, F-42, R-167)     a few seconds

Whoever is drawn for a home takes sections of its lanes, not whole lanes. A false section gets
through only if everybody who calculated it cheats together with the producer. One honest one is
enough, because its own calculation is what counts and not a majority.

  k         how many calculate each section
  cheats    share of the stake that belongs together with the producer
  through   chance that one false section meets only cheats
  ever      the same over all tries it can pay for: each costs 10% of its stake, until a tenth
            of it is left (22 tries). Never put right by anybody else who looks, so this is the
            worst case; watchers of their own choice come on top
  work      what a validator calculates for others, beside its own lane, when all make as much
  gain      how much more a network of n does than one machine: n / (1 + k)
This is about how many are drawn so that surely somebody looks. Nobody waits for them.
Compared with: every one of the drawn 64 calculates the whole lane.
What it does not say: how long it takes over a real network, and that making and calculating
along cost the same is only measured on one laptop (158 against 169 ms for 5,000 payments).
"""
import random

TRIES = 22


def through(n, cheats, k):
    """All k places, drawn without putting back from n - 1 others, are cheats."""
    bad, p = round(n * cheats) - 1, 1.0
    for i in range(k):
        p *= max(bad - i, 0) / (n - 1 - i)
    return p


def tried(n, cheats, k, rounds=200_000, seed=1):
    """The same by throwing dice, as a check of the sum above."""
    dice, bad = random.Random(seed), round(n * cheats) - 1
    return sum(all(x < bad for x in dice.sample(range(n - 1), k)) for _ in range(rounds)) / rounds


if __name__ == "__main__":
    print("check by dice, 100 validators, a third cheats, 3 for each section:",
          f"{through(100, 1 / 3, 3):.4f} calculated, {tried(100, 1 / 3, 3):.4f} thrown\n")
    for n in (10, 100, 1000):
        print(f"{n} validators")
        print("   k   work    gain |  through / ever, with this share of cheats")
        print("                    |" + "".join(f"{c:>20.0%}" for c in (0.1, 0.2, 1 / 3, 0.45)))
        for k in (2, 3, 5, 8, 12, 16, 43, 64):
            if k > n - 1:
                continue
            cells = ""
            for c in (0.1, 0.2, 1 / 3, 0.45):
                p = through(n, c, k)
                cells += f"{p:>11.1e} {1 - (1 - p) ** TRIES:>8.1e}"
            print(f"{k:>4} {k:>5}x {n / (1 + k):>7.1f} |{cells}")
        print()
