"""Can somebody show two versions of its own lane, both calculated correctly?

Kept as the reason why no draw settles it. Neither of the two ways below is the design any more:
the candidate line took their place (29 §1.8c, F-43, `candidate_line.py`).

A false result shows when it is calculated again. Two *different and correct* lanes for one number
do not: each is right by itself. An enclave signs a number once, so this takes broken hardware.
Then the signatures "this is the only one" decide. Two thirds have to sign, everybody signs one.
Both versions reach two thirds only if a third sign both, and if the honest are kept apart, half
of them seeing one and half the other, for as long as it takes.

  drawn   the 64 drawn for that home sign (F-40 as it stands). The draw is new with each
          checkpoint, so a cheat waits for one that suits it
  all     everybody on the list signs, by stake. They keep all lanes anyway; it costs a signature
Printed: chance of one draw in which a third are cheats, and how many checkpoints until then.
And for false results: chance that all 12 who calculate a section are cheats, with a majority.
"""
from math import ceil, comb

DRAWN = 64
NEED = ceil(2 * DRAWN / 3)          # signatures for one version
BOTH = 2 * NEED - DRAWN             # that many have to sign both


def at_least(n, p, k):
    return sum(comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k, n + 1))


if __name__ == "__main__":
    print(f"{NEED} of {DRAWN} sign for one version; {BOTH} have to sign both\n")
    print("cheats   one draw suits them   checkpoints until then   if all sign")
    for c in (0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 1 / 3, 0.40, 0.51, 0.67):
        p = at_least(DRAWN, c, BOTH)
        print(f"{c:>5.0%} {p:>18.1e} {1 / p:>22,.0f}   {'possible' if c >= 1 / 3 else 'not possible'}")
    print("\ncheats   all 12 of a section cheat   ever, 22 tries")
    for c in (1 / 3, 0.51, 0.60, 0.67, 0.80, 0.90):
        p = c**12
        print(f"{c:>5.0%} {p:>22.1e} {1 - (1 - p) ** 22:>18.1%}")
