#!/usr/bin/env python3
"""Some validators did not hear the others for a while: what becomes of the valid payments they have made meanwhile?

`29` §1.8f. The owner's rule (2026-12-28): a valid payment made on a lane has been sent, and it stands.

Two ways are compared on the same random networks:
  anew      they are made anew by those who come in, at the price as it stands there
  together  their lanes are laid on the rails as they are, by the global price as it stood at the
            checkpoint each names; the bookmarks they stand on come with them

Written on the morning of that day, when the model still thought of "two parts of a cut network", each with a row of
checkpoints of its own. There is one row (`29` §1.8f; `one_row.py` says which). What is shown here does not depend on
it: only whether payments stand, not who comes in.

A payment is (number, from, to, amount, highest fee the sender signed). Only the home of an account spends from
it. What is sent to another home arrives with a checkpoint. Not modelled: messages, time, calls, false lanes.
Run: python3 -I both_parts.py [networks]
"""
import random, sys


def network(rng, moved):
    homes, accounts = 6, 24
    home = {a: a % homes for a in range(accounts)}
    start = {a: rng.randrange(50, 200) for a in range(accounts)}
    side = {h: rng.randrange(2) for h in range(homes)}
    parts = [{'bal': dict(start), 'price': 1, 'lanes': [], 'way': []} for _ in range(2)]
    lost = None
    if moved:  # the larger part takes a home of the other one off the list; a successor is home to its accounts
        larger = int(sum(side.values()) * 2 > homes)
        gone = [h for h in side if side[h] != larger]
        heirs = [h for h in side if side[h] == larger]
        if gone and len(heirs) > len(gone):
            lost = (gone[0], heirs[0], larger)
    number = [0] * accounts
    alt = [0] * accounts
    for step in range(12):
        for p, part in enumerate(parts):
            for h in range(homes):
                if side[h] != p:
                    continue
                txs = []
                for a in range(accounts):
                    mine = home[a] == h or lost and p == lost[2] and h == lost[1] and home[a] == lost[0] and step >= 6
                    if not mine or rng.random() > .4:
                        continue
                    most = part['price'] * rng.choice((1, 1, 2, 4))
                    amount = rng.randrange(1, 20)
                    if part['bal'][a] < amount + part['price']:
                        continue
                    heir = home[a] != h
                    n = (alt if heir else number)
                    n[a] += 1
                    to = rng.randrange(accounts)
                    part['bal'][a] -= amount + part['price']
                    part['way'].append((to, amount))
                    txs.append((n[a], a, to, amount, most, part['price']))
                if txs:
                    part['lanes'].append((h, len(part['lanes']), txs))
            for to, amount in part['way']:  # a checkpoint
                part['bal'][to] += amount
            part['way'] = []
            part['price'] = max(1, part['price'] + rng.choice((-1, 0, 0, 1)))
    return start, parts, lost


def together(start, lanes):
    """Every lane as it is. What a home spent it had, so the order between homes cannot matter."""
    bal, fees = dict(start), 0
    for _, _, txs in lanes:
        for _, a, to, amount, _, fee in txs:
            bal[a] -= amount + fee
            bal[to] += amount
            fees += fee
    return bal, fees


def anew(start, taken, other):
    """The lanes of `taken` stand; those of the other part are done anew at the price there."""
    bal, _ = together(start, taken['lanes'])
    changed = refused = 0
    for _, _, txs in other['lanes']:
        for _, a, to, amount, most, fee in txs:
            now = taken['price']
            if now > most or bal[a] < amount + now:
                refused += 1
                continue
            changed += now != fee
            bal[a] -= amount + now
            bal[to] += amount
    return changed, refused


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    seen = changed = refused = different = below = made = 0
    for seed in range(count):
        rng = random.Random(seed)
        start, parts, _ = network(rng, False)
        longer, shorter = sorted(parts, key=lambda p: -len(p['lanes']))
        c, r = anew(start, longer, shorter)
        changed, refused = changed + c, refused + r
        seen += sum(len(t) for _, _, t in shorter['lanes'])
        lanes = parts[0]['lanes'] + parts[1]['lanes']
        first = together(start, lanes)
        for _ in range(5):
            rng.shuffle(lanes)
            different += together(start, lanes) != first
        below += any(v < 0 for v in first[0].values())
        made += sum(first[0].values()) + first[1] != sum(start.values())
    print(f"{count} networks, each cut in two, {seen} payments made in the part with fewer lanes")
    print(f"  done anew on the other path:  {changed} cost another fee, {refused} no longer possible")
    print(f"  both laid together as they are: 0 changed; another result by order {different}, "
          f"an account below nothing {below}, money made or lost {made}")
    cases = twice = below = 0
    for seed in range(count):
        rng = random.Random(seed)
        start, parts, lost = network(rng, True)
        if not lost:
            continue
        cases += 1
        by = [{(a, n) for h, _, t in p['lanes'] for n, a, *_ in t if a % 6 == lost[0]} for p in parts]
        twice += bool(by[0]) and bool(by[1])
        below += any(v < 0 for v in together(start, parts[0]['lanes'] + parts[1]['lanes'])[0].values())
    print(f"{cases} networks in which a home moved meanwhile: in {twice} both homes spent from the same accounts, "
          f"in {below} more than was there")


main()
