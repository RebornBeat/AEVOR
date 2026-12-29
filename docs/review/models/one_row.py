#!/usr/bin/env python3
"""One row of checkpoints, also when some do not hear the others for a while (`29` §1.8f; `35` A23).

Validators go on whatever they hear. When they hear each other again there is one row, and whoever was
not there comes in. How does a node tell which row that is, and when does it come in? Three ways are tried on the
same networks:

  length   the row that has got furthest, at once (what the program did in `a12ddd0`, the model's own idea)
  at once  `29` §1.8, rules 4 and 5: the row at which more than half of the list have come in (or exactly half,
           with the first on the list). If there is none: as at the candidate line (§1.8c), whoever is ahead,
           and head to head if they are as good as level. Whoever was noted as vanished and shows itself again
           before that counts stays on the list (§1.8f). And whoever was not there comes in at once
  next     the same row; but its strands go ahead, and it comes in with the next checkpoint, which has woven them
           in. Until then it establishes none of its own, as long as it hears anybody

Always first: something that may happen only once (a new list), and where all have been already. Each signs
once for each height, and helps no second list to count (§1.8, rule 2).
A checkpoint is (height, the one before, maker, whether it names more than half for the one before, strands).
Not modelled: what is in the strands (`both_parts.py`), two homes that write the same thing (R-180), cheats, the time
a calculation takes, and coming back to the list by saying so. Run: python3 -I one_row.py [networks] [way ...]

Results (2026-12-28, 2,000 networks; a message takes 1 to 3 moments):

                                                        length      at once     next
  one row again after so many moments, at most          7           10          26 (in the middle case 2)
  more than half were there and had to go over          83 of 1,331 0 of 1,328  0 of 1,323
  networks in which somebody there was taken off        196         3           3 (silent for 80 moments, 60 allowed)
  networks in which something somebody had went away    1,014       977         0
  two lists side by side                                0           0           0

With `next` everything shared was woven in at the end, in every network. One lost word nearly spoiled that: whoever
has a strand has to say so again when its maker sends it again (`35` A6), or it is never woven in and
whoever waits for it never comes in.
"""
import random, sys

OUT, LEVEL, WAY = 60, 3, 6  # moments of silence until off the list; as good as level; from the line to the checkpoint
PATIENCE = 12  # so long without a word of the others, and it goes on by itself again


def enough(lst, by):
    return 2 * len(by & lst) > len(lst) or 2 * len(by & lst) == len(lst) and min(lst) in by


class Net:
    def __init__(self, rng, rule):
        self.rng, self.rule = rng, rule
        self.dice = random.Random(rng.random())  # for the strands alone
        self.n = rng.randrange(3, 10)
        everybody = frozenset(range(self.n))
        # height, before, maker, list, silent since, on its way out, how often followed since, moves only once
        self.c = [dict(h=0, up=None, by=None, lst=everybody, since={}, out=None, stage=0, once=False, names=True, moved=0, all=set(), has=frozenset())]
        self.known = [{0} for _ in everybody]
        self.conf = [{0: set(everybody)} for _ in everybody]
        self.tip, self.root, self.last, self.at, self.lock = ([0] * self.n for _ in range(5))
        self.line = [{} for _ in everybody]
        self.heard = [{v: 0 for v in everybody} for _ in everybody]
        self.post, self.now = [], 0
        self.gone = set(rng.sample(sorted(everybody), rng.randrange(self.n))) if rng.random() < .3 else set()
        self.group = [0] * self.n
        self.pace = [rng.randrange(1, 12) for _ in everybody]
        self.news = [True] * self.n  # whether it has heard anything that could change its row
        self.strands = [set() for _ in everybody]  # those it has; (maker, number)
        self.shared = [set() for _ in everybody]  # its own that somebody else has
        self.made, self.away, self.waits = [0] * self.n, 0, [None] * self.n
        self.longest = 0  # how long somebody has held back at most
        self.back = self.again = None  # when all heard each other again; when more than half came in at one again

    def there(self):
        return [v for v in range(self.n) if v not in self.gone]

    def up(self, a, h):
        while self.c[a]['h'] > h:
            a = self.c[a]['up']
        return a

    def on(self, a, b):
        return self.c[a]['h'] <= self.c[b]['h'] and self.up(b, self.c[a]['h']) == a

    def place(self, h, v):
        return hash((h * 7919 + 13, v, 99991)) & 0xffff  # of whole numbers only, so it is the same in every run

    def tell(self, v, what):
        for w in range(self.n):
            if w != v and w not in self.gone and self.group[w] == self.group[v]:
                self.post.append((self.now + self.rng.randrange(1, 4), w, v, what))

    def hear(self, groups):
        """From now on these hear each other, and give each other what they have."""
        self.group = groups
        for v in self.there():
            self.tell(v, ('all', set(self.known[v]), [(i, set(by)) for i, by in self.conf[v].items()], set(self.strands[v])))

    def row(self, v):
        """The row as this node sees it, from the oldest that is open here."""
        at, conf = self.root[v], self.conf[v]
        under, reach, there, once, everybody = {}, {}, {}, {}, {}
        self.known[v] = {i for i in self.known[v] if self.c[i]['h'] >= self.c[at]['h']}
        for i in sorted(self.known[v], key=lambda i: -self.c[i]['h']):
            c = self.c[i]
            by, lst = conf.get(i, set()), self.c[c['up']]['lst'] if c['up'] is not None else c['lst']
            below = under.get(i, [])
            everybody[i] = set(by).union(*(everybody[j] for j in below))
            reach[i] = max([c['h']] + [reach[j] for j in below])
            has = c['h'] if enough(lst, by) else 0
            there[i] = max([has] + [there[j] for j in below])
            once[i] = max([has if c['once'] else 0] + [once[j] for j in below])
            under.setdefault(c['up'], []).append(i)
        while under.get(at):
            here, lst = under[at], self.c[at]['lst']
            first = lambda i: (lst <= everybody[i], once[i], there[i] if self.rule != 'length' else 0)
            most = max(map(first, here))
            here = [i for i in here if first(i) == most]
            far = max(reach[i] for i in here) - (LEVEL if self.rule != 'length' else 0)
            here = [i for i in here if reach[i] >= far]
            at = min(here, key=lambda i: (self.place(self.c[i]['h'], self.c[i]['by']), i))
        return at

    def may_sign(self, v, i):
        """It helps no second list to count."""
        c, lock = self.c[i], self.lock[v]
        if self.on(lock, i) or c['h'] <= self.c[self.root[v]]['h']:
            return True
        while c['h'] > self.c[lock]['h'] + 1:
            if c['names']:
                return True
            c = self.c[c['up']]
        return False

    def make(self, v):
        up = self.c[self.tip[v]]
        names = enough(self.c[up['up']]['lst'] if up['up'] is not None else up['lst'], self.conf[v].get(self.tip[v], set()))
        since = {w: up['since'].get(w, self.at[v]) for w in up['lst'] if w != v and self.heard[v][w] < self.at[v]}
        lst, out, stage, moved, once = up['lst'], up['out'], up['stage'], up['moved'], False
        if out and self.rule != 'length':
            out = frozenset(w for w in out if w in since) or None  # whoever is there again is not out
        if out:
            stage, once = stage + 1 if names else 0, True
            if stage >= 2:
                lst, out, stage, moved = lst - out, None, 0, moved + 1
        elif late := frozenset(w for w, t in since.items() if self.now - t > OUT):
            out, stage, once = late if late < lst else None, 0, late < lst
        self.c.append(dict(h=up['h'] + 1, up=self.tip[v], by=v, lst=lst, since=since, out=out, stage=stage, once=once,
                           names=names, moved=moved, all=set(),
                           has=up['has'] | {s for s in self.strands[v] if s[0] != v or s in self.shared[v]}))
        self.known[v].add(len(self.c) - 1)
        self.news[v] = True
        self.tell(v, ('checkpoint', len(self.c) - 1))

    def step(self):
        self.now += 1
        due = [m for m in self.post if m[0] <= self.now]
        self.post = [m for m in self.post if m[0] > self.now]
        for _, w, v, what in due:
            if self.group[w] != self.group[v]:
                continue
            self.heard[w][v] = self.now
            self.news[w] |= what[0] not in ('line', 'here')
            for i in {'checkpoint': [what[1]], 'all': what[1]}.get(what[0], []):  # with what leads there
                while i is not None and i not in self.known[w] and self.c[i]['h'] >= self.c[self.root[w]]['h']:
                    self.known[w].add(i)
                    i = self.c[i]['up']
            if what[0] == 'all':
                for i, by in what[2]:
                    self.conf[w].setdefault(i, set()).update(by)
                new = what[3] - self.strands[w]
                self.strands[w] |= new
                if new:
                    self.tell(w, ('has', new))
                self.shared[w] |= {s for s in what[3] if s[0] == w}  # whoever sends it has it
            elif what[0] == 'strand':
                self.strands[w].add(what[1])
                self.tell(w, ('has', {what[1]}))
            elif what[0] == 'has':
                self.shared[w] |= {s for s in what[1] if s[0] == w}
            elif what[0] == 'comes in':
                self.conf[w].setdefault(what[1], set()).add(v)
            elif what[0] == 'line':
                self.line[w].setdefault(what[1], []).append((what[2], self.place(self.c[what[1]]['h'] + 1, v), v, self.now))
        for v in self.there():
            if self.dice.random() < .03:
                self.made[v] += 1
                self.strands[v].add((v, self.made[v]))
                self.tell(v, ('strand', (v, self.made[v])))
            self.act(v)

    def act(self, v):
        row = self.row(v) if self.news[v] or self.waits[v] is not None else self.tip[v]
        self.news[v] = False
        missing = self.c[self.tip[v]]['has'] - self.c[row]['has']
        if self.rule == 'next' and not self.on(self.tip[v], row) and missing:
            # It was not there. What it has goes ahead; it comes in with the checkpoint that has all of it, and
            # establishes none of its own meanwhile, as long as it hears anybody.
            if self.waits[v] is None:
                self.waits[v] = self.now
                self.tell(v, ('all', set(self.known[v]), [], set(self.strands[v])))
            elif (self.now - self.waits[v]) % 10 == 0:
                self.tell(v, ('here', None))
            self.longest = max(self.longest, self.now - self.waits[v])
            if any(self.now - self.heard[v][w] <= PATIENCE for w in range(self.n) if w != v):
                return
            row = self.tip[v]
        else:
            self.waits[v] = None
            if row != self.tip[v] and not self.on(self.tip[v], row) and missing:
                self.away += 1
        if row != self.tip[v]:
            self.tip[v], self.at[v] = row, self.now
            c = self.c[row]
            if c['h'] > self.last[v] and v in self.c[c['up']]['lst'] and self.may_sign(v, row):
                self.last[v] = c['h']
                if c['names'] and self.c[c['up']]['once']:
                    self.lock[v] = c['up']
                self.conf[v].setdefault(row, set()).add(v)
                self.tell(v, ('comes in', row))
                c['all'].add(v)
                if self.back is not None and self.again is None and enough(self.c[c['up']]['lst'], c['all']):
                    self.again = self.now - self.back
            # Where everybody on the list has been, nobody goes below it any more.
            at = row
            while at != self.root[v]:
                if self.c[self.c[at]['up']]['lst'] <= self.conf[v].get(at, set()):
                    self.root[v] = at
                    break
                at = self.c[at]['up']
            return
        tip = self.tip[v]
        if v not in self.c[tip]['lst'] or self.now < self.at[v] + self.pace[v]:
            return
        line = self.line[v].setdefault(tip, [])
        mine = next((x for x in line if x[2] == v), None)
        if not mine:
            line.append((len(line), self.place(self.c[tip]['h'] + 1, v), v, self.now))
            self.tell(v, ('line', tip, len(line) - 1))
        elif sorted(line)[0][2] == v and self.now >= mine[3] + WAY or self.now >= mine[3] + 4 * WAY:
            if not any(self.c[i]['up'] == tip for i in self.known[v]):
                self.make(v)

    def furthest(self):
        return max((self.tip[v] for v in self.there()), key=lambda t: self.c[t]['h'])


def run(seed, rule):
    rng = random.Random(seed)
    net = Net(rng, rule)
    for _ in range(rng.randrange(20, 60)):
        net.step()
    for _ in range(rng.randrange(1, 3)):
        net.hear([rng.randrange(rng.choice((2, 2, 3))) for _ in range(net.n)])
        for _ in range(rng.choice((10, 40, 150, 400))):
            net.step()
    # A group in which more than half of the list are there and have come in at one.
    larger = next((v for v in net.there() if net.tip[v] and enough(net.c[net.c[net.tip[v]]['up']]['lst'], net.conf[v].get(net.tip[v], set()))), None)
    theirs = net.tip[larger] if larger is not None else 0
    lists = {v: net.c[net.tip[v]]['lst'] for v in net.there()}
    net.hear([0] * net.n)
    since, net.back = None, net.now
    for _ in range(600):
        net.step()
        far = net.furthest()
        since = (since or net.now) if all(net.on(net.tip[v], far) for v in net.there()) else None
    far = net.furthest()
    # Whoever is there and was on every list, and is on none now.
    lost = sum(all(v in lst for lst in lists.values()) and v not in net.c[far]['lst'] for v in net.there())
    could = enough(net.c[far]['lst'], set(net.there()))
    # Two rows on each of which a new list has come to count.
    news = [i for i, c in enumerate(net.c) if c['up'] is not None and c['moved'] > net.c[c['up']]['moved'] and enough(net.c[c['up']]['lst'], c['all'])]
    twice = any(not net.on(a, b) and not net.on(b, a) for a in news for b in news)
    whole = all(s in net.c[far]['has'] for v in net.there() for s in net.strands[v] if s[0] == v and s[1] <= net.made[v] - 3)
    return (since - net.back if since else None), larger is not None, not net.on(theirs, far), lost, twice, could, net.again, net.away, net.longest, whole


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    print(f"{count} networks of 3 to 9, in which some do not hear the others for 10 to 800 moments, "
          f"and in a third of which some never come back", flush=True)
    far = lambda times: f"median {times[len(times) // 2]}, 99% {times[len(times) * 99 // 100]}, longest {times[-1]}"
    for rule in sys.argv[2:] or ('length', 'at once', 'next'):
        results = [run(seed, rule) for seed in range(count)]
        took = sorted(r[0] for r in results if r[0] is not None)
        again = sorted(r[6] if r[6] is not None else 600 for r in results if r[5])
        print(f"  {rule}\n    one row again after: {far(took)}; not within 600: {count - len(took)}"
              f"\n    more than half come in at one again after: {far(again)}"
              f"\n    more than half were there, and had to come over to fewer: {sum(r[1] and r[2] for r in results)} of {sum(r[1] for r in results)}"
              f"\n    networks in which somebody who is there was taken off the list: {sum(r[3] > 0 for r in results)}"
              f"\n    two new lists side by side: {sum(r[4] for r in results)}"
              f"\n    somebody saw something go away for a moment: {sum(r[7] for r in results)} times in {sum(r[7] > 0 for r in results)} networks"
              f"\n    held back at most: {far(sorted(r[8] for r in results))}"
              f"\n    networks in which all strands were woven in (never what only one had, who is alone): {sum(r[9] for r in results)}", flush=True)


main()
