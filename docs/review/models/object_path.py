#!/usr/bin/env python3
"""The path of an object: locked in a lane, unlocked by its user, gossiped to that lane (`29` §1.4, §1.5).

A lane is an environment that governance has approved. Every validator in it has it at home and stores what is
locked there. A user, who need not be a validator or run a node, signs: this object, in this version, is to do this.
That goes to the lane and is passed on there. No validator is the right one, and none can hold it back.

The rules that are tried (U1 to U9 in `29` §1.4a):
  the lane has it   whoever gets it passes it on before working on it
  one version, one use   whoever has one signature for a version takes up no other for it
  whoever is ready   the home the user gave it to enters it in its strand; if it shows in no strand within the
             margin, the next one that has it does. The same thing twice is one thing
  order      what a strand had taken in when it entered something comes before that. Two that had not seen each other
             are head to head: the random value of the checkpoint that has woven them in picks, for all the same
  counts     what the established checkpoint has woven in
Side lanes: a call takes its contracts, from whatever lane, into an execution lane and gives them back; private work
takes an object out until a time it names; a removed lane leaves its objects in the limbo lane until their user
signs them into an approved one.

Against that, what happens without one of the rules:
  arrival    everybody goes by the order in which things reached it
  one home   only the validator the user gave it to may enter it (the drift of 2026-12-23: "the home of an account")
  no version the same signature entered by two is carried out twice

Homes that hear nobody for a while, homes that hold back what they made, users that sign one version twice, users that
give the same thing to several, a lane that is removed. One row of checkpoints is taken as given (`one_row.py`).
Not modelled: false results (the proof finds them, §1.7), fees, contents that are hidden.
Run: python3 -I object_path.py [networks] [way ...]

Results (2026-12-28; 1,000 networks by the rules, 500 for each of the others; 8 out of 100 payments signed twice):

                                               the rules       arrival      no version       one home
  networks in which two homes had two states   0 of 1,000      452 of 500   0 of 500         0 of 500
  both signatures for one version were paid    0 of 5,444      0 of 2,739   649 of 2,396     0 of 2,651
  calls that ran twice                         0 of 19,449     0 of 9,761   3,996 of 8,367   0 of 9,278
  from signing to the checkpoint that counts,
  one in a hundred takes longer than           58 moments      58           58               75

By the rules no money was made or lost, and 315 lanes were taken off without anything being lost or stuck. 7,956 calls
took contracts of several lanes. 1,871 calls (one in ten, under this load) came out differently than the preview had
shown, because their order is fixed only with the checkpoint.

When is somebody who is to be paid sure, if no second signature is in sight? In 13,859 pairs, counted at any home that
had heard the others all along: at once 1,012 times wrong, after one margin 53 times, after two 6 times, after three
never. And when may money that has just come in be passed on? At once: 74 of 24,413 payments fell with somebody else's
cheat. After one margin 6 of 23,422, after three none of 23,357, with the checkpoint none of 46,302.

What the first forms of this model showed: (1) an object that goes into the limbo lane needs a new version, or whoever
had signed something just before can never sign again; (2) every signature needs a time limit, for the same reason;
(3) "in step" goes by how long something has been in the lane, not by when it was made; (4) whoever takes something in
has to have come in at the checkpoint it names (`35` A8, 1), or it judges it from an old state.
"""
import hashlib, random, sys
from collections import Counter, defaultdict

MARGIN = 12  # moments
FAR = 4  # a message takes 1 to 4 moments
WAIT = 20  # so long a call waits for something that is away


def number(*what):
    return int.from_bytes(hashlib.blake2b(repr(what).encode(), digest_size=8).digest(), "big")


class Signed:  # what a user has signed: the objects it unlocks, each with its version and lane, and what is to happen
    __slots__ = ("id", "who", "uses", "lane", "kind", "to", "sum", "on", "until", "at", "till")

    def __init__(self, id, who, uses, lane, kind, at, to=None, sum=0, on=(), until=0):
        self.id, self.who, self.uses, self.lane, self.kind, self.at = id, who, uses, lane, kind, at
        self.to, self.sum, self.on, self.until = to, sum, on, until
        self.till = at + 5 * MARGIN  # nobody takes it up after that


class State:
    def __init__(self):
        self.lane, self.ver, self.money, self.log, self.pot = {}, {}, {}, {}, {}
        self.away, self.waits, self.done, self.gone, self.twice = {}, [], {}, set(), 0
        self.fresh = {}  # user -> what has come in since the last checkpoint: (sum, from which payment or call, when)

    def copy(self):
        s = State()
        s.lane, s.ver, s.money, s.pot = dict(self.lane), dict(self.ver), dict(self.money), dict(self.pot)
        s.log, s.away, s.waits = {c: list(l) for c, l in self.log.items()}, dict(self.away), list(self.waits)
        s.done, s.gone, s.twice = dict(self.done), set(self.gone), self.twice
        s.fresh = {u: list(l) for u, l in self.fresh.items()}
        return s

    def total(self):
        return sum(self.money.values()) + sum(self.pot.values()) + sum(s.sum for s, _ in self.waits)

    def print(self):
        return number(sorted(self.lane.items()), sorted(self.ver.items()), sorted(self.money.items()), sorted(self.pot.items()),
                      sorted((c, tuple(l)) for c, l in self.log.items()), sorted(self.away.items()), sorted(self.done.items()))

    def fits(self, s):  # may it be unlocked like this, here and now?
        return all(self.ver[o] == v and self.lane[o] == s.lane and o not in self.away for o, v in s.uses.items())

    def run(self, s):  # in the execution lane: all its contracts are there, one call after the other
        for c in s.on:
            if self.lane[c] == "limbo":  # whoever may call it may unlock it: it goes along into an approved lane
                self.lane[c] = s.lane
            self.log[c].append(s.id)
        self.pot[s.on[0]] += s.sum
        self.done[s.id] = "ran"
        if len(self.log[s.on[0]]) % 3 == 0:  # so that the order makes a difference
            self.money[s.who] += self.pot[s.on[0]]
            self.fresh.setdefault(s.who, []).append((self.pot[s.on[0]], None, 0))
            self.pot[s.on[0]] = 0
            self.done[s.id] = "ran and won"

    def carry_out(self, s, now, versions=True):
        if s.kind == "back":  # private work returns
            if self.away.get(s.to, ("", 0))[0] == s.id[5:]:
                del self.away[s.to]
                self.log.setdefault(s.to, []).append(s.id)
                self.done[s.id] = "came back"
                self.home(s.to)
            else:
                self.done[s.id] = "too late"
            return
        if versions:
            if s.id in self.done:
                return
            if not self.fits(s):
                self.done[s.id] = "never was"
                return
        elif s.id in self.done:
            self.twice += 1
        for o in s.uses:
            self.ver[o] += 1
        if s.kind in ("pay", "call"):
            if self.money[s.who] < s.sum:
                self.done[s.id] = "not covered"
                return
            self.money[s.who] -= s.sum
        if s.kind == "pay":
            self.money[s.to] += s.sum  # only added: nobody has to unlock anything for it
            self.fresh.setdefault(s.to, []).append((s.sum, s, now))
            self.done[s.id] = "paid"
        elif s.kind == "call":
            if any(c in self.away for c in s.on):
                self.waits.append((s, now + WAIT))
                self.done[s.id] = "waits"
            else:
                self.run(s)
        elif s.kind == "move":
            for o in s.uses:
                self.lane[o] = s.to
            self.done[s.id] = "moved"
        elif s.kind == "private":
            for o in s.uses:
                self.away[o] = (s.id, s.until)
            self.done[s.id] = "went out"

    def home(self, o):  # back where it is locked; if that lane is no longer approved, in the limbo lane
        if self.lane[o] in self.gone:
            self.limbo(o)

    def limbo(self, o):
        """Held by all validators until its user signs it into an approved lane. It gets a new version, so that nothing
        that was signed for the old lane can turn up again, and the new signature is no second one for the same version."""
        self.lane[o] = "limbo"
        self.ver[o] += 1

    def checkpoint(self, signed, now, removed=(), versions=True, settled=True):
        for l in removed:
            self.gone.add(l)
            for o in self.lane:
                if self.lane[o] == l and o not in self.away:
                    self.limbo(o)
        for o, (_, until) in list(self.away.items()):
            if until < now:  # time over: as it was
                del self.away[o]
                self.home(o)
        for s, at in signed:
            self.carry_out(s, now if settled else at, versions)
        if settled:
            self.fresh = {}
        waits, self.waits = self.waits, []
        for s, until in waits:
            if not any(c in self.away for c in s.on):
                self.run(s)
            elif until < now:
                self.money[s.who] += s.sum
                if not settled:  # what comes back can be used with the checkpoint, like everything else
                    self.fresh.setdefault(s.who, []).append((s.sum, None, 0))
                self.done[s.id] = "time over, paid back"
            else:
                self.waits.append((s, until))


class Piece:  # what a home adds to its strand: what it had taken in of the others, the checkpoint it builds on, what is signed
    __slots__ = ("by", "n", "at", "seen", "on", "signed")

    def __init__(self, by, n, at, seen, on, signed):
        self.by, self.n, self.at, self.seen, self.on, self.signed = by, n, at, seen, on, signed


class Net:
    def __init__(self, seed, way, use="checkpoint"):
        r = self.r = random.Random(seed)
        self.way, self.use, self.now, self.shown, self.look_again = way, use, 0, {}, defaultdict(list)
        lanes = r.randrange(1, 4)
        self.n = r.randrange(max(4, 2 * lanes), 10)
        self.lane_of = [i % lanes for i in range(self.n)]
        self.removed = {}  # lane -> from which checkpoint on it is no longer approved
        if lanes > 1 and r.random() < .5:
            self.removed[r.randrange(lanes)] = r.randrange(3, 7)
        s = State()
        self.users = [f"u{i}" for i in range(r.randrange(4, 8))]
        self.contracts = [f"c{i}" for i in range(r.randrange(1, 4))]
        self.things = {f"t{i}": self.users[i] for i in range(2)}
        for o in self.users + self.contracts + list(self.things):
            s.lane[o], s.ver[o] = r.randrange(lanes), 0
        s.money = {u: 100 for u in self.users}
        s.pot, s.log = {c: 0 for c in self.contracts}, {c: [] for c in self.contracts}
        self.genesis, self.whole = s, s.total()
        n = self.n
        self.seen = [[0] * n for _ in range(n)]
        self.strand = [[] for _ in range(n)]
        self.has = [[] for _ in range(n)]  # pieces taken in, in the order they came
        self.by = [{} for _ in range(n)]  # since when a piece has been in the lane, as far as this home knows
        self.box = [{} for _ in range(n)]  # pieces that wait for something: -> when they came
        self.list = [{} for _ in range(n)]  # signed things known here: id -> (thing, since when to enter it)
        self.first = [{} for _ in range(n)]  # (object, version) -> the one signature taken up here
        self.rival = [set() for _ in range(n)]  # versions of which two signatures are known here
        self.entered = [set() for _ in range(n)]
        self.cps = [dict(seen=[0] * n, at=0, value=0, state=s, by=None)]
        self.at = [0] * n  # which checkpoint each has come in at
        self.mine = [s for _ in range(n)]
        self.out = defaultdict(list)  # hears nobody and is heard by nobody, from when to when
        for h in range(n):
            if r.random() < .3:
                a = r.randrange(5, 140)
                self.out[h].append((a, a + r.choice([6, 10, 40, 70])))
        self.hold = defaultdict(list)  # an operator that holds back what its enclave has made
        if r.random() < .5:
            a = r.randrange(5, 130)
            self.hold[r.randrange(n)].append((a, a + r.choice([8, 11, 20, 40])))
        self.helpers = 0  # operators that work together with a user who signs twice
        self.post = defaultdict(list)
        self.count, self.sure, self.places = 0, {}, {}
        self.given, self.twins, self.bad = {}, {}, Counter()
        self.view = {}

    def apart(self, a, b):
        return any(x <= self.now < y for h in (a, b) for x, y in self.out[h])

    def silent(self, h):
        return any(x <= self.now < y for x, y in self.out[h] + self.hold[h])

    def there(self, h):  # heard by the others within the margin
        return not any(x + MARGIN < self.now < y + FAR for x, y in self.out[h] + self.hold[h])

    def hears(self, h):  # and has heard them all through the last margin
        return not any(x <= self.now < y + MARGIN for x, y in self.out[h])

    def preview(self, h):  # the state as this home sees it: its checkpoint, and what it has taken in since
        key = (self.at[h], tuple(self.seen[h]), len(self.strand[h]))
        if self.view.get(h, (None,))[0] != key:
            s = self.mine[h].copy()
            s.checkpoint(self.order(h, self.cps[self.at[h]]["seen"], self.seen[h], 0), self.now, versions=self.way != "no version", settled=False)
            self.view[h] = (key, s)
        return self.view[h][1]

    def order(self, h, low, high, value):
        """What lies between two states of the strands, in the one order that follows from it."""
        pieces = {(p.by, p.n): p for p in self.has[h] if low[p.by] < p.n <= high[p.by]}
        if self.way == "arrival":
            return [(s, p.at) for p in self.has[h] if (p.by, p.n) in pieces for s in p.signed]
        done, out = list(low), []
        while pieces:
            free = [p for g in range(self.n) if (p := pieces.get((g, done[g] + 1))) and all(done[i] >= min(p.seen[i], high[i]) for i in range(self.n) if i != g)]
            p = min(free, key=lambda p: number(value, p.by, p.n))
            del pieces[p.by, p.n]
            done[p.by] += 1
            out += [(s, p.at) for s in p.signed]
        return out

    # what is signed goes to the lane

    def give(self, h, s, first):
        if s.id in self.list[h] or self.lane_of[h] != s.lane and s.lane != "limbo":
            return
        two = self.second(h, s)
        since = self.now if first else self.now + MARGIN
        if self.way == "one home" and not first or two:
            since = None
        self.list[h][s.id] = (s, since)
        for g in range(self.n):  # passed on before anything else, the second signature for a version too
            if g != h and (self.lane_of[g] == s.lane or s.lane == "limbo") and not self.silent(h):
                self.post[self.now + self.r.randint(1, FAR)].append(("signed", h, g, s))

    def second(self, h, s):
        """Is another signature for one of its versions known here, that could still count?"""
        two = False
        for o, v in s.uses.items():
            old = self.first[h].get((o, v))
            if old is None or old.id not in self.entered[h] and old.till + 3 * MARGIN < self.now:
                self.first[h][o, v] = s  # the earlier one was never taken up, and its time is over
            elif old.id != s.id:
                two = True
                self.rival[h].add((o, v))
        return two

    def enter(self, h):
        new = []
        if self.lane_of[h] in self.removed and len(self.cps) > self.removed[self.lane_of[h]]:
            return new  # its lane is no longer approved: it makes nothing that counts
        s = None
        for i, (x, since) in list(self.list[h].items()):
            if since is None or since > self.now or x.till < self.now or i in self.entered[h] and self.way != "no version":
                continue
            if i in self.entered[h] and since + 2 > self.now or i in {y.id for y in new}:
                continue
            if x.kind == "back":
                new.append(x)
                continue
            s = s or self.preview(h).copy()
            if any(s.ver[o] < v for o, v in x.uses.items()):
                continue  # an earlier one is not here yet
            if s.fits(x) and x.kind in ("pay", "call") and x.sum > s.money[x.who] - self.open(h, s, x.who):
                continue  # what it is to use is not settled yet
            if s.fits(x):
                s.carry_out(x, self.now)
                self.shown.setdefault(x.id, s.done.get(x.id))
                new.append(x)
            elif self.way == "no version" and i in self.entered[h]:
                self.list[h][i] = (x, None)
        return new

    def open(self, h, s, who):
        """How much of its money comes from something that is not settled yet?"""
        if self.use == "at once":
            return 0
        out = 0
        for sum_, x, at in s.fresh.get(who, []):
            if x is None or self.use == "checkpoint":
                out += sum_  # what a call has paid out arrives with the checkpoint
            elif self.now - at < self.use * MARGIN or any(k in self.rival[h] for k in x.uses.items()):
                out += sum_
        return min(out, s.money[who])

    def make(self, h):
        new = self.enter(h)
        news = self.seen[h] != (self.strand[h][-1].seen if self.strand[h] else [0] * self.n)
        if not new and not (news and self.r.random() < .5):
            return
        p = Piece(h, len(self.strand[h]) + 1, self.now, tuple(self.seen[h]), self.at[h], new)
        self.strand[h].append(p)
        self.take(h, p)
        for g in range(self.n):
            if g != h:
                self.send(h, g, p)

    def send(self, h, g, p):
        if self.apart(h, g) or self.silent(h):
            self.post[self.now + 5].append(("again", h, g, p))
        else:
            self.post[self.now + self.r.randint(1, FAR)].append(("piece", h, g, p))

    def take(self, h, p):
        self.has[h].append(p)
        self.by[h][p.by, p.n] = self.now
        self.seen[h][p.by] = p.n
        for s in p.signed:
            self.entered[h].add(s.id)
            self.second(h, s)
            if s.kind == "pay" and self.hears(h) and self.now - p.at <= MARGIN:
                for k in (0, 1, 2, 3):
                    self.look_again[self.now + k * MARGIN].append((k, h, s))

    def in_time(self, h, p, came):
        """The margin holds at both ends: it was shared within it, and it names what has been in the lane for longer."""
        if self.cps[self.at[h]]["at"] > came:
            return True  # it comes in with the checkpoint after
        if came - p.at <= MARGIN and not any(self.by[h].get((g, p.seen[g] + 1), p.at) < p.at - MARGIN for g in range(self.n) if g != p.by):
            return True
        nxt = self.at[h] + 1
        if nxt < len(self.cps) and self.cps[nxt]["seen"][p.by] >= p.n:
            return True  # the established checkpoint has woven it in
        return any(q.by != p.by and c - q.at <= MARGIN and q.seen[p.by] >= p.n for q, c in self.box[h].values())

    def unpack(self, h):
        more = True
        while more:
            more = False
            for k, (p, came) in list(self.box[h].items()):
                if p.n <= self.seen[h][p.by]:
                    del self.box[h][k]
                elif p.on <= self.at[h] and p.n == self.seen[h][p.by] + 1 and all(a >= b for i, (a, b) in enumerate(zip(self.seen[h], p.seen)) if i != p.by) and self.in_time(h, p, came):
                    del self.box[h][k]
                    self.take(h, p)
                    more = True
            k = self.at[h] + 1
            if k < len(self.cps) and self.cps[k]["heard"].get(h, 10**9) <= self.now and all(a >= b for a, b in zip(self.seen[h], self.cps[k]["seen"])):
                c, before = self.cps[k], self.cps[k - 1]
                s = self.mine[h].copy()
                s.checkpoint(self.order(h, before["seen"], c["seen"], c["value"]), c["at"], c["removed"], self.way != "no version")
                self.mine[h], self.at[h], more = s, k, True
                self.compare(h, k, s)

    def compare(self, h, k, s):
        c = self.cps[k]
        if c["state"] is None:
            c["state"] = s
            self.bad["money made or lost"] += s.total() != self.whole
        elif c["state"].print() != s.print():
            self.bad["two states at one checkpoint"] += 1

    def establish(self):
        ready = [h for h in range(self.n) if self.there(h) and not self.silent(h) and self.at[h] == len(self.cps) - 1]
        ready = [h for h in ready if not (self.lane_of[h] in self.removed and len(self.cps) > self.removed[self.lane_of[h]])]
        if not ready:
            return
        best = max(sum(self.seen[h]) for h in ready)
        h = self.r.choice([h for h in ready if sum(self.seen[h]) == best])
        last = self.cps[-1]
        seen = list(self.seen[h])
        # what it has shared with nobody was never transmitted
        seen[h] = max([last["seen"][h]] + [p.seen[h] for p in self.has[h] if p.by != h])
        if seen == last["seen"] and not any(self.box):
            return
        c = dict(seen=seen, at=self.now, value=self.r.random(), state=None, by=h, heard={h: self.now},
                 removed=[l for l, k in self.removed.items() if k == len(self.cps)])
        self.cps.append(c)
        for g in range(self.n):
            if g != h:
                self.post[self.now + self.r.randint(1, FAR)].append(("checkpoint", h, g, len(self.cps) - 1))
        self.unpack(h)

    # users: each asks some home how its objects lie, signs, and gives it to a home of the lane, or to several

    def user(self, u):
        r = self.r
        h = r.randrange(self.n)
        if not self.there(h):
            return
        s = self.preview(h)
        if s.lane[u] in self.removed and len(self.cps) + 2 > self.removed[s.lane[u]] and s.lane[u] != "limbo":
            return
        open_ = [i for i, (x, _, _) in self.given.items() if x.who == u and i not in s.done and x.till + 4 * MARGIN > self.now]
        if open_:
            return
        mine = [t for t, o in self.things.items() if o == u]
        lanes = [l for l in set(self.lane_of) if l not in s.gone and l not in self.removed]
        for o in [u] + mine:
            if s.lane[o] == "limbo":
                return self.hand_in(Signed(self.id(), u, {o: s.ver[o]}, "limbo", "move", self.now, to=r.choice(lanes)), r.choice(lanes))
        what = r.random()
        if what < .5:
            to = r.choice([x for x in self.users if x != u])
            x = Signed(self.id(), u, {u: s.ver[u]}, s.lane[u], "pay", self.now, to, r.randrange(1, max(2, s.money[u] + 1)))
            self.hand_in(x)
            if r.random() < .2:  # signs the same version twice
                y = Signed(self.id(), u, dict(x.uses), x.lane, "pay", self.now, r.choice([v for v in self.users if v != u]), x.sum)
                self.twins[x.id], self.twins[y.id] = y.id, x.id
                help_ = [g for g in range(self.n) if self.lane_of[g] == x.lane and x.id not in self.list[g] and not self.silent(g)]
                if help_ and self.helpers < 3 and r.random() < .6:
                    self.helpers += 1  # it shuts itself off at that very moment, for a little less or more than the margin
                    g, long = r.choice(help_), r.randrange(3, 2 * MARGIN + 8)
                    self.out[g].append((self.now, self.now + long))
                    self.post[self.now + r.randrange(1, long + 1)].append(("helped", None, g, y))
                else:
                    self.post[self.now + r.choice([1, 2, 3, 8, 14, 25])].append(("twin", None, None, y))
        elif what < .85:
            on = tuple(r.sample(self.contracts, r.randrange(1, min(2, len(self.contracts)) + 1)))
            self.hand_in(Signed(self.id(), u, {u: s.ver[u]}, s.lane[u], "call", self.now, sum=r.randrange(0, max(1, s.money[u] // 4) + 1), on=on))
        elif what < .93 and len(lanes) > 1:
            self.hand_in(Signed(self.id(), u, {u: s.ver[u]}, s.lane[u], "move", self.now, to=r.choice(lanes)))
        elif mine and mine[0] not in s.away and s.lane[mine[0]] not in self.removed:
            t = mine[0]
            x = Signed(self.id(), u, {t: s.ver[t]}, s.lane[t], "private", self.now, until=self.now + r.choice([15, 30, 60]))
            self.hand_in(x)
            back = Signed("back " + x.id, u, {}, s.lane[t], "back", self.now, to=t)
            self.post[self.now + r.randrange(8, 70)].append(("back", None, None, back))

    def id(self):
        self.count += 1
        return f"{self.count:04}"

    def hand_in(self, x, lane=None):
        lane = x.lane if lane is None else lane
        homes = [h for h in range(self.n) if self.lane_of[h] == lane]
        if self.way == "one home":
            homes = [homes[number(x.who) % len(homes)]]
        for h in self.r.sample(homes, min(len(homes), self.r.choice([1, 1, 2]))):
            self.give(h, x, True)
        self.given.setdefault(x.id, (x, lane, self.now))

    def ask_again(self):  # what is shared with nobody was never transmitted: the user gives the same signature to others
        if self.way == "one home":
            return
        for i, (x, lane, at) in list(self.given.items()):
            if self.now - at == 2 * MARGIN and not any(i in self.entered[h] for h in range(self.n) if self.there(h)):
                for h in range(self.n):
                    if self.lane_of[h] == lane:
                        self.give(h, x, True)

    def step(self, busy):
        self.now += 1
        for kind, a, b, x in self.post.pop(self.now, []):
            if kind == "piece":
                self.box[b].setdefault((x.by, x.n), (x, self.now))
            elif kind == "again":
                self.send(a, b, x)
            elif kind == "signed":
                if self.apart(a, b):
                    self.post[self.now + 5].append((kind, a, b, x))
                else:
                    self.give(b, x, False)
            elif kind == "checkpoint":
                if self.apart(a, b):  # then whoever else has it passes it on
                    others = [g for g, t in self.cps[x]["heard"].items() if t <= self.now and not self.silent(g)]
                    self.post[self.now + 5].append((kind, self.r.choice(others or [a]), b, x))
                else:
                    self.cps[x]["heard"][b] = self.now
                    for p in list(self.has[a]):  # what it lacks for that comes along
                        if p.n > self.seen[b][p.by] and p.n <= self.cps[x]["seen"][p.by]:
                            self.box[b].setdefault((p.by, p.n), (p, self.now))
            elif kind == "helped":
                self.give(b, x, True)
                self.given.setdefault(x.id, (x, x.lane, self.now))
            elif kind in ("twin", "back"):
                hidden = [h for h in range(self.n) if self.lane_of[h] == x.lane and self.silent(h)]
                if kind == "twin" and hidden:
                    self.give(hidden[0], x, True)
                    self.given.setdefault(x.id, (x, x.lane, self.now))
                else:
                    self.hand_in(x)
        for h in range(self.n):
            self.unpack(h)
            self.make(h)
        if busy:
            for u in self.users:
                if self.r.random() < .12:
                    self.user(u)
        for k, h, x in self.look_again.pop(self.now, []):
            if self.hears(h) and not any(v in self.rival[h] for v in x.uses.items()):
                self.sure.setdefault(k, set()).add(x.id)
        self.ask_again()
        if self.now % self.every == 0:
            self.establish()

    def play(self):
        self.every = self.r.randrange(8, 25)
        for _ in range(170):
            self.step(True)
        for _ in range(260):
            self.step(False)
        self.every = 10**9
        for _ in range(40):
            self.step(False)
        return self


def look(net, t, waits):
    """What became of everything, by the last checkpoint."""
    end = net.cps[-1]["state"] or net.mine[net.cps[-1]["by"]]
    t["networks"] += 1
    t["behind at the end"] += any(a != len(net.cps) - 1 for a in net.at)
    when = {}
    for k in range(1, len(net.cps)):
        c = net.cps[k]
        if c["state"]:
            for i in c["state"].done:
                when.setdefault(i, c["at"])
    for i, (x, _, at) in net.given.items():
        if i in when and x.kind != "back":
            waits.append(when[i] - at)
    for what, n in net.bad.items():
        t[what] += n > 0
    t["carried out twice"] += end.twice > 0
    fell = {i for i, j in net.twins.items() if end.done.get(i) != "paid"}
    for i, (x, _, _) in net.given.items():
        if x.kind == "back":
            continue
        t["signed"] += 1
        what = end.done.get(i)
        if i in net.twins:
            for k in (0, 1, 2, 3):
                if i in net.sure.get(k, ()):
                    t[f"  taken for sure {k} margins after it was seen, and then the other one counted"] += end.done.get(net.twins[i]) == "paid"
            continue
        t["  shown in the lane as done, and then it was something else"] += i in net.shown and net.shown[i] != what and {net.shown[i], what} not in ({"waits", "ran"}, {"waits", "ran and won"}, {"waits", "time over, paid back"})
        t["calls whose result changed with the order"] += {net.shown.get(i), what} == {"ran", "ran and won"}
        if what is None:
            t["not taken up before its time was over"] += 1
        elif what == "never was":
            gone = x.lane in net.removed or any(end.lane[o] == "limbo" or net.genesis.lane[o] in net.removed for o in x.uses)
            t["never was, its lane was removed" if gone else "never was, though nobody signed twice"] += 1
        elif what == "not covered":
            t["not covered, for want of money that somebody spent twice" if fell else "not covered"] += 1
        else:
            t["carried out"] += 1
    for i, j in net.twins.items():
        if i < j and i in net.given and j in net.given:
            t["one version signed twice"] += 1
            t["of these both paid"] += end.done.get(i) == end.done.get(j) == "paid"
    logs = Counter((c, i) for c, l in end.log.items() for i in l)
    ran = {i for c, i in logs if c in net.contracts}
    t["calls that ran"] += len(ran)
    t["  of these with contracts of several lanes"] += sum(len({net.genesis.lane[c] for c in net.given[i][0].on} | {net.given[i][0].lane}) > 1 for i in ran)
    t["calls that ran twice"] += sum(n > 1 for n in logs.values())
    t["lanes removed"] += len([l for l, k in net.removed.items() if k < len(net.cps)])
    t["still in the limbo lane, by users"] += sum(end.lane[o] == "limbo" for o in list(net.users) + list(net.things))
    t["still away"] += len(end.away)


if __name__ == "__main__":
    first, _, many = (sys.argv[1] if len(sys.argv) > 1 else "0-300").rpartition("-")
    seeds = range(int(first or 0), int(many))
    for way in sys.argv[2:] or ["rules", "arrival", "one home", "no version"]:
        t, waits = Counter(), []
        way, _, use = way.partition("/")
        for seed in seeds:
            look(Net(seed, way, int(use) if use.isdigit() else use or "checkpoint").play(), t, waits)
        waits.sort()
        print(f"--- {way}" + (f", money that has just come in is used after {use}" if use else ""))
        print("    from signing to the checkpoint that counts it: middle", waits[len(waits) // 2], "· one in a hundred", waits[len(waits) * 99 // 100], "· longest", waits[-1])
        for k, v in t.items():
            print(f"{v:9,}  {k}")
