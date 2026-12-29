# R-184: how the program gets to the path of an object (working notes, 2026-12-28)

Authority: owner → Eternal Review → 29 (§1.4, §1.4a, §1.5, §1.7b) → master prompt; steps in 35 A1, A4, A6-A8, A22, A26-A28, A31, A41, A49-A51.
Order of work: tests and helpers by reading → write them → code → run. Reference for the exact rules: docs/review/models/object_path.py.

## Words in the program
- `LaneId(u32)` (aevor-core): 0 = limbo lane, 1 = first approved lane, ... Numbers are never used again. State: `chain.lanes` = list of
  (platform, approved). A lane = a platform with at least one accepted version (E3: an upgrade is no removal). Taken off and approved again
  later = a new number, so what lies in limbo stays there until its user signs (E10).
- Account: stored lane, absent = 1. Object record: lane in its metadata. `lane_of(account)` = stored lane if approved, else limbo (nothing has
  to be rewritten when a lane is taken off; (lane, version) together are the version, so the old signature never fits again).
- version of an account = its nonce. A signature uses exactly last + 1 (first = 1). No gaps.
- `ChainLane` = a piece, `LaneHead` = its head, `lane_key` = strand key (names stay).

## What is signed (Transaction)
+ `lane: LaneId` (default 1), + `until: u64` (chain time in ms, default none = u64::MAX; the client always sets one).
+ `TransactionType::SwitchLane`: payload = target lane; the account and/or the things named as inputs. From limbo: `lane = 0`, given to the lane it goes to.

## Head of a piece
+ `names: Vec<(validator, number, digest)>` newest piece of each other strand taken in and not covered by `on`; closed (what those name is named).
+ `price` (base fee at `on`), so that a piece can be done again without going back.
Base of a piece >= base of everything it names.

## Laying a piece on a state (everybody alike)
stands(P): every version it used is the next one now, every object it took from the state has the same fingerprint (`seen` = hash, not number),
nothing overdrawn, nothing away. Then its changes go in as they are. Otherwise its transactions are run again on the state as it is, in the
context of the piece (maker, time, price, seed): what is carried out already or used up never was. Pay goes to its maker.
- delegations as changes (delegator, validator, +-), never as totals (L3).
View V(N) = checkpoint + pieces of N in the one order with the fixed value of the preview.
Calculating along: V(what P names) then P; the same or false. Quick way: on my own view if nothing I have besides touches what P uses.
My view: if a new piece touches nothing that those beside it touch, on top; otherwise built anew in the one order.
Checkpoint: state before + its pieces in the one order with its value, then arrivals from lane to lane, waiting calls, requests, punishments.
Value = hash(block before, what the checkpoint names) until there is a shared random value (R-142, A33).

## Order (A49)
free = own piece before and everything named is placed or covered; lowest hash(value, maker, number) first.

## Taking up (A1, A31)
Waiting list: from its user → next piece at once; from another home → after the margin (3 x longest message, W23) if it shows in no strand.
Second signature for a version: not taken up, kept as rival, both passed on; the first no longer stands in the way 3 margins after its time.
(So "replaced by one that pays more" goes: removal log.)
Money that came in since the checkpoint can be passed on after 3 margins without a rival, calls' pay-outs with the checkpoint (U9).
In step (U7): a piece that does not name what has been here for more than 2 margins (pieces and checkpoints) is not taken in until the next
checkpoint, unless the established one has woven it in or one that came in time names it.

## Lanes
Credit to an account in another lane: arrives with the checkpoint. SwitchLane: away at once, there with the checkpoint.
Contracts in limbo go along into the lane of the first call. A piece of a lane that is taken off is not woven in.

## Goes (each with an entry in 09.xx)
engine/homes.rs, moves_away, homes_next, to_other_homes, route/advance/lending from the highest partition, passed/taken/lent/returned,
covers_what_moves. Stays: waiting for something away (X11, W18), locks (`Loan`) for private lanes.

## Tests: helpers
Net (engine): any validator enters anything; `Net::with_lanes`. network: `home()` → `anybody()`. `submit(..).count() == 1` → everybody of the lane takes it.
Cut: `one_home` → `used_once`; `elsewhere` goes.

## Open points for the owner / to try in the model
- an establisher that works together with somebody who signs twice (weaves in what is out of step): refuse beyond 3 margins? try first.
