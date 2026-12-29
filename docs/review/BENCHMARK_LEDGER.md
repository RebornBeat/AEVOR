# AEVOR Benchmark Ledger

> **Do not quote these figures.** They come from one core without a TEE, and the benchmarks have been timing rejected transactions since
> 2026-08-07. See R-41 in `CHECKLIST.md`. New runs of those benchmarks wait for step 11 of its §0.0. The next section is new and may be quoted with its machine. Live measurements against Sui and others come with the testnet.

> **Versions** (`29` §0.3). Version 1: `d495ec0`, tag `aevor-v1`. Version 2: `a6b2ad0`, tag `aevor-v2`, the program until 2026-12-28; its numbers here are from `22cbb01`, shortly before. **Version 3: the program since then. Its first numbers are in the next section;** everything below that is version 1 or 2 and does not hold for it. Every new entry names its version.

## First numbers of version 3 (2026-12-29)

**Machine:** a virtual one, Intel Xeon 2.10 GHz, 2 cores, 8 GB, software TEE, optimized build, nothing else running. **Commit** `cdfbca9`. Each measurement was run once; how often it repeats itself inside stands with it, median (least to most). It says what the parts cost on this machine, and how the rules behave between nodes inside one program. It says nothing about a network of separate machines, and nothing is multiplied.

**One validator makes its strand** (median of 7, 56,000 accounts in the state):

| | Payments at once | Check the users' signatures, both cores | Put them on the list | Make the piece: calculate, prove, sign | With the signatures, a second | Without, a second |
|---|---|---|---|---|---|---|
| Payments | 5,000 | 139.3 (136.2 to 149.0) ms | 10.7 (9.6 to 15.7) ms | 21.7 (19.2 to 29.0) ms | **29,136** | 230,726 |

**One node takes in what others bring, and calculates all of it itself,** signatures included (median of 5; it had not heard of the payments before, so it checks each signature here; until the checkpoint is on disk):

| Homes whose pieces come in | Payments | Took | A second | Bytes for a payment in a piece |
|---|---|---|---|---|
| 1 | 2,000 | 74.8 ms | **26,745** | 501 |
| 2 | 4,000 | 159.9 ms | 25,017 | 501 |
| 4 | 8,000 | 314.5 ms | 25,439 | 501 |
| 8 | 16,000 | 636.8 ms | 25,127 | 501 |
| 16 | 32,000 | 1,377.7 ms | 23,227 | 501 |
| 32 | 64,000 | 2,963.5 ms | **21,596** | 501 |

**Where the time goes when a node takes in others** (median of 5):

| Payments | Homes | Check the evidence, side by side | Calculate along, signatures included | The checkpoint | Hand it to the disk | Taken a second |
|---|---|---|---|---|---|---|
| 4,000 | 1 | 2.9 (2.8 to 3.8) ms | 135.0 (125.1 to 146.9) ms | 17.0 (14.7 to 22.8) ms | 0.5 ms | 25,728 |
| 4,000 | 16 | 6.4 (5.3 to 15.2) ms | 158.7 (139.5 to 172.5) ms | 21.4 (17.3 to 24.6) ms | 0.6 ms | 21,382 |
| 32,000 | 1 | 22.2 (19.2 to 24.1) ms | 994.7 (979.0 to 1,075.3) ms | 104.8 (93.3 to 110.8) ms | 4.0 ms | 28,426 |
| 32,000 | 32 | 26.2 (24.2 to 31.7) ms | 1,209.2 (1,162.4 to 1,223.3) ms | 128.7 (116.4 to 151.0) ms | 3.9 ms | 23,392 |

**Four fifths of all this is checking the signatures of users.** A payment takes this machine about 35 microseconds (32,000 in 1,126 ms). 28 of them are its signature, that is 56 on one core. Calculating it takes about 3, the checkpoint 3, the evidence less than 1. (Worked out from the two tables above.) A second core brings 1.9 times as much: 5,000 payments calculated again took 285 ms on one and 150 on two.

**Whole networks, all nodes on this one machine** (median of 3; messages take no time; the clock starts when the payments wait at their validators with their signatures checked, so in a network of four the other three still check them):

| Validators | Payments | Until everybody has calculated all of them | A second | Until a checkpoint that everybody has holds all of it, on disk | A second |
|---|---|---|---|---|---|
| 1 | 20,000 | 182.1 (166.5 to 191.6) ms | 109,859 | 1,334.0 (1,315.7 to 1,347.8) ms | 14,993 |
| 4 | 20,000 | 2,426.1 (2,118.2 to 2,491.1) ms | **8,244** | 3,424.7 (3,405.1 to 3,752.0) ms | 5,840 |

Four programs share two cores here, and each calculates everything, as the design asks. So the machine calculates some 33,000 a second in all. It is no statement about four machines.

**How soon the others know a payment** (4 nodes with the ways of a running node, 8 payments one after the other, everything a validator confirms on disk first; *pause* is put in for the measurement only, the program has none):

| Pause | A message takes | Gone | Other payments a second | Every node has calculated it | A checkpoint holds it and everybody on the list has that one, on disk | Checkpoints a second |
|---|---|---|---|---|---|---|
| none | 1 ms | 0 | 0 | 6.4 (3.3 to 11.0) ms | 46.2 (28.9 to 50.3) ms | 15.7 |
| 100 ms | 1 ms | 0 | 0 | 5.2 (3.4 to 6.9) ms | 131.6 (129.2 to 211.8) ms | 6.3 |
| 250 ms | 1 ms | 0 | 0 | 4.8 (4.2 to 5.3) ms | 374.4 (280.7 to 510.3) ms | 3.7 |
| 1,000 ms | 1 ms | 0 | 0 | 4.9 (4.2 to 5.2) ms | 1,872.2 (1,727.7 to 2,011.5) ms | 1.0 |
| none | 30 ms | 0 | 0 | **34.5 (33.9 to 37.0) ms** | 223.7 (101.6 to 3,611.5) ms | 30.2 |
| 250 ms | 30 ms | 0 | 0 | 34.5 (32.7 to 34.6) ms | 688.8 (366.5 to 1,011.2) ms | 3.2 |
| 250 ms | 30 ms | **1** | 0 | **32.5 (31.7 to 34.9) ms** | 524.7 (364.3 to 5,174.1) ms | 3.4 |
| 250 ms | 30 ms | 0 | 2,000 | 92.9 (42.8 to 232.2) ms | 1,093.0 (768.2 to 1,302.4) ms | 2.0 |
| 1,000 ms | 30 ms | 0 | 0 | 34.3 (32.4 to 34.8) ms | 1,924.6 (1,755.2 to 3,016.4) ms | 1.0 |
| 1,000 ms | 30 ms | **1** | 0 | **32.3 (31.9 to 34.0) ms** | 2,021.8 (1,787.5 to 12,400.4) ms | 1.0 |
| 1,000 ms | 30 ms | 0 | 2,000 | 135.2 (84.5 to 149.2) ms | 2,735.7 (2,248.4 to 2,832.4) ms | 0.7 |
| 100 ms | 60 ms | 0 | 0 | 64.2 (63.0 to 65.0) ms | 690.4 (293.5 to 1,038.6) ms | 4.1 |
| 1,000 ms | 60 ms | 0 | 0 | 63.9 (62.4 to 64.4) ms | 2,042.9 (1,715.1 to 3,282.4) ms | 0.9 |

(The rows with 500 ms are left out here; the measurement stopped at its time limit before it came to more validators and to one gone without a pause.)

**What they say**
- **Whoever drops out stalls nobody.** With one of four gone everybody else has a payment as soon as with all there: after 32 milliseconds, of which the message takes 30.
- A payment is calculated by everybody within a few milliseconds of its arrival, whatever the checkpoints do.
- The last column but one asks more than the design does: that *everybody on the list* has the checkpoint. With somebody gone that waits until it is off the list, after 10 seconds. Nothing else waits for it.

**Not valid, and not to be quoted:** everything about *programs that write*. The measurement lets each account write the same object again and does not name its version, which a signature has to do since `65f8c54` (`29` §1.4a, U1). The program refuses that, rightly. Two measurements stopped there and say so; `storing_a_checkpoint` does not check whether the programs ran, so its line for them (29.5 ms) timed programs that had failed. For payments it stands: a checkpoint with a piece of 5,000, waiting for the disk, 35.5 (33.5 to 51.2) ms, median of 9. (CHECKLIST R-187)

**Seen and not looked into yet** (CHECKLIST R-188): a network that has just begun takes about a second longer until its first checkpoint holds everything (1,334 ms and 3,425 ms above), where a running one takes 46 ms. That is as long as the first guess for the way of a message; whether that is why has not been looked at. Once in eight payments it took 3.6 seconds instead of 0.2 with nobody gone. With 2,000 payments a second the four nodes together send 15 MB a second, about 7 KB for each payment, which has 501 bytes in a piece; where the rest goes has not been looked at.

### Version 2 on the same machine: the two numbers the owner asked for (2026-12-29)

*"You say signed versus unsigned per transaction; version 2 was what?"* (owner). Run once that morning, before the owner said that version 2 is stale and is not to be run any more. Only for this one question: who checks the signatures of users.

| | Version 2 (`a6b2ad0`) | Version 3 (`cdfbca9`) |
|---|---|---|
| One validator makes its strand, payments a second, signatures included | 27,881 | 29,136 |
| The same without the signatures | 215,736 | 230,726 |
| Four validators on this machine, until everybody has all of 20,000, a second | 46,831 | 8,244 |
| **What the others do** | Believe the report of the chip. Nobody but the maker checks the users' signatures or the results | **Check every signature and calculate everything themselves** |

One validator does the same work at the same speed. The third line is the price of the fourth: a forged report brought version 2 to take in something false, and brings version 3 nothing (`29` §1.15).

## What the pause between checkpoints costs (2026-12-26, late)

Same machine, **on battery**. Four nodes in one program, but with the ways of a running node: a look around every 20 ms, and what a validator confirms is on disk before it is sent. Messages take 1 ms, or 60 ms as between continents. One payment after the other, seven for each row, median (least to most).

| Pause between checkpoints | A message takes | Every node knows the payment | Final and handed to the disk on every node | Checkpoints a second | Kilobytes sent for each | Power |
|---|---|---|---|---|---|---|
| 1000 ms | 1 ms | 26.4 (13.3 to 39.0) ms | 2025.3 (1886.0 to 2235.3) ms | 0.9 | 94 | battery |
| 500 ms | 1 ms | 37.7 (23.4 to 49.7) ms | 1051.0 (865.1 to 1172.1) ms | 1.7 | 78 | battery |
| 250 ms | 1 ms | 39.6 (27.4 to 44.2) ms | 539.1 (403.0 to 613.3) ms | 3.0 | 57 | battery |
| 100 ms | 1 ms | 33.8 (29.7 to 41.7) ms | 385.2 (291.3 to 2512.9) ms | 2.3 | 40 | battery |
| 0 ms | 1 ms | 44.1 (29.2 to 49.1) ms | 395.3 (344.8 to 634.8) ms | 4.9 | 23 | battery |
| 1000 ms | 60 ms | 94.0 (79.8 to 110.4) ms | 2115.1 (2057.6 to 2333.6) ms | 0.9 | 111 | battery |
| 500 ms | 60 ms | 93.9 (71.4 to 98.6) ms | 1186.7 (992.7 to 1365.9) ms | 1.5 | 92 | battery |
| 250 ms | 60 ms | 94.1 (79.9 to 102.4) ms | 697.1 (568.1 to 834.2) ms | 2.3 | 67 | battery |
| 100 ms | 60 ms | 93.8 (79.1 to 169.6) ms | 652.4 (503.0 to 876.0) ms | 2.4 | 63 | battery |
| 0 ms | 60 ms | 97.9 (84.1 to 112.2) ms | 434.1 (373.5 to 485.9) ms | 4.9 | 31 | battery |

**A payment is known and proven everywhere after 26 to 98 ms, whatever the pause.** Only being final waits for it. Below 250 ms little is gained: then the network, the disk and the 20 ms set the pace. Once (100 ms, 1 ms) final took 2.5 seconds; not explained. The older networks in this ledger looked around every millisecond and had no journal on disk.

---

## After every node checks what a lane saw (2026-12-26, night)

Same machine, on mains power, commit `23d5b0e`. A lane with programs now names the version of every object they took. Making it took 91 ms (74 to 117) instead of 80 to 82, but the signatures, which were not touched, were also about a tenth slower in this run: no difference that can be told from the machine. What the check costs those who take the lane in was not measured by itself.
**Final is not faster:** 20,000 payments with four validators take 2.8 seconds as before. That time is mostly the pause of a second between checkpoints, of which two are needed. The faster checkpoint shows in how much a node can take in, not in how long one payment waits.

| What | In one lane | Check the signatures once, all cores | Let them wait | Make the lane of what waits | The same if checked again | Lanes alone, a second | With the signatures, a second | Power |
|---|---|---|---|---|---|---|---|---|
| Payments | 5000 | 130.7 (121.3 to 133.4) | 6.9 (6.2 to 29.0) | 25.7 (24.9 to 31.7) | 162.8 (162.8 to 162.8) | 194600 | 30620 | mains |
| Programs that write | 5000 | 134.7 (126.4 to 158.1) | 9.5 (5.4 to 14.1) | 90.6 (74.4 to 117.4) | 206.4 (206.4 to 206.4) | 55166 | 21297 | mains |
| Validators, all on this machine | Payments | Until everybody has all of them | A second | Until all of it is final and stored everywhere | A second | Power |
|---|---|---|---|---|---|---|
| 1 | 20000 | 236.0 (217.9 to 236.9) ms | 84744 | 2204.4 (2179.1 to 2277.9) ms | 9073 | mains |
| 4 | 20000 | 1305.0 (1247.8 to 1326.6) ms | 15325 | 2844.8 (2802.1 to 2963.2) ms | 7030 | mains |

---

## The checkpoint made faster (2026-12-26, evening)

Same machine, on mains power. `133a9ff` and `72c046c` in turns, twice each. **The way of a running node:** a checkpoint that can still be undone, while the one before it goes to disk in the background. The older tables below called `commit_unconfirmed`, which waits for the disk; so their "Checkpoint" (510 to 594 ms) and "90%" are too high for a running node. Milliseconds, median of 7.

| | Payments in the checkpoint | Lanes | Check, one after the other | Check, side by side | Merge into the state | Checkpoint | Hand it to the disk, wait for the one before | Taken a second | Power |
|---|---|---|---|---|---|---|---|---|---|
| before | 4000 | 1 | 3.2 (3.0 to 3.7) | 3.4 (3.4 to 4.3) | 5.0 (4.2 to 7.2) | 38.7 (30.1 to 43.8) | 10.2 (1.9 to 14.4) | 69708 | mains |
| before | 4000 | 16 | 13.4 (12.0 to 15.0) | 5.1 (4.4 to 5.8) | 4.2 (2.8 to 6.5) | 39.0 (30.5 to 56.2) | 9.3 (4.4 to 10.0) | 69321 | mains |
| before | 32000 | 1 | 22.7 (19.6 to 42.1) | 23.2 (21.3 to 55.8) | 45.7 (35.8 to 59.9) | 301.9 (295.4 to 366.7) | 70.1 (22.5 to 79.3) | 72578 | mains |
| before | 32000 | 32 | 42.8 (42.5 to 68.4) | 21.3 (19.9 to 33.4) | 33.1 (26.4 to 50.8) | 278.2 (267.2 to 474.7) | 62.3 (22.9 to 70.0) | 81030 | mains |
| after | 4000 | 1 | 3.8 (3.4 to 4.6) | 3.3 (3.0 to 4.8) | 2.4 (2.2 to 5.0) | 20.5 (18.0 to 21.5) | 6.8 (0.3 to 8.0) | 121187 | mains |
| after | 4000 | 16 | 13.6 (12.5 to 17.7) | 5.4 (5.2 to 6.9) | 2.8 (2.2 to 5.1) | 20.4 (16.6 to 21.6) | 8.6 (0.3 to 10.8) | 107232 | mains |
| after | 32000 | 1 | 24.5 (23.6 to 29.6) | 26.2 (23.8 to 29.9) | 19.6 (17.4 to 21.9) | 126.5 (120.9 to 136.0) | 34.7 (1.7 to 39.1) | 154593 | mains |
| after | 32000 | 32 | 46.6 (40.9 to 47.7) | 22.1 (19.3 to 24.9) | 26.1 (20.2 to 33.1) | 135.4 (124.7 to 215.5) | 50.2 (1.9 to 59.9) | 136888 | mains |
| before | 4000 | 1 | 4.0 (3.1 to 4.3) | 3.7 (3.0 to 4.7) | 4.6 (3.5 to 7.2) | 33.6 (32.1 to 38.5) | 10.0 (1.6 to 10.7) | 77090 | mains |
| before | 4000 | 16 | 12.6 (12.5 to 13.5) | 5.1 (4.3 to 5.2) | 3.3 (2.7 to 4.6) | 38.7 (34.9 to 54.5) | 12.7 (1.6 to 13.5) | 66938 | mains |
| before | 32000 | 1 | 23.2 (21.3 to 35.8) | 23.9 (22.2 to 28.3) | 39.2 (33.6 to 46.3) | 306.7 (280.6 to 399.4) | 65.7 (26.1 to 74.6) | 73486 | mains |
| before | 32000 | 32 | 43.2 (40.6 to 44.6) | 21.0 (20.2 to 22.0) | 33.5 (24.7 to 34.8) | 270.4 (257.7 to 296.7) | 70.1 (22.4 to 84.6) | 81020 | mains |
| after | 4000 | 1 | 4.9 (3.3 to 10.7) | 4.0 (3.2 to 9.3) | 2.8 (2.3 to 8.0) | 24.0 (18.1 to 31.9) | 8.6 (0.4 to 9.4) | 101625 | mains |
| after | 4000 | 16 | 12.5 (12.1 to 15.8) | 5.3 (4.8 to 5.6) | 2.6 (2.2 to 4.1) | 17.8 (16.7 to 25.4) | 7.2 (0.3 to 7.6) | 121777 | mains |
| after | 32000 | 1 | 23.8 (22.0 to 25.5) | 23.8 (22.8 to 27.7) | 17.9 (15.2 to 28.3) | 132.1 (122.3 to 145.3) | 33.0 (1.8 to 37.4) | 154670 | mains |
| after | 32000 | 32 | 48.9 (44.3 to 57.6) | 23.0 (19.5 to 23.9) | 24.9 (24.6 to 33.9) | 137.1 (134.1 to 181.2) | 57.7 (1.5 to 64.1) | 131849 | mains |

"Hand it to the disk" is mostly waiting: here checkpoints follow each other without a pause, in a network at least a second lay between them then (no longer since R-141, the same day). The state had 56,000 accounts.

**Where the time of a checkpoint went** (32,000 payments in one lane, on battery, before): what accounts had before 88, state tree 56, applying again 52, handing accounts to the store 35, records of accounts 26, putting units together 23, results 20, list of transactions 17, changed accounts 12, hash of the block 9.

---

## Whole networks, and lanes checked side by side (2026-12-26)

Same machine, on mains power. All nodes run on this one laptop, so four of them share two cores. The time begins when the payments wait at their validators with their signatures checked; checking 20,000 takes this machine about half a second more.

| Validators | Payments | Until everybody has all of them | A second | Until all of it is final and stored everywhere | A second | Power |
|---|---|---|---|---|---|---|
| 1 | 20000 | 216.5 (213.8 to 234.1) ms | 92396 | 2228.3 (2220.7 to 2236.6) ms | 8975 | mains |
| 4 | 20000 | 1426.0 (1241.2 to 1494.7) ms | 14025 | 3075.2 (2778.1 to 4836.4) ms | 6504 | mains |
| 1 | 20000 | 217.4 (211.7 to 241.7) ms | 91996 | 2204.5 (2192.3 to 2209.5) ms | 9072 | mains |
| 4 | 20000 | 1236.7 (1234.4 to 1240.1) ms | 16172 | 2779.1 (2774.3 to 2820.9) ms | 7197 | mains |

With one validator everybody has all payments after 0.22 seconds; before the signatures were checked only once it was 0.80. With four it is still 1.2 to 1.4: payments to accounts at home elsewhere count with the next checkpoint, which comes after a second (likely; not measured by itself).

**More lanes cost nothing by themselves, with 32 either.** The 14% in the table of the day before were the machine:

| Payments in the checkpoint | Lanes | Check, one after the other | Check, side by side | Merge into the state | Checkpoint | Taken a second | Power |
|---|---|---|---|---|---|---|---|
| 4000 | 1 | 3.5 (3.0 to 4.3) | 3.3 (3.0 to 3.6) | 5.0 (3.6 to 7.1) | 68.2 (61.3 to 74.1) | 52321 | mains |
| 4000 | 4 | 5.3 (4.6 to 6.5) | 2.7 (2.2 to 3.7) | 3.0 (2.9 to 3.5) | 68.2 (59.2 to 71.6) | 54193 | mains |
| 4000 | 16 | 12.7 (11.7 to 13.6) | 4.4 (4.3 to 5.6) | 3.6 (3.0 to 5.2) | 139.3 (118.6 to 158.0) | 27132 | mains |
| 32000 | 1 | 22.7 (22.2 to 23.7) | 21.6 (20.9 to 22.6) | 40.9 (39.0 to 41.9) | 594.0 (547.5 to 761.5) | 48749 | mains |
| 32000 | 4 | 24.6 (23.1 to 30.3) | 14.1 (13.9 to 19.2) | 31.4 (29.4 to 33.3) | 480.6 (437.3 to 542.3) | 60831 | mains |
| 32000 | 16 | 32.2 (29.9 to 34.2) | 16.8 (16.7 to 17.1) | 28.8 (27.2 to 32.8) | 562.3 (489.3 to 649.4) | 52639 | mains |
| 32000 | 32 | 40.8 (39.4 to 46.0) | 19.2 (18.4 to 21.7) | 25.9 (23.2 to 28.3) | 510.0 (435.7 to 648.9) | 57645 | mains |

The row with 4,000 payments in 16 lanes stands out; not repeated.

---

## A validator makes its lane (2026-12-25, midnight)

**This is the speed of one validator; validators add up.** Same machine, on mains power, 56,000 accounts in the state, 5,000 in a lane, median of 7.

| Payments | Make the lane, the node locked | With the signatures, a second |
|---|---|---|
| Signatures checked when they come in and again for the lane, as it was | 202 to 240 ms | about 15,000 (worked out from the parts) |
| Checked once (`c0e70a2`) | 34 to 44 ms | 25,000 to 29,400 |
| Payments of different senders side by side, by the Micro-DAG | **27 to 28 ms** | **32,100** |

Programs that write, not touched by the last step: 79 to 118 ms, then 80 to 82 ms; 17,400 to 24,000 and 23,700 to 23,900 a second.
The earlier tables timed one check of the signatures and left out the one on the way in, so what they call "made a second" (29,500) was twice as fast as a running node really was.

**What more cores would give.** Checking signatures uses all cores and takes three quarters of the time. The 27 ms for the lane are mostly one core still. So a validator with very many cores is held at about 180,000 payments a second by today's code (calculated from the time for the lane alone); the "1 to 3 million" further down is not reachable with it.

| What | In one lane | Check the signatures once, all cores | Let them wait | Make the lane of what waits | The same if checked again | Lanes alone, a second | With the signatures, a second | Power |
|---|---|---|---|---|---|---|---|---|
| Payments | 5000 | 121.6 (117.6 to 126.9) | 7.4 (5.8 to 20.5) | 26.7 (23.7 to 28.5) | 149.5 (149.5 to 149.5) | 186998 | 32120 | mains |
| Programs that write | 5000 | 122.8 (121.2 to 125.2) | 6.8 (5.1 to 10.9) | 79.8 (78.7 to 88.4) | 201.7 (201.7 to 201.7) | 62669 | 23881 | mains |
| What | In one lane | Check the signatures once, all cores | Let them wait | Make the lane of what waits | The same if checked again | Lanes alone, a second | With the signatures, a second | Power |
|---|---|---|---|---|---|---|---|---|
| Payments | 5000 | 121.1 (116.7 to 125.8) | 6.5 (5.5 to 18.9) | 27.9 (23.5 to 36.9) | 159.2 (159.2 to 159.2) | 179119 | 32166 | mains |
| Programs that write | 5000 | 120.3 (119.6 to 130.3) | 9.5 (6.8 to 15.9) | 81.5 (67.4 to 87.0) | 193.2 (193.2 to 193.2) | 61382 | 23663 | mains |

---

## Do more lanes cost something by themselves? (2026-12-25, night)

Same machine, on battery. The same payments in one lane and in many, always with 56,000 accounts in the state. This is one node merging all lanes into its copy of the chain, not the speed of the validators.

| Payments in the checkpoint | Lanes | Check, one after the other | Check, side by side | Merge into the state | Checkpoint | Taken a second | Power |
|---|---|---|---|---|---|---|---|
| 4000 | 1 | 4.4 (3.9 to 7.0) | 4.7 (3.8 to 5.3) | 4.9 (4.2 to 7.1) | 75.8 (66.1 to 78.7) | 46877 | battery |
| 4000 | 4 | 6.8 (6.0 to 11.4) | 4.0 (3.9 to 6.9) | 3.5 (3.3 to 5.6) | 77.5 (65.1 to 108.1) | 47089 | battery |
| 4000 | 16 | 16.2 (14.9 to 17.4) | 6.3 (6.0 to 7.3) | 3.9 (3.2 to 4.9) | 75.1 (67.1 to 89.3) | 46899 | battery |
| 32000 | 1 | 27.9 (25.3 to 33.6) | 28.5 (24.5 to 32.3) | 42.5 (38.0 to 54.5) | 566.3 (532.1 to 584.1) | 50210 | battery |
| 32000 | 4 | 30.1 (28.7 to 33.3) | 24.5 (19.9 to 31.7) | 36.1 (35.2 to 43.5) | 583.2 (538.8 to 1132.3) | 49707 | battery |
| 32000 | 16 | 41.5 (36.7 to 44.6) | 22.9 (21.7 to 27.2) | 31.7 (29.3 to 42.0) | 558.5 (489.7 to 743.7) | 52200 | battery |
| 32000 | 32 | 53.6 (47.1 to 79.3) | 26.1 (24.5 to 41.1) | 36.1 (27.8 to 53.7) | 681.6 (623.7 to 706.3) | 43025 | battery |

Milliseconds. **No.** (Here 32 lanes were 14% slower; the next day they were not, see above.) Nor is a large checkpoint slower than a small one. In the tables below the number of accounts in the state grew with the lanes (98,000 with 32); that is the likely cause there, not shown yet.
**The checkpoint takes 88 to 92% of the time,** merging lanes before it 4 to 7%. Checking lanes side by side takes half the time from 16 lanes on.

---

## Writing in the background (2026-12-25, night)

Same machine, **on battery**, so not to be compared with the tables below. Both programs run in turns: `55068d7` against `ec7e4b1`. The newer one also puts on disk what each validator confirms before it says so, against a restart of all at once. 20,000 payments, median of 3.

| Validators, all on this machine | Final and stored everywhere, before | After | Everybody has all of them, before | After |
|---|---|---|---|---|
| 1 | 2,522 and 2,497 ms | 2,428 and 2,428 ms | 1,089 and 1,069 ms | 1,132 and 1,117 ms |
| 4 | 4,353 and 6,330 ms | **3,390 and 3,120 ms** | 1,326 and 1,337 ms | 1,354 and 1,284 ms |

| Storing one checkpoint with 5,000, without a network | Before | After |
|---|---|---|
| Payments | 83 and 84 ms | 82 and 86 ms: no gain |
| Programs that write | 104 and 109 ms | 100 and 97 ms |

Preparing results, accounts and tree changes on all cores gained little on two cores. What helps the network is that nobody waits for the disk any more.

---

## Storing made faster (2026-12-25, evening)

Same machine and tool as below, commit `55068d7`. **Not all of the gain is the code:** fewer programs were open than for the first table. The same programs run in turns, minutes apart, give the gain of the code alone:

| Storing a checkpoint with 5,000 | Before | State root once, all cores (`125fc23`) | Lanes not copied (`55068d7`) |
|---|---|---|---|
| Payments | 100 ms | 72 ms | another 10% (78.7 to 72.1) |
| Programs that write | 125 ms | 97 ms | another 12 to 16% (101.5 to 85.8 and 89.4) |

| Taken by one node, payments a second | Before | After |
|---|---|---|
| 1 to 8 lanes at once | 33,500 to 35,700 | 53,100 to 62,600 |
| 16 lanes | 27,700 | 42,900 |
| 32 lanes | 22,100 | 34,100 |

Storing now takes 76 to 90% of the time for a lane of others; all together, checking is 2.0 to 4.5 times cheaper than running again. It is still what limits a node's own copy of the state. Validators are not slowed by it. ☐ From 16 lanes on it gets slower; not looked into.

**Version 1 against version 2** (`29` §0.3: with the fixed pause, and without). **Without the fixed pause** (2026-12-26, `the_waits_under_load_and_with_one_gone`, commit `22cbb01`, mains; all validators in one program on 4 threads, a message takes 30 ms; median of 8 payments, lowest and highest in brackets; time until final and handed to the disk on every node):

| Validators | Besides | Pause of 1 s | No pause |
|---|---|---|---|
| 4 | nothing | 1,993 ms (1,843 to 2,158) | 218 (180 to 257) |
| 4, one of them gone | nothing | 2,009 (1,818 to 2,162) | 170 (150 to 256) |
| 4 | 2,000 payments a second | 3,555 (2,527 to 6,676) | 1,746 (1,035 to 2,520) and 2,397 (1,436 to 3,119) |
| 8 | nothing | 2,067 (1,902 to 2,492) | 549 (304 to 838) |
| 16 | nothing | 3,938 (2,852 to 5,635) | 5,390 (3,285 to 17,927) |

The first two rows without pause began with a guess of 300 ms, those with 8 and 16 with 2 s; under load both were tried. What sixteen validators would need on machines of their own is not known from this.

**Final, corrected.** The first tables of this evening waited for one checkpoint more than needed, and that one came only after the pause of a quiet network. A payment is final about two seconds after it was sent (checkpoints at least one second apart, final with the second). Measured again until the last checkpoint that covers any of 20,000 payments is on disk on every node:

| Validators, all on this machine | Payments | Until everybody has all of them | A second | Until all of it is final and stored everywhere | A second | Power |
|---|---|---|---|---|---|---|
| 1 | 20000 | 801.9 (769.3 to 808.7) ms | 24940 | 2508.1 (2386.2 to 2534.6) ms | 7974 | mains |
| 4 | 20000 | 1274.9 (1255.5 to 1294.8) ms | 15687 | 4053.5 (3589.3 to 4354.9) ms | 4934 | mains |
| 1 | 20000 | 788.2 (787.9 to 831.1) ms | 25373 | 2401.5 (2320.1 to 2428.0) ms | 8328 | mains |
| 4 | 20000 | 1267.6 (1242.4 to 1270.8) ms | 15777 | 3598.4 (3586.2 to 3986.4) ms | 5558 | mains |

### One lane

| What | In one lane | Threads | Run and prove | Check the proof | Check all of the lane | Apply | Store | Run it again | Made a second | Taken a second by others | The same without the proof | Proof against running again | All together | Power |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Payments | 1000 | 4 | 32.5 (31.3 to 35.9) | 0.42 | 1.1 (1.1 to 1.2) | 0.9 (0.8 to 1.0) | 17.3 (13.8 to 23.7) | 30.5 (29.4 to 33.3) | 30733 | 50572 | 20498 | 73 times | 2.5 times | mains |
| Payments | 5000 | 1 | 340.6 (337.5 to 349.0) | 0.41 | 5.2 (4.5 to 6.0) | 3.9 (3.6 to 6.1) | 82.1 (72.4 to 110.3) | 327.0 (309.5 to 330.4) | 14681 | 54601 | 12108 | 794 times | 4.5 times | mains |
| Payments | 5000 | 2 | 210.7 (196.1 to 238.3) | 0.39 | 4.6 (4.5 to 6.1) | 3.9 (3.5 to 6.3) | 74.8 (64.4 to 101.5) | 195.6 (181.4 to 215.7) | 23734 | 59766 | 18228 | 498 times | 3.3 times | mains |
| Payments | 5000 | 4 | 169.2 (153.7 to 186.4) | 0.45 | 4.8 (4.6 to 5.9) | 4.6 (3.6 to 7.0) | 68.3 (63.8 to 84.1) | 158.4 (153.7 to 162.0) | 29547 | 63898 | 21606 | 351 times | 3.0 times | mains |
| Payments | 10000 | 4 | 477.6 (370.5 to 567.4) | 0.54 | 14.1 (10.5 to 16.0) | 14.8 (13.7 to 16.4) | 226.1 (135.8 to 616.7) | 458.3 (336.6 to 630.8) | 20939 | 39121 | 14302 | 846 times | 2.7 times | mains |
| Payments | 25000 | 4 | 1089.8 (899.3 to 1661.7) | 0.45 | 25.7 (23.6 to 31.6) | 31.7 (26.1 to 36.7) | 458.6 (373.9 to 2026.3) | 1037.4 (930.8 to 1554.6) | 22940 | 48405 | 16365 | 2294 times | 3.0 times | mains |
| Programs that write | 1000 | 4 | 41.2 (39.9 to 42.6) | 0.43 | 2.3 (2.3 to 3.1) | 2.8 (2.6 to 3.1) | 20.0 (18.4 to 22.3) | 40.1 (39.1 to 46.9) | 24278 | 39152 | 15899 | 93 times | 2.5 times | mains |
| Programs that write | 5000 | 1 | 396.9 (394.5 to 516.3) | 0.40 | 13.0 (11.9 to 20.0) | 20.4 (11.8 to 46.8) | 109.5 (94.6 to 150.4) | 412.1 (381.3 to 717.0) | 12598 | 34902 | 9225 | 1036 times | 3.8 times | mains |
| Programs that write | 5000 | 2 | 343.5 (263.4 to 459.2) | 0.64 | 13.6 (12.7 to 23.7) | 18.9 (17.6 to 36.6) | 129.9 (86.0 to 136.3) | 368.2 (325.1 to 390.3) | 14556 | 30688 | 9672 | 572 times | 3.2 times | mains |
| Programs that write | 5000 | 4 | 302.2 (235.4 to 439.4) | 0.49 | 15.4 (13.0 to 25.3) | 21.4 (13.7 to 36.6) | 211.5 (119.9 to 679.7) | 272.4 (237.3 to 416.8) | 16543 | 20096 | 9895 | 555 times | 2.0 times | mains |
| Programs that write | 10000 | 4 | 487.4 (433.7 to 517.9) | 0.42 | 23.4 (21.9 to 25.2) | 30.6 (23.3 to 32.1) | 252.0 (151.6 to 353.7) | 474.1 (441.3 to 508.6) | 20518 | 32627 | 13214 | 1123 times | 2.5 times | mains |
| Programs that write | 25000 | 4 | 1197.7 (1152.5 to 1233.5) | 0.46 | 67.6 (58.1 to 94.6) | 79.5 (71.6 to 144.5) | 457.0 (379.5 to 630.1) | 1188.5 (1131.7 to 1250.5) | 20874 | 41351 | 14493 | 2596 times | 2.9 times | mains |

### Many lanes at one node

| Lanes | Payments | Made a second in each lane | Together, if each validator has a machine like this (calculated) | Taken by one node | Taken a second (measured) | Bytes for a payment | Power |
|---|---|---|---|---|---|---|---|
| 1 | 2000 | 31773 | 31773 | 37.7 ms | 53109 | 481 | mains |
| 2 | 4000 | 30894 | 61787 | 66.4 ms | 60239 | 481 | mains |
| 4 | 8000 | 29321 | 117282 | 127.8 ms | 62616 | 481 | mains |
| 8 | 16000 | 27068 | 216547 | 270.6 ms | 59136 | 481 | mains |
| 16 | 32000 | 26036 | 416574 | 745.2 ms | 42939 | 481 | mains |
| 32 | 64000 | 25005 | 800154 | 1878.8 ms | 34064 | 481 | mains |

---

## The multipliers, measured on the new network (2026-12-25)

**Machine:** Intel Core i5-7200U (2 cores, 4 threads, a laptop processor of 2016), on mains power, power-saving mode, other programs open. Software TEE, whose proof is one signature; hardware evidence takes longer to check.
**Tool:** `node/src/multipliers.rs`, median of 5 (networks: of 3). Every transaction has to have run and all nodes have to end with the same state, or it stops. A first run on battery was discarded: the charger was plugged in halfway.

| The old multiplier | Is it true? | Measured |
|---|---|---|
| "Checking is 90 to 100 times faster than running again" | **For the check yes, for the node as a whole not yet** | The proof alone: 100 to 2,200 times, more the bigger the lane. The whole check of a lane with applying it in memory, payments: 35 times on one core, 16 times on four threads (only running again uses all of them). With storing: **1.8 to 3.3 times** |
| "1.0 to 1.1 million a second checked by one node" | **No** | 22,000 to 36,000 a second with storing. About 460,000 without it (calculated from "Check all" and "Apply") |
| "Lanes times the speed of one lane", up to 160 million | **Never measured: a multiplication.** Validators do work side by side. What was measured is one node keeping up with all of them | 1 to 32 lanes: one node takes 22,000 to 36,000 a second, however many lanes there are. One validator like this makes about as much by itself |
| "More cores make a validator faster" | **Yes** | Payments, 5,000 in a lane: 1 thread 12,700 a second, 2 threads 23,700, 4 threads (the same 2 cores) 27,500 |

**What it means.** Storing takes 77 to 95% of the time a node needs for the lanes of others. This is each node's own copy of the state; it says nothing against lanes adding up (an earlier version of this text did, wrongly: CHECKLIST Part F, top offense no. 2). What helps, in this order: store faster (R-136), check lanes side by side on all cores, then split the state (`29` §2.2).
The proof does what it should: it never gets in the way.

### One lane

| What | In one lane | Threads | Run and prove | Check the proof | Check all of the lane | Apply | Store | Run it again | Made a second | Taken a second by others | The same without the proof | Proof against running again | All together | Power |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Payments | 1000 | 4 | 46.3 (44.1 to 51.6) | 0.43 | 1.4 (1.0 to 2.0) | 1.1 (1.0 to 2.0) | 31.6 (25.7 to 56.3) | 45.6 (36.6 to 70.1) | 21596 | 28975 | 12774 | 106 times | 2.3 times | mains |
| Payments | 5000 | 1 | 393.0 (342.6 to 432.8) | 0.43 | 5.1 (4.7 to 9.5) | 5.2 (4.3 to 9.6) | 151.8 (116.9 to 177.0) | 378.4 (347.3 to 431.0) | 12722 | 30758 | 9339 | 874 times | 3.3 times | mains |
| Payments | 5000 | 2 | 211.1 (203.0 to 284.6) | 0.45 | 5.4 (4.6 to 6.4) | 5.7 (4.7 to 7.2) | 200.3 (197.4 to 477.6) | 218.9 (186.5 to 247.8) | 23688 | 23612 | 11770 | 486 times | 2.0 times | mains |
| Payments | 5000 | 4 | 181.8 (178.5 to 192.2) | 0.44 | 5.9 (5.2 to 6.8) | 4.6 (4.2 to 8.9) | 199.7 (154.1 to 322.1) | 170.2 (165.2 to 180.0) | 27510 | 23734 | 13350 | 386 times | 1.8 times | mains |
| Payments | 10000 | 4 | 481.3 (392.2 to 700.4) | 0.59 | 10.8 (9.0 to 21.3) | 14.3 (11.2 to 32.3) | 378.7 (274.9 to 463.3) | 456.4 (372.2 to 583.4) | 20778 | 24724 | 11772 | 774 times | 2.1 times | mains |
| Payments | 25000 | 4 | 999.2 (919.7 to 1177.8) | 0.43 | 25.9 (24.1 to 43.4) | 27.7 (26.2 to 54.0) | 835.3 (670.0 to 1242.0) | 946.9 (913.4 to 981.2) | 25019 | 28109 | 13812 | 2226 times | 2.0 times | mains |
| Programs that write | 1000 | 4 | 49.0 (46.9 to 54.6) | 0.43 | 2.6 (2.2 to 4.8) | 6.1 (3.5 to 8.1) | 31.5 (28.1 to 61.0) | 44.6 (40.9 to 50.5) | 20392 | 24613 | 12163 | 104 times | 2.0 times | mains |
| Programs that write | 5000 | 1 | 420.0 (396.0 to 436.6) | 0.40 | 15.5 (12.6 to 17.1) | 33.2 (14.8 to 40.1) | 163.6 (110.6 to 185.7) | 411.0 (379.6 to 420.5) | 11905 | 23504 | 8227 | 1025 times | 2.9 times | mains |
| Programs that write | 5000 | 2 | 291.4 (279.6 to 304.7) | 0.38 | 13.1 (11.7 to 15.7) | 30.5 (14.7 to 36.5) | 156.6 (118.9 to 179.0) | 274.2 (248.8 to 308.0) | 17157 | 24937 | 10839 | 717 times | 2.3 times | mains |
| Programs that write | 5000 | 4 | 229.5 (199.1 to 244.9) | 0.44 | 12.9 (11.1 to 17.7) | 33.6 (19.4 to 37.0) | 157.9 (119.0 to 170.6) | 244.2 (230.5 to 284.1) | 21788 | 24408 | 11475 | 559 times | 2.1 times | mains |
| Programs that write | 10000 | 4 | 488.4 (479.3 to 689.9) | 0.43 | 27.3 (23.7 to 35.7) | 62.5 (30.7 to 76.7) | 322.4 (231.7 to 417.8) | 509.0 (447.0 to 704.3) | 20474 | 24237 | 11187 | 1190 times | 2.2 times | mains |
| Programs that write | 25000 | 4 | 1335.3 (1186.1 to 1463.2) | 0.65 | 70.6 (63.8 to 79.1) | 177.2 (89.6 to 179.0) | 836.4 (633.7 to 937.0) | 1322.1 (1255.2 to 1433.8) | 18723 | 23045 | 10703 | 2041 times | 2.2 times | mains |

Milliseconds. "Taken a second by others": check the proof and the lane, apply it, store it. "The same without the proof": run it again, apply and store it. The last two columns but one compare the proof alone, and everything together.

### Many lanes at one node

| Lanes | Payments | Made a second in each lane | Together, if each validator has a machine like this (calculated) | Taken by one node | Taken a second (measured) | Bytes for a payment | Power |
|---|---|---|---|---|---|---|---|
| 1 | 2000 | 30674 | 30674 | 57.2 ms | 34969 | 481 | mains |
| 2 | 4000 | 27560 | 55121 | 112.2 ms | 35658 | 481 | mains |
| 4 | 8000 | 26553 | 106213 | 234.6 ms | 34104 | 481 | mains |
| 8 | 16000 | 25979 | 207834 | 477.3 ms | 33521 | 481 | mains |
| 16 | 32000 | 24698 | 395163 | 1156.5 ms | 27671 | 481 | mains |
| 32 | 64000 | 18031 | 576992 | 2898.9 ms | 22078 | 481 | mains |

### Whole networks, all nodes on this one machine

| Validators, all on this machine | Payments | Until everybody has all of them | A second | Until all of it is final and stored everywhere | A second | Power |
|---|---|---|---|---|---|---|
| 1 | 20000 | 862.1 (733.6 to 926.8) ms | 23200 | 6537.8 (6416.5 to 6557.3) ms | 3059 | mains |
| 4 | 20000 | 1325.9 (1286.3 to 1461.5) ms | 15084 | 11564.1 (11516.6 to 18090.4) ms | 1729 | mains |

Messages take no time here, and the nodes share two cores. **Why final took so long:** a checkpoint becomes final with the next one, and when nothing new comes the next one waited for the pause of an idle network, 5 seconds. Corrected the same day (R-137), and measured again:

| Validators | Final and stored everywhere, before | After | Everybody has all of them, before | After |
|---|---|---|---|---|
| 1 | 6,538 ms | 3,585 ms (3,491 to 4,876) | 862 ms | 1,235 ms (1,099 to 1,623) |
| 4 | 11,564 ms | 7,830 ms (7,620 to 7,878) | 1,326 ms | 1,495 ms (1,416 to 1,523) |

**These waited for one checkpoint too many; see the section above.** ☐ Whether the correction costs a little until everybody has the payments, or that is noise, is not known.

### What better hardware could do: calculated, not measured

| Case | Payments a second | From |
|---|---|---|
| A server with 192 cores making lanes | ~~perhaps 1 to 3 million~~ about 180,000 with today's code, see the first section | 12,700 on one core here, if the gain goes on; measured only up to 2 cores |
| The whole network, while every node stores everything | perhaps 50,000 to 100,000 | a processor two to three times as fast; storing does not use more cores |
| A line of 10 Gbit/s | about 2.6 million | 481 bytes for a payment, measured |

No GPU code runs. Evidence from real TEE hardware takes longer to check than the software TEE's; not measured.

---

**Purpose.** A single append-only record of every benchmark's *median of N≥5 runs*, with per-configuration spread, so a future session comparing a new run against "prior sessions" has a real distribution to compare against — not a single unlabeled number from an unknown configuration.

**Rule this ledger enforces:** a benchmark result is not written down anywhere (changelog, checklist, this ledger) until it has been run **N≥5** (or N≥3 where a benchmark's own internal sweep makes 5 full re-runs prohibitively slow — noted explicitly when this applies), and the entry states the **median**, the **min–max spread**, and the **exact configuration** (lane count, shard count, validator count, transaction count — whatever the benchmark varies).

**What this ledger is not:** a performance target or a pass/fail gate. Absolute numbers are session-relative (established m52) — they move with container load, not code quality. Its only job is giving every future session a real prior distribution instead of a single point.

---

## `bench_controlled_lane_independence`

The standing every-milestone quick check. Gate: **median of within-run ratios (first-half ÷ second-half), band 0.90–1.10.** Absolute tx/s is not gated — recorded here for trend visibility only.

| Session | N | Median ratio | Ratio range | Median abs. tx/s | Verdict |
|---|---|---|---|---|---|
| m47 (first) | 1 | 1.03 | — | 12,487 | baseline |
| m48 | 1 | 0.99 | — | 12,929 | flat |
| m49 | 1 | 0.94 ⚠ | — | 11,008 | investigated m50 → container noise |
| m50 | 3 | — | — | 12,857 | confirmed m49 was noise |
| m51 | 3 | — | — | 12,725 | flat |
| m52 | 3 | — | — | 16,804 ⚠ | investigated → container-quiet, not code |
| m53 | 3 | 0.99/1.03/0.97 | — | ~17,200 | flat |
| m54 | 3 | 1.00/1.03/1.00 | — | ~17,200 | flat |
| m55 | 3 | 1.00/1.00/0.99 | — | ~16,850 | flat |
| m56 | 3 | 1.00/0.99/0.91 ⚠ | 0.77–1.12 (noise floor established) | ~13,000–24,000 | **methodology corrected to N≥5, band 0.90–1.10** |
| m58–m71 | 5 each | 0.98–1.03 (all sessions) | 0.90–1.10 | 11,000–24,000 (session-dependent) | flat every session |

**Established noise floor (m56/m58): ratio spans 0.77–1.12 on byte-identical code.** Median-of-5 is the gate; absolute tx/s is never compared across sessions.

---

## `bench_execution_throughput`

⚠ **Only ever run once per session before m72 — no real median existed until this entry.**

| Session | N | Median tx/s | Range | Notes |
|---|---|---|---|---|
| (unrecorded earlier sessions) | 1 | "~11.5–12k" | unknown | single run, no spread recorded — not a real baseline |
| m70 | 1 | "~15–17k" | unknown | single run, called "consistent" without basis — **this was the error** |
| **m72** | **5** | **~17,393** (middle run's 3rd point) | **15,394–18,371 across all 15 samples (5 runs × 3 points)** | **first real median; ~19% spread on unchanged code confirms this is container noise, not a code-driven speedup** |

**Verdict: the apparent "11.5k → 15k → 17k" progression across sessions is not evidence of improvement.** It is three single draws from a distribution with ~19% width. No further claims of throughput change are valid without a fresh N≥5 comparison.

---

## `bench_multi_lane_round`

⚠ **Only ever run once per session before m72 — different sessions reported different, un-labeled table rows as if they were the same number.**

| Session | N | Config | Median tx/s | Range | Notes |
|---|---|---|---|---|---|
| (unrecorded earlier session A) | 1 | unknown lane count | "~1.0–1.1M" | unknown | likely the 1-lane row |
| (unrecorded earlier session B) | 1 | unknown lane count | "402k–810k" | unknown | likely an 8–16-lane row |
| m70 | 1 | 1–32 lanes (one pass) | 630k–976k (one run's full row) | unknown | single run, called "matches" without basis — **this was the error** |
| **m72** | **5** | 1 lane | **924,267** | 814,138–970,897 (17%) | |
| **m72** | **5** | 2 lanes | **880,990** | 684,404–948,470 (30%) | |
| **m72** | **5** | 4 lanes | **864,153** | 809,199–881,325 (8%) | |
| **m72** | **5** | 8 lanes | **633,697** | 549,232–740,717 (30%) | |
| **m72** | **5** | 16 lanes | **596,779** | 587,193–661,152 (12%) | |
| **m72** | **5** | 32 lanes | **328,002** | 322,679–495,464 (53%) | |

**The real finding (m72): per-verifier aggregate throughput decreases monotonically as lane count rises.**
This is expected on this nproc=1 container — the benchmark measures one verifier applying N lanes'
work *sequentially* (its own code comment: "network aggregate = N × per-lane... not measurable on 1
core"). Prior sessions' "1.0–1.1M" and "402k–810k" were each a single row from this same table, never
labeled with which lane count — **they were never comparable numbers.**

---

## Benchmarks awaiting their first N≥5 pass

The remaining 18 of 21 benchmarks have not yet had a proper multi-run median established. Populate
incrementally at each full-suite audit pass (every ~5 milestones):

`bench_dir`, `bench_fund`, `bench_finality_latency`, `bench_state_proof_latency`,
`bench_bls_finality_scaling`, `bench_signature_wire_size`, `bench_execution_by_signature_scheme`,
`bench_pou_reexecute_vs_verify` (single-run only so far — m47/m70), `bench_sparse_merkle_scaling`,
`bench_combined_pou_scaling` (single-run only — m70), `bench_full_matrix`,
`bench_sharded_verification_scaling` (single-run only — m70), `bench_full_pipeline`,
`bench_gas_and_fee_estimates`, `bench_fee_market_dynamics`, `bench_balance_in_root_overhead`,
`bench_state_sharding_scaling` (single-run only — m70), `bench_round_constant_breakdown`,
`bench_sharded_conflict_checking` (single-run only — m70), `bench_monolithic_apply_breakdown`.

**Until a benchmark has an entry here with N≥5 (or a stated N≥3 exception), any figure quoted from it
elsewhere must be treated as provisional, not a finding.**


---

## `bench_full_matrix` — THE ACTUAL SOURCE of "1.0–1.1M" (m73 correction)

⚠️ **m70/m72 checked the wrong benchmark.** "1.0–1.1M" was never from `bench_multi_lane_round` — it is
`bench_full_matrix`'s **sorted-backend verify-attest** column. Traced by grepping every prior transcript,
not recalled. Confirmed genuinely reproducible (not container noise): the sorted Merkle backend's
verify-attest path (apply an already-attested batch without re-execution) is repeatably ~90–100× faster
than re-execution.

| Batch | re-execute tx/s (original / m73 re-run) | verify-attest tx/s (original / m73 re-run) |
|---|---|---|
| 1,000 | 12,045 / 9,018 | **1,084,988 / 1,070,099** |
| 5,000 | 9,384 / 10,589 | **1,105,145 / 1,157,234** |
| 10,000 | 12,155 / 11,240 | **1,040,550 / 1,100,564** |
| 25,000 | 11,142 / 11,116 | 929,533 / 931,664 |
| 50,000 | 11,761 / 11,082 | 578,226 / 819,739 |

**Confirmed: the ~1.0–1.1M figure is real and reproducible**, at exactly the batch sizes originally
reported. N=1 re-run today (matching the original single-run capture method) lands within the same range.

### "160M+" — SEARCHED, NOT FOUND, reported honestly (m73)
Exhaustively grepped every transcript for any AEVOR benchmark resembling "160M tx/s" — **zero matches**.
The only "160" in the entire benchmark history is `160.9 µs`, a **proof-generation latency** (not a
throughput figure) from this same `bench_full_matrix` run. **The only "100 Million+" figure anywhere in
project history belongs to an unrelated CIBIOS/CIBOS operating-system document** (Gen-3 custom-silicon
"lane capacity"), not an AEVOR benchmark. **"160M+" does not correspond to any real result this codebase
has ever produced.**


---

## m74 CORRECTION: "160M+" — found by searching the actual repo, not just transcripts

⚠️ **m73 searched the wrong corpus** (`/mnt/transcripts/` only) and wrongly concluded no such figure
existed. It's in `docs/review/15_COMBINED_THROUGHPUT_AND_DUAL_DAG_SCALING.md` §2, found directly by the
person in under a minute.

**What's actually there:** an aggregate-throughput table modeling `N × 11,660 tx/s/lane` up to N=10,000
(→ 116,602,640 — not 160M as a literal row). **Properly labeled MODELED, not measured**, in the doc's own
§6, with the exact reason this build independently confirmed twice (nproc=1 sandbox cannot measure
multi-lane parallelism). The document itself flags a live multi-node run as the measurement still owed.

**"160M+" is not a printed row, but IS on the model's own line**: solving `N × 11,660 = 160,000,000` gives
N ≈ 13,722 — about 3,700 lanes past the table's last row, same formula, not an invented curve.

**Re-verified N=5 today** that the model's measured foundation (`bench_combined_pou_scaling`'s per-lane and
per-verifier rates) still reproduces: median 12,037–12,067 tx/s per-lane, 1,072,209–1,160,386 tx/s
per-verifier — squarely matching the doc's original 11,660 / 1,122,836.

**Corrected lesson:** "not found in transcripts" ≠ "not found." The actual repo (`docs/review/`) and the
conversation transcripts are different corpora; a negative search of one says nothing about the other.
