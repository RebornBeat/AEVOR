# 3. Several validators

Verified with two and four validators on one machine. Several machines have not been tried yet: that is what this
test is for.

Node-to-node links are encrypted and only accept the listed validators' keys. The command port
(`listen_addr`) is not protected: keep it on `127.0.0.1`. A private network or VPN is still advised.

1. Each operator creates a key ([2](02-run-a-node.md)) and shares **only the `public_key`**.
2. Everyone adds the **same** `genesis_validators` list, and their own addresses:

```toml
gossip_addr = "<your private IP>:26800"
peers = ["<other IP>:26800"]                 # every other validator
genesis_validators = ["ed25519:<public_key 1>", "ed25519:<public_key 2>"]

# Who holds tokens at the start. These blocks go at the END of the file.
[[genesis_allocations]]
address = "<64 hex characters>"
amount_nano = 100000000000
```

   Peers must be IP addresses, not host names. Open TCP 26800 between the machines. The validator and
   allocation lists must be identical for everyone, every listed validator needs all the others as
   peers, and your own key must be in the list. Validators start with no spendable tokens unless
   allocated some.
3. Delete your data folder, then start. The order and timing don't matter.
4. Watch the log. `checkpoint` stands there for each that has changed something; with `-l debug` you also see `empty checkpoint`.
   `no checkpoint for a while; this node may not be heard by the others`: look at its connection. Report any
   `this node cannot take part`, `a lane is false` and `a validator is off the true path`.

## What to check

- Compare `aevor status node` on every node: `height`, `state_root` and `ledger_digest` must match (run
  it at the same moment; an idle network keeps advancing).
- Compare `aevor status balance <address>` for every validator **on every node**: the numbers must match.
  Matching `state_root` values alone prove nothing about balances.
- `aevor validator list` must show every validator as `Full`/`Active`, on every node.

## Validators going offline

Nobody waits for those who are gone, not even for a moment: the others go on with what they have. What users sign meanwhile any other validator of their lane
enters. After 10 seconds without a sign of it, and at least three checkpoints, a validator is taken off the list. It comes back by itself: whatever it had
shared stands and is woven in, it catches up, and it is in again with the next checkpoint.

| | |
|---|---|
| Vanishing for the third time within 14 epochs, or staying away for more than one epoch | Costs a validator 1% of its own stake, never that of others. How many others are gone makes no difference |
| To leave for good | Unstake |

**If more than half vanish at the same moment,** the others go on, but what
may happen only once (a new list) waits until enough are back (exactly half is enough if the first on the list, by key, is among them). Otherwise two
groups that do not hear each other could both make a list of their own. No account hangs on a validator, so nothing of anybody's waits for those who are gone (`29` §1.4). Whoever is to be paid meanwhile should look how many have the payment: `29` §1.0a says why. Taking the silent off the list after 14 epochs in that case
(`29` §1.8, rule 6) is not built yet.

Worth testing: stop one of four or more, send transfers, start it again, and compare `status node`.

A node never throws its state away because others have something else (version 2 did). It keeps to its own calculation. If two nodes show different roots at
the same height for longer than a moment, that is a fault: please report it with both logs.

## Adding or removing a validator

Nobody has to restart. The newcomer starts a node and registers, and leaves by unstaking:
[5.08](../part05-operations/5.08-stake-register-join-validator-set.md). By design it is in at the checkpoint that takes in its registration. ☐ Today it takes part from the next epoch on: on `testnet` that takes up to 86,400 seconds of the chain's time.

On a subnet the validators themselves decide who is a validator: [below](#changing-the-rules).

## Declaring TEE platforms

A validator key in `genesis_validators` may name its hardware: `"ed25519:<key>@amd-sev"` (also `intel-sgx`,
`arm-trustzone`, `risc-v-keystone`, `aws-nitro`, `simulation`). Everyone must list it the same way. Work
from that validator is then refused unless it carries evidence from that platform.

**One validator on a platform is enough.** Every node checks the evidence itself, with the public keys of the maker of the
chip, and calculates the work along, whatever its own TEE is. Those who have the same platform also sign what they found, as
information for the others; nobody waits for that. The declaration alone decides which TEE is used, never what the machine has: without one it is the
software TEE (`simulation`), and a validator declared on hardware its machine lacks does not start.

**The software TEE works on `testnet` only.** Set `network = "testnet"`. On `mainnet`, on `devnet` and in a subnet validators must be declared on a
hardware TEE; others do not start, and the validators cannot vote the software TEE in.

On testnet there is nothing to configure: every node runs AEVOR's software TEE. It measures the **source code** the node
was built from, so nodes accept each other if they were built from the same commit, on whatever machine. **One changed line
makes another measurement,** and with it another network. `aevor tee detect` prints yours (`release_measurement`); compare it before you start.
It cannot prove what it says, because whoever runs the machine controls it, so use it among people you trust.

A node uses its hardware TEE only if the network accepts code for it. Everyone adds the same section **before the
network begins**. From then on it is part of the chain's state: a node with another section is of another network and
gets no connection, and clients check which code is accepted instead of believing a node.

```toml
[tee]
accepted_code = ["aws-nitro:<PCR0>,<PCR1>,<PCR2>"]   # "<platform>:<measurement>[,<measurement>]", hex
permitted_platforms = ["aws-nitro", "simulation"]    # testnet; leave out to allow all. Elsewhere "simulation" is refused
minimum_versions = ["intel-sgx:3", "amd-sev:2"]      # optional: refuse older enclave versions
```

| Platform | Measurements, in order | Also needed in `[tee]` |
|---|---|---|
| `aws-nitro` | PCR0, PCR1, PCR2 (printed by `nitro-cli build-enclave`); as a fourth, PCR8 if images must be signed with your certificate | nothing |
| `intel-sgx` | MRENCLAVE, MRSIGNER | `sgx_root_fingerprint`: SHA-256 of Intel's SGX root certificate (DER) |
| `amd-sev` | launch measurement (48 bytes) | `amd_certificates = [...]`: AMD's ASK certificate (DER, hex) for each processor line |
| `risc-v-keystone` | enclave hash, security monitor hash | `keystone_device_keys = [...]`: one public key per machine |
| `arm-trustzone` | software component measurements | `trustzone_keys = [...]`: one attestation key per machine |

## A subnet of your own

A company or a group can run its own network with its own members, with or without fees:

```toml
network = "enterprise"

[subnet]
subnet_id = "clinic"
name = "Clinic"
permissioned = true                                  # only validators and those listed may send transactions
permitted_participants = ["<address>", "<address>"]
fees_enabled = false                                 # transactions cost nothing
# fee_policy = "flat:2"                              # with fees: a fixed price, in nano per gas
commit_for_seconds = 5000000                         # members may commit to these rules for up to so many seconds

[tee]
permitted_platforms = ["amd-sev"]                    # TEE hardware only; the software TEE is for testnet
accepted_code = ["amd-sev:<launch measurement>"]
```

Everyone uses the same section, `genesis_validators` and `genesis_allocations`. The subnet gets a chain id from all of this, so a transaction for one subnet is worth nothing on
another. `aevor status node` shows it, and clients use it as the network: `aevor --network <chain id> ...`.
Everything on a subnet can be read by its nodes; private objects come later.

## Changing the rules

Fees, members and validators of a subnet, and the accepted TEE code of any network, change **on the chain**. Nobody edits
files or restarts, and a node that joins years later learns every change from the chain. The past never changes: each
moment goes by the rules of its time. Times are seconds of the chain's own time (`time` in `aevor status node`), not heights.

A validator writes the change and proposes it:

```toml
from_time = 90000              # the second of the chain's time from which it applies: at least 86400 ahead (7 epochs on public networks)
earlier_commitments = "keep"     # or "end": members who had committed must commit again

[subnet]                         # the whole section as it shall be from then on
subnet_id = "clinic"
name = "Clinic"
permissioned = true
permitted_participants = ["<address>"]
fees_enabled = true
fee_policy = "flat:2"
commit_for_seconds = 5000000     # without this line nobody can commit to the new rules

[[validators]]                   # optional: all validators from then on
key = "ed25519:<public key>"
platform = "amd-sev"
address = "<IP>:<gossip port>"
```

```bash
aevor --network <chain id> network propose change.toml --key-file validator-1.json   # prints the id of the change
aevor --network <chain id> network approve <id> --key-file validator-2.json          # the others approve
aevor --network <chain id> network rules                                             # versions, and what is under way
```

It is decided once 80% of the validators have approved it. On public networks it takes 80% of all stake, and
only `[tee]` can be changed this way. Approving costs validators nothing.
Whether a proposal was refused is in `aevor status transaction <hash>`; the log of the nodes says why.

| Who | What a change means |
|---|---|
| A member who committed (`aevor network commit --until <second>`) | With `keep`: keeps the old fees and the membership until then, and never pays more than the others. With `end`: goes by the new rules at once and may commit to them |
| Any other member | The new rules, from then on |
| Somebody whose transaction was signed while nothing cost anything | It is dropped, and its status says why. Nobody pays without having agreed |
| Somebody who was a member or validator, or used the subnet while it was open to all | Can still send their money and hand over their objects, nothing else |
| Contracts and objects | Stay as they are |

What to change is up to you. The node refuses only what would stop the network: no validators, more than allowed, or
validators left without accepted TEE code or without enough others on their platform.

## Upgrading the nodes

1. Ask the new release for its measurement: `aevor tee detect` shows `release_measurement`; hardware images have those in
   the table above.
2. Propose a change with `[tee]` that lists the old and the new one
   (`accepted_code = ["simulation:<old>", "simulation:<new>"]`). List everything that shall count from then on.
3. After its time, upgrade one node at a time.
4. Leave the old one out with a second change.

**This works between releases with the same rules version** (`rules_version` in `aevor status node`). Releases with
different ones refuse each other's work whatever is listed; until that is built, such an upgrade means a new network.

Hardware TEEs have never been tried with this software. If you have one, your report is especially useful;
include the output of `aevor tee attest`.

## Full nodes (no vote)

Someone who wants their own copy of the chain without validating creates a key and gives its public key to one or
more validators. They add it to a `followers` line (above any `[[...]]` blocks) and its address to `peers`, then restart:

```toml
followers = ["ed25519:<full node public key>"]
```

The full node uses the same genesis lists and lists those validators as its `peers`. It answers `status`
queries; send transactions to a validator.

## Known limits

- `that validator's ledger differs`: the nodes do not share the same history. Check that the validator
  and allocation lists are identical, then everyone deletes data and restarts.
- Any validator of the lane in which your account lies takes up what you sign and passes it on to the others; if one does not enter it, the next one does.
  You can give the same transaction to several (`-e`): it counts once. If a command answers that the node did not take it up, look whether the account has the
  money for it, with the highest fee you signed for and with everything of yours that still waits.
- Each node keeps its whole history on disk, in `history/` beside `state.log`. `history_days = 30` (or more) in its config
  file keeps blocks, results, events and decided rounds for that long only. **At least some nodes must keep everything:**
  until a newcomer can start from a checkpoint, it replays all of them from the beginning.
- What a validator signs is forced to disk before it is sent. On a slow disk that takes some hundredths of a second each time.
- Local test on one machine: give each node its own `data_dir`, `listen_addr`, `gossip_addr` and key, and
  list all the others in `peers`.
