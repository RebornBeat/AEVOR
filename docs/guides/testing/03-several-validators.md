# 3. Several validators

Verified with two validators on one machine. Several machines have not been tried yet: that is what this
test is for.

**Use only a private network or VPN.** Node-to-node traffic is not authenticated or encrypted.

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
3. Delete your data folder, then start. The order and timing don't matter: nodes wait for each other.
4. Watch the log. `round is waiting for validators` while others are not up is expected. With `-l debug`
   you see `empty round converged lanes=2`. Report any `round failed`.

## What to check

- Compare `aevor status node` on every node: `height`, `state_root` and `ledger_digest` must match (run
  it at the same moment; an idle network keeps advancing).
- Compare `aevor status balance <address>` for every validator **on every node**: the numbers must match.
  Matching `state_root` values alone prove nothing about balances.
- Each node shows only itself as `Full`/`Active` in `aevor validator list`. That is a known limitation.

## Known limits

- `the ledger of validator ... differs`: the nodes do not share the same history. Check that the
  validator and allocation lists are identical, then everyone deletes data and restarts.

- **Every validator must be online.** If one stops, the chain waits for it and resumes when it returns.
  There is no way to remove a validator from a running network.
- A round that contains a lane the others reject stays stuck. Report it; to recover, everyone stops,
  deletes data and restarts.
- Each account is handled by one validator. If a command answers that the node did not admit the
  transaction, send it to another validator with `-e`.
- Local two-process test: copy the config, give each node its own `data_dir`, `listen_addr`,
  `gossip_addr` and key, and list each other in `peers`.
