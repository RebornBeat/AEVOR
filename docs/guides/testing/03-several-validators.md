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
```

   Peers must be IP addresses, not host names. Open TCP 26800 between the machines.
3. Delete your data folder, then everyone starts within a few seconds of each other.
4. Watch the log. `round failed ... gathered 1 of 2` while others are still starting is expected. After
   that, failures should stop. With `-l debug` you see `empty round converged ... lanes=2`.

## What to check

- Compare `aevor status balance <address>` for every validator **on every node**: the numbers must match.
  Matching `state_root` values alone prove nothing about balances.
- Each node shows only itself as `Full`/`Active` in `aevor validator list`. That is a known limitation.

## Known limits

- Every validator must be online. If one stops, the others keep their own blocks and drift ahead, and
  there is no resynchronisation. To recover: everyone stops, deletes data, restarts.
- A validator that starts late leaves the others a few heights ahead permanently.
- Transactions sent during a failed round are not retried.
- Local two-process test: copy the config, give each node its own `data_dir`, `listen_addr`, `gossip_addr`
  and key, and list each other in `peers`.
