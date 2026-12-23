# 4. Accounts and staking

With your node running ([2](02-run-a-node.md)), open a second terminal and set the passphrase again.
`<address>` is the one printed when you created your key. Amounts are in nano (1 AEVOR = 1,000,000,000).

```bash
A="target/debug/aevor -n devnet"
$A status balance <address>
$A validator stake --amount 1000000000 --validator ~/aevor-test/key.json --network-wide
$A validator list
$A status balance <address>       # lower by the staked amount, after a few seconds
```

In `validator stake`, `--validator` takes **your key file**, not an address.

## Send tokens

```bash
$A transfer --to <recipient address> --amount 1000 --key-file ~/aevor-test/key.json
$A status transaction <tx_hash_hex>     # included_at_height, once included
$A status balance <recipient address>
```

The sender pays the amount plus a fee. The recipient can spend it from the following round. With several
validators, only the node you sent it to reports the inclusion height; balances are the same everywhere.

On a solo devnet your own account holds the whole initial supply. With a validator list, only the
accounts in `genesis_allocations` hold tokens ([3](03-several-validators.md)).

The command talks to `127.0.0.1:26658`. For another port add `-e 127.0.0.1:<port>`.
