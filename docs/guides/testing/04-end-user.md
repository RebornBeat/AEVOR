# 4. Accounts and staking

With your node running ([2](02-run-a-node.md)), open a second terminal and set the passphrase again.
`<address>` is the one printed when you created your key. Amounts are in nano (1 AEVOR = 1,000,000,000).

```bash
A=target/debug/aevor
$A status balance <address>
$A validator stake --amount 1000000000 --validator ~/aevor-test/key.json --network-wide
$A validator list
$A status balance <address>       # lower by the staked amount, after a few seconds
```

In `validator stake`, `--validator` takes **your key file**, not an address.

On a solo devnet your own account holds the whole initial supply. With a configured validator set it goes
to one of the validators, and the others hold only their stake, which is already locked.

Known: `aevor status transaction <hash>` shows `included_at_height: null` for staking transactions even
after they take effect. Check the balance instead.

The command talks to `127.0.0.1:26658`. For another port add `-e 127.0.0.1:<port>`.
