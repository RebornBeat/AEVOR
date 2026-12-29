# 4. Accounts and staking

With your node running ([2](02-run-a-node.md)), open a second terminal and set the passphrase again.
`<address>` is the one printed when you created your key. Amounts are in nano (1 AEVOR = 1,000,000,000).

```bash
A="target/debug/aevor -n testnet"
$A status balance <address>
$A validator stake --amount 1000000000 --validator ~/aevor-test/key.json
$A validator list
$A status balance <address>       # lower by the staked amount, after a few seconds
```

In `validator stake`, `--validator` takes **your key file**, not an address.

## Get test tokens from a faucet

Whoever runs the network can offer a faucet:

```bash
export AEVOR_KEYSTORE_PASSPHRASE='<a passphrase>'
target/debug/aevor keys generate --keystore-out ~/aevor-test/faucet.json
# fund the printed address with a transfer or a genesis allocation, then:
target/debug/aevor-faucet --network testnet -n http://127.0.0.1:26658 \
    --key-file ~/aevor-test/faucet.json --distribution-amount 1000000
```

It listens on port 8740. Anyone who can reach it asks for tokens with:

```bash
target/debug/aevor-faucet request --faucet <IP>:8740 --recipient <address>
```

One grant per address and ten per client address each day, plus a small proof of work. The limits and
a history of all grants are kept in files beside the key, so a restart forgets neither. Anyone can look at the history:
`http://<IP>:8740/history?recipient=<address>&limit=20`. Build it with `cargo build -j 2 -p aevor-faucet`. With several
validators, point `-n` at the validator that accepts the faucet's transfers.

## Send tokens

```bash
$A transfer --to <recipient address> --amount 1000 --key-file ~/aevor-test/key.json
$A status transaction <tx_hash_hex>     # its block, and whether it succeeded
$A status balance <recipient address>
```

The sender pays the amount plus a fee. The recipient can spend it with the next checkpoint, a moment later. With several
validators, only the node you sent it to reports the inclusion height; balances are the same everywhere.

On a solo testnet your own account holds the whole initial supply. With a validator list, only the
accounts in `genesis_allocations` hold tokens ([3](03-several-validators.md)).

The command talks to `127.0.0.1:26658`. For another port add `-e 127.0.0.1:<port>`.

## Which lane your things lie in

A **lane** is an environment that the network has approved: a TEE platform with its accepted code. Your account and every object of yours lie locked in exactly one, and only you can move them. On a network with one platform there is one lane, and you need nothing of this.

```bash
$A lane list                         # the approved lanes, with their numbers
$A lane of <address>                 # where an account lies, and which version is signed next
$A lane switch --to <number> --key-file ~/aevor-test/key.json                                  # your account, with money and stake
$A lane switch --to <number> --object <id> --only-objects --key-file ~/aevor-test/key.json     # only this object
```

What switches is there with the next checkpoint. If the network takes a lane off, what lay in it waits in the *limbo lane*, untouched, until you take it out with `lane switch`.

To save typing, store your defaults once: `aevor config set network testnet` and
`aevor config set endpoint 127.0.0.1:26658` (kept in `~/.aevor/cli.toml`).
