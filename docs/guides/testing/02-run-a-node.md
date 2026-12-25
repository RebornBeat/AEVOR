# 2. Run a node

## Create your key

The key is stored encrypted. Choose a passphrase and set it in each terminal you use:

```bash
export AEVOR_KEYSTORE_PASSPHRASE='choose-your-own'
mkdir -p ~/aevor-test
target/debug/aevor keys generate --keystore-out ~/aevor-test/key.json
```

It prints your `public_key` and `address`. **Never send anyone `key.json` or your passphrase.**

## Configure

```bash
cat > ~/aevor-test/node.toml <<CFG
data_dir = "$HOME/aevor-test/data"
network = "testnet"
log_level = "info"
listen_addr = "127.0.0.1:26658"   # commands connect here; keep it on 127.0.0.1
gossip_addr = "127.0.0.1:26800"   # required: without it the node produces no blocks
CFG
```

## Start

```bash
target/debug/aevor-node -c ~/aevor-test/node.toml validator --key-file ~/aevor-test/key.json \
  2>&1 | tee -a ~/aevor-test/node.log
```

**Always `testnet`:** the software TEE works there only. `mainnet`, `devnet` and subnets need TEE hardware.

Within a few seconds you should see `AEVOR node started successfully`, then a line with your `peer_id`,
`network=testnet` and `tee_platforms=[...]`. Stop with `Ctrl-C`.

- Always pass `--key-file`. Without it the node invents a new identity at every start.
- For more detail add `-l debug` before `validator`. (`log_level` in the file does not change this.)
- Started with `--tls`, the node prints the fingerprint of its certificate. Give it to every command:
  `aevor -e https://<IP>:26658 --node-fingerprint <fingerprint> ...` (the faucet takes `--node-fingerprint`, the
  API server `--node-tls-fingerprint`). An `https://` address without it is refused.
- To start over, stop the node and delete `~/aevor-test/data`.
