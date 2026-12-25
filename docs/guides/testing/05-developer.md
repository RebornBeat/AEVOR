# 5. Deploy and call a contract

With your node running ([2](02-run-a-node.md)) and the passphrase set. There is no high-level contract
language yet; this uses the sample counter built with `aevor-ir`.

```bash
A="target/debug/aevor -n testnet"
cargo run -p aevor-ir --example counter_contract -- /tmp/counter.bytecode
$A contract deploy /tmp/counter.bytecode --key-file ~/aevor-test/key.json
```

Copy `deployed_address_hex`, wait a few seconds, then:

```bash
ADDR=<deployed_address_hex>
KEY=000000000000000000000000000000000000000000000000000000000000002a
$A contract call $ADDR "increment()" --write-slot $KEY --key-file ~/aevor-test/key.json
sleep 7
$A status object $KEY --contract $ADDR              # found: true, value_hex: 0000000000000001
```

To replace the code but keep the address and storage: `$A contract upgrade $ADDR new.bytecode --key-file ...`,
with the key that deployed it.

To follow what happens as it happens, start `target/debug/aevor-api --backend 127.0.0.1:26658` (your node's
`listen_addr`) in one terminal and `target/debug/aevor status watch` in another. See
[live events](../part04-interface/4.20-live-events.md).

To write your own: start from `aevor-ir/examples/`, the
[contract environment](../part03-developers/3.06-the-contract-environment.md) and the
[ABI specification](../part10-protocol/10.30-abi-specification.md).
