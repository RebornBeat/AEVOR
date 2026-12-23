# 5. Deploy and call a contract

With your node running ([2](02-run-a-node.md)) and the passphrase set. There is no high-level contract
language yet; this uses the sample counter built with `aevor-ir`.

```bash
A="target/debug/aevor -n devnet"
cargo run -p aevor-ir --example counter_contract -- /tmp/counter.bytecode
$A contract deploy /tmp/counter.bytecode --key-file ~/aevor-test/key.json
```

Copy `deployed_address_hex`, wait a few seconds, then:

```bash
ADDR=<deployed_address_hex>
OBJ=000000000000000000000000000000000000000000000000000000000000002a
cargo run -p aevor-ir --example invoke_contract -- $ADDR /tmp/invoke.bytecode
$A contract invoke $ADDR /tmp/invoke.bytecode --read $OBJ --write $OBJ --key-file ~/aevor-test/key.json
sleep 7
$A status object $OBJ              # found: true, value_hex: 0000000000000001
```

To write your own: start from `aevor-ir/examples/`, the
[contract environment](../part03-developers/3.06-the-contract-environment.md) and the
[ABI specification](../part10-protocol/10.30-abi-specification.md).
