# AEVOR developer-preview testing

This is a **developer preview for private test networks**. It is not ready for real value or for the
public internet. Validators check each other's TEE evidence, and each calculates all the work of the others itself, always; there is no switch for it. **Without TEE hardware
the evidence proves nothing about the operator:** the software TEE trusts whoever runs it, so somebody who changes their node could
make false evidence. The others would get another result and not take it in, but nobody from outside has tried to break that yet. Real hardware has never been tried. Validators that go offline leave
the list and the others go on; use at least four. Nobody independent has reviewed this: only run it with people you trust. Open problems are listed in [`CHECKLIST.md` §0](../../review/CHECKLIST.md).

## Pick your path

| You are | Read, in order |
|---|---|
| Anyone | [1. Install](01-install.md), then [6. Send us your results](06-report-results.md) |
| End user | [2. Run a node](02-run-a-node.md), [4. Accounts and staking](04-end-user.md) |
| Contract developer | 2, then [5. Deploy a contract](05-developer.md) |
| Node operator / validator | 2, then [3. Several validators](03-several-validators.md) |
| Tester with a TEE, a GPU, or neither | 2, then the hardware section below |

## Your hardware

Everyone can take part. No TEE and no GPU are needed.

| Hardware | What happens | What we need from you |
|---|---|---|
| No TEE | The node uses AEVOR's software TEE. It works and is checked exactly like a hardware TEE, except that nothing proves the node runs the code it reports. Startup prints `tee_platforms=[]`. | All the steps. This is the path that has been run. |
| GPU | **The GPU is not used.** No accelerator backend exists yet. | The same steps. Your report records the GPU model for later. |
| TEE (SGX, SEV-SNP, Nitro, TrustZone, Keystone) | Startup should list your platform in `tee_platforms`. **AEVOR has never been run on real TEE hardware.** | Run a single node first and send the report, even if it fails. Don't join a mixed network until we reply. |

## Not available in this preview

- On-chain governance, subnet creation and bridges. Stop a node with Ctrl-C or your service manager.
- The REST/gRPC server (for a full node see guide 3), Windows and macOS: not covered by this test
  round and not verified for it.

No throughput figures: please don't quote performance from test machines.
