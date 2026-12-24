<div align="center">

# AEVOR

**A blockchain for mathematical trust, parallel scale, and private computation.**

*Proof of Uncorruption · Dual-DAG parallel execution + Execution DAG · Mixed Privacy · One chain, many languages*

</div>

---

> **What is not true yet** (review of 2026-12-23; design: [`docs/review/29`](docs/review/29_CANONICAL_DESIGN_RECORD.md), open work: [`CHECKLIST`](docs/review/CHECKLIST.md)). This text describes the goal. Today:
> privacy is **not** built: only Public objects are accepted, and public and private pathways do not exist yet; no lane has run on real TEE hardware; validators still vote on every round, so lanes do not yet run independently; validators are not paid; contracts cannot hold money;
> accounts cannot change their key; there are no bridges to other chains and no Move, Rust, WASM or Solidity compiler. Two transactions that touch the same object run one after the other; they are not rejected, as some passages say. No speed figure has been measured on a network.

> **Testers:** see the [developer-preview guides](docs/guides/testing/README.md). Not ready for real value or public networks.

## What is AEVOR?

AEVOR is a next-generation blockchain designed to deliver capabilities that are usually mutually exclusive — strong security, high throughput, decentralization, privacy, and interoperability — by rethinking the two bottlenecks that constrain most chains: sequential execution and probabilistic finality.

- **Proof of Uncorruption (PoU).** Correctness is established by verifying hardware attestations that computation ran untampered inside a Trusted Execution Environment, rather than by accumulating probabilistic confirmations. Finality is fast and mathematical.
- **Dual-DAG parallel execution, plus a third structure for the VM.** Transactions that don't touch the same state run in parallel (Micro-DAG). Conflicts are detected *before* execution and cleanly rejected — no speculation, no rollback. Blocks are produced concurrently (no single-leader bottleneck) and branches resolve deterministically (Macro-DAG). A third, VM-specific structure — the Execution DAG — records the causal call structure inside a transaction's own execution, so an attestation can verify not just where execution ended but the path it took to get there; its data model, commitment, and automatic population during live execution are built, tested, and wired into the node's production execution path. What remains the top priority is placing that execution inside an enclave (see Status below).
- **Mixed Privacy.** Privacy is a per-object property with five levels, from fully public to secret-shared across parties. Public tokens, confidential payroll, and sealed-bid auctions coexist on one chain.
- **One chain, many languages.** A single canonical bytecode is what the network executes; Move, a Rust dialect, WebAssembly, and EVM-compatible front-ends all compile down to it.

For the full vision, technology, economics, and honest status, see the **[Whitepaper](./WHITEPAPER.md)**.

---

## Highlights

| Capability | What it means |
|---|---|
| **Proof of Uncorruption** | Hardware-attested execution across five TEE platforms (Intel SGX, AMD SEV, ARM TrustZone, RISC-V Keystone, AWS Nitro), verified against real roots of trust. |
| **Parallel execution** | Micro-DAG (parallel transactions via pre-execution conflict rejection, uniform across every transaction type) + Macro-DAG (concurrent block production, deterministic fork resolution) + Execution DAG (VM cross-contract causal record, bound into the same attestation — built, tested, and populated on the node's production path). |
| **Selectable Merkle backend** | Sorted (fast batch-apply, for validators executing blocks) or sparse (fast individual proofs, for light-client-facing nodes) — a measured, per-role deployment choice, not one default. |
| **Five privacy levels** | Public · Protected · Private · Confidential (TEE) · Secret-Shared (MPC), as a native object property. |
| **Post-quantum ready** | Ed25519, ML-DSA-65, and hybrid signatures; quantum-safe account migration without a new wallet. |
| **Byte-fair economics** | Intrinsic gas of 100 + 1/byte — larger (post-quantum) signatures priced exactly by the data they add. |
| **Flexible deployment** | Configurable subnets: market / feeless / flat / fixed-price fees, open or permissioned membership, enforceable privacy baselines. |
| **Safe interoperability** | Native adapters + an open cross-chain accord for EVM, Bitcoin, Solana, Cosmos/IBC, Polkadot, NEAR, and Move chains. |

---

## Repository structure

AEVOR is a Rust workspace of ~23 crates plus the integrating `node`. Crates are grouped here by role; the ones that currently run end-to-end are marked **[core]**.

**Foundation**
- `aevor-core` **[core]** — primitives, the object model, the five privacy levels, economics, and shared types.
- `aevor-crypto` **[core]** — signatures (Ed25519 / ML-DSA-65 / hybrid), aggregate signatures, hashing, encryption, key migration.
- `aevor-storage` **[core]** — durable log-structured persistence and authenticated state (selective Merkle strategy).

**Execution & consensus**
- `aevor-dag` **[core]** — the Dual-DAG: Micro-DAG (transaction parallelism), Macro-DAG (concurrent blocks), the Uncorrupted Frontier.
- `aevor-execution` **[core]** — the composed executor (conflict rejection → parallel execution → commit) plus the fuller orchestration framework (multi-TEE, privacy boundaries, scheduling, cross-contract).
- `aevor-consensus` **[core]** — Proof of Uncorruption: attestation collection, finality, confirmation levels for applications, graduated slashing, validator management.
- `aevor-vm` — the bytecode virtual machine and interpreter.

**Trusted execution & privacy**
- `aevor-tee` — the multi-platform TEE engine (five platforms), attestation verification, isolation, anti-snooping, and TEE-as-a-Service.
- `aevor-zk` — range proofs for hidden amounts and private aggregation among several parties.

**Networking**
- `aevor-network` — transport (TCP/TLS/QUIC/RDMA), topology-aware routing, gossip, discovery, and erasure-coded data availability.

**Interfaces & tooling**
- `aevor-wallet` **[core]** — key custody, address derivation, signing, encrypted keystore.
- `aevor-api` · `aevor-client` — the RPC/API surface and client libraries.
- `aevor-cli` — the operator/administration command-line tool.
- `aevor-faucet` — a standalone testnet faucet.

**Platform services**
- `aevor-config` — configuration across all subsystems.
- `aevor-governance` — on-chain governance.
- `aevor-bridge` — cross-chain interoperability.
- `aevor-move` — the Move language front-end.
- `aevor-ns` — the naming service.
- `aevor-security` — byzantine/DDoS/sybil/eclipse defenses and security monitoring.
- `aevor-metrics` — observability.

**Integration**
- `node` **[core]** — assembles everything into a runnable node: the engine (wiring dag + execution + consensus + storage + crypto), the real TCP RPC server, the selective Merkle backend, subnets, sharding, and node lifecycle.

---

## Building & testing

AEVOR is a standard Cargo workspace (Rust, edition 2021).

```bash
# Build the whole workspace (use the stable toolchain)
cargo +stable build

# Run the full unit-test suite (1,700+ tests)
cargo +stable test

# Run the end-to-end suite (stands up a live node and drives
# transactions through the complete pipeline over a real socket)
cargo +stable test -p node --test end_to_end

# Lint
cargo +stable clippy
```

> **Note on benchmarks.** The repository includes a benchmark suite, but meaningful throughput numbers require a multi-core, release-build run on representative hardware — the CI-style environment used during development is single-core and debug-built, so it cannot produce representative performance figures. Production-hardware benchmarking is part of the testnet phase.

---

## Project status

**AEVOR is real, extensively-tested software — and it is not yet a finished mainnet.** Both are true, and we state them plainly.

**Working and validated end-to-end today** (exercised by the end-to-end suite): the execution engine (parallel execution with pre-execution conflict rejection), the Dual-DAG structures plus the Execution DAG's automatic causal-record population — wired into the node's production execution path — durable state storage with authenticated Merkle proofs (both sorted and sparse backends), the cryptography (classical/post-quantum/hybrid signatures, aggregate finality, key migration), the wallet, the integrating node with its real network server, and the full application interface layer — REST, gRPC, GraphQL, and WebSocket, with rate limiting, connection pooling and opt-in TLS (API-key checks exist, but the server has no way to register keys yet). Staking, delegation, and slashing are real transaction types flowing through this same interface and consensus path.

**Built, unit-tested, and being progressively connected:** Proof of Uncorruption finality on the network path (the top priority). Lanes are sealed with hardware evidence when a machine provides it and checked by that evidence, and certified by validators on the same TEE platform, but multi-validator rounds are still agreed by two-thirds voting in step, a temporary measure that independent lanes will replace; the attestation gate and frontier audit are built and tested, not yet used by a running node ([design](docs/review/29_CANONICAL_DESIGN_RECORD.md), [status](docs/review/CHECKLIST.md)). Also progressively connecting: multi-validator consensus at real network scale, full privacy enforcement, the additional language front-ends, hardware-acceleration paths (AES-NI/ARM Crypto/SIMD — implemented and tested, not yet called from the execution path), the full network stack, and cross-chain bridges.

**Developer preview, on test networks only:** several validators running rounds over TCP, value transfers, staking, contract deploy and invoke, and a faucet. See the [tester guides](docs/guides/testing/README.md).

**Important limits:** without TEE hardware, nodes use AEVOR's software TEE: the same checks as hardware, but nothing proves that a node really runs the code it reports, so use it for testing among people you trust. Hardware TEE verification is tested with generated evidence only, never on a real TEE. Safety also needs more than two thirds of validators to be honest; no multi-machine benchmark or outside security audit has been done. The full list is in [CHECKLIST §0](docs/review/CHECKLIST.md).

The engineering approach is review-first: the entire codebase has been audited component-by-component, tracing exactly what is wired versus what is built-but-not-yet-connected, comparing every apparent duplicate so no capability is lost during consolidation, and treating "not yet connected" as work to schedule rather than dead code to delete. See the **[Whitepaper, Section 13](./WHITEPAPER.md)** for the full status and roadmap.

**Roadmap, in order:** bring the network path onto Proof of Uncorruption finality → run on real TEE hardware → stand up a multi-validator devnet/testnet at real scale and benchmark it → connect the remaining language front-ends, full privacy, the complete network stack, and bridges → public beta and mainnet.

---

## Documentation

- **[Whitepaper](./WHITEPAPER.md)** — vision, architecture, economics, security, and status.
- **[Tokenomics](./Tokenomics.md)** — the economic model in depth.
- **Mainnet documentation index** (`docs/mainnet/00_MAINNET_DOCUMENTATION_INDEX.md`) — the master plan for end-user, developer, node-operator, TEE, protocol, and ecosystem documentation.

---

## Design principles

- **No trade-offs by fiat.** Security, scale, decentralization, privacy, and interoperability are pursued together, at the architecture level.
- **Determinism everywhere.** The same bytecode must produce identical results across all five TEE platforms — which is why bytecode, not any single high-level language, is the consensus target.
- **Privacy in the core.** Privacy is a property of objects in the data model, enforced by execution and hardware — not a bolt-on.
- **Correctness over speed of delivery.** Read before changing; comprehensive tests; never drop a capability during consolidation.
- **Honesty about status.** We describe what is wired, what is built-but-unwired, and what is planned — clearly.

---

## License

See the `LICENSE` file in this repository for licensing terms.

---

<div align="center">

*AEVOR — engineered, from the ground up, to be secure, fast, decentralized, private, and connected, all at once.*

</div>
