<div align="center">

# AEVOR

**A blockchain for mathematical trust, parallel scale, and private computation.**

*Proof of Uncorruption · Dual-DAG parallel execution · Mixed Privacy · One chain, many languages*

</div>

---

## What is AEVOR?

AEVOR is a next-generation blockchain designed to deliver capabilities that are usually mutually exclusive — strong security, high throughput, decentralization, privacy, and interoperability — by rethinking the two bottlenecks that constrain most chains: sequential execution and probabilistic finality.

- **Proof of Uncorruption (PoU).** Correctness is established by verifying hardware attestations that computation ran untampered inside a Trusted Execution Environment, rather than by accumulating probabilistic confirmations. Finality is fast and mathematical.
- **Dual-DAG parallel execution.** Transactions that don't touch the same state run in parallel. Conflicts are detected *before* execution and cleanly rejected — no speculation, no rollback. Blocks are produced concurrently (no single-leader bottleneck) and branches resolve deterministically.
- **Mixed Privacy.** Privacy is a per-object property with five levels, from fully public to secret-shared across parties. Public tokens, confidential payroll, and sealed-bid auctions coexist on one chain.
- **One chain, many languages.** A single canonical bytecode is what the network executes; Move, a Rust dialect, WebAssembly, and EVM-compatible front-ends all compile down to it.

For the full vision, technology, economics, and honest status, see the **[Whitepaper](./WHITEPAPER.md)**.

---

## Highlights

| Capability | What it means |
|---|---|
| **Proof of Uncorruption** | Hardware-attested execution across five TEE platforms (Intel SGX, AMD SEV, ARM TrustZone, RISC-V Keystone, AWS Nitro), verified against real roots of trust. |
| **Parallel execution** | Micro-DAG (parallel transactions via pre-execution conflict rejection) + Macro-DAG (concurrent block production, deterministic fork resolution). |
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
- `aevor-consensus` **[core]** — Proof of Uncorruption: attestation collection, finality, security levels, graduated slashing, validator management.
- `aevor-vm` — the bytecode virtual machine and interpreter.

**Trusted execution & privacy**
- `aevor-tee` — the multi-platform TEE engine (five platforms), attestation verification, isolation, anti-snooping, and TEE-as-a-Service.
- `aevor-zk` — zero-knowledge proofs and multi-party computation.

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

**Working and validated end-to-end today** (exercised by the end-to-end suite): the execution engine (parallel execution with pre-execution conflict rejection), the Dual-DAG structures, durable state storage with authenticated Merkle proofs, the cryptography (classical/post-quantum/hybrid signatures, aggregate finality, key migration), the wallet, and the integrating node with its real network server.

**Built, unit-tested, and being progressively connected:** hardware-attested execution (wiring the TEE engine into the execution/consensus path so Proof of Uncorruption produces a live guarantee — the top priority), multi-validator consensus, full privacy enforcement, the additional language front-ends, the application interface layer (API/client/CLI → node), the full network stack, and cross-chain bridges.

The engineering approach is review-first: the entire codebase has been audited component-by-component, tracing exactly what is wired versus what is built-but-not-yet-connected, comparing every apparent duplicate so no capability is lost during consolidation, and treating "not yet connected" as work to schedule rather than dead code to delete. See the **[Whitepaper, Section 13](./WHITEPAPER.md)** for the full status and roadmap.

**Roadmap, in order:** wire hardware-attested execution end-to-end → stand up a multi-validator devnet/testnet and benchmark on real hardware → connect the interface layer and language front-ends → wire full privacy, the complete network stack, and bridges → public beta and mainnet.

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
