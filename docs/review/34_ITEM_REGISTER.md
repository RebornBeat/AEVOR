# 34 — Item register (2026-12 review)

One verdict per itemised checklist row. It replaces the marks in CHECKLIST §7, §15 and §16 where they differ;
`§0` holds the current work list. Rebuild with `python3 tools/item_register.py`.

**Verdict:** LIVE a started program reaches it · BUILT exists and is tested, nothing started reaches it · PART · NONE ·
DECIDED · DONE (removal, rename, test) · DOC / DOC-PART / DOC-NONE.
**Basis:** C checked in code in this review · R from the checklist's later milestone records and passing tests, not
re-demonstrated · M as marked in the original table, not re-checked. **Rule:** the PoU rule in `33` §1 it bears on.
**Read first:** numbers are `docs/review/NN_*`; WP is the whitepaper; index is `docs/mainnet/00b`.

**Capability rows: 366** — NONE 113 · BUILT 89 · LIVE 69 · DONE 40 · PART 19 · DECIDED 18 · DOC-NONE 13 · DOC-PART 3 · DOC 2.
Basis: C 242 · R 124 · M 0.
**Document rows: 243** — DOC-NONE 199 · DOC 32 · DOC-PART 12.

## Capabilities

| Item | What | Verdict | Basis | Finding | Read first | Rule |
|---|---|---|---|---|---|---|
| a1 | DECISION: wire `ExecutionDagTracer` into attestation (vs remove + correct whit | LIVE | R | flow commitment bound into every sealed lane | guide 02.xx, 10.02b; WP 4.6 |  |
| a2 | Move `ExecutionDagTracer` into `aevor-dag` (canonical engine) | LIVE | R | flow commitment bound into every sealed lane | guide 02.xx, 10.02b; WP 4.6 |  |
| a3 | e2e `execution_dag_commitment_verifies_execution_flow` | LIVE | R | flow commitment bound into every sealed lane | guide 02.xx, 10.02b; WP 4.6 |  |
| a4 | Whitepaper "Double-DAG" reconciled with implementation | DOC | R | whitepaper 4.6 | guide 02.xx, 10.02b; WP 4.6 |  |
| b1 | Move/merge `ObjectDagAnalyzer` into `aevor-dag` (compare-superset first) | DONE | R | duplicate compared, then deleted (§17.106, §17.183) | guide 02.xx; 29 §2.4 |  |
| b2 | Move/merge aevor-vm scheduler into `aevor-dag` | DONE | R | duplicate compared, then deleted (§17.106, §17.183) | guide 02.xx; 29 §2.4 |  |
| b3 | Delete the aevor-vm duplicates once superset merged | DONE | R | duplicate compared, then deleted (§17.106, §17.183) | guide 02.xx; 29 §2.4 |  |
| c1 | `privacy` vs subnet policy — decide + consolidate | NONE | C | module still present; removal or decision owed | WP 7; guide c6, 3.06 |  |
| c2 | `move_runtime` — REMOVE (dup of aevor-move) | NONE | C | module still present; removal or decision owed | WP 7; guide c6, 3.06 |  |
| c3 | `tee_integration` — REMOVE (dup of aevor-tee) | DONE | R | duplicate compared, then deleted (§17.106, §17.183) | WP 7; guide c6, 3.06 |  |
| c4 | `ContractRegistry` → Subject 6 | DONE | R | duplicate compared, then deleted (§17.106, §17.183) | WP 7; guide c6, 3.06 |  |
| c5 | `cross_contract` — keep + e2e | LIVE | R | flow commitment bound into every sealed lane | WP 7; guide c6, 3.06 |  |
| c6 | `objects` — keep + e2e | LIVE | R | interpreter reads and writes declared objects only (m79-m84) | WP 7; guide c6, 3.06 |  |
| c7 | `context` — keep + e2e | LIVE | R | interpreter reads and writes declared objects only (m79-m84) | WP 7; guide c6, 3.06 |  |
| c8 | `memory` — keep + e2e | PART | R | capacity limit enforced; public/private heap isolation is not | WP 7; guide c6, 3.06 |  |
| c9 | `jit` — keep + e2e (JIT hot bytecode in TEE) | BUILT | C | module exists; no started program calls it | WP 7; guide c6, 3.06 |  |
| c10 | `stdlib` — keep + e2e | BUILT | C | module exists; no started program calls it | WP 7; guide c6, 3.06 |  |
| d1 | e2e asserting TOTAL sweet-spot gas (~485 / ~5,650 / 24,461) through the full n | NONE | C | no test asserts the full-path totals | 21 §3-4; 19 §3; WP 9.2 |  |
| d2 | Reconcile/remove aevor-vm generic `GasEstimator` (21k) — production intrinsic  | NONE | C | `GasEstimator` still exported by aevor-vm | 21 §3-4; 19 §3; WP 9.2 |  |
| d3 | Doc: which crate owns intrinsic gas (ties §6.5d) | DOC-NONE | C |  | 21 §3-4; 19 §3; WP 9.2 |  |
| e1 | Delete `aevor-client::privacy` (9 tests: onion routing / anonymous hops / traf | NONE | C | module still present; removal or decision owed | guide 09.xx |  |
| e2 | Doc note: AEVOR does not offer onion routing; clients handle their own network | DOC-NONE | C |  | guide 09.xx |  |
| f1 | DECISION: commit to the proof-system set (Bulletproofs named in WP; decide gro | DECIDED | C | Bulletproofs only; groth16, halo2, plonk, stark and recursive verifiers always refuse | 16 F-B1; 01 B1; WP 5 |  |
| f2 | Wire the committed set; prune the rest | DECIDED | C | Bulletproofs only; groth16, halo2, plonk, stark and recursive verifiers always refuse | 16 F-B1; 01 B1; WP 5 |  |
| f3 | Wire confidential amounts (Bulletproofs) into the confidential-DeFi tx path | NONE | C | `aevor-zk` range proofs have no caller in the transaction path | 16 F-B1; 01 B1; WP 5 |  |
| g1 | Implement real `SecureAggregation` protocol (currently a marker struct) | NONE | C | `mpc` protocols are empty structs | 11 §3; WP 5.3; guide 02.06b |  |
| g2 | Implement real `PrivacyPreservingMpc` | NONE | C | `mpc` protocols are empty structs | 11 §3; WP 5.3; guide 02.06b |  |
| g3 | Implement real `TeeEnhancedMpc` + wire into the TEE-as-a-Service fabric | NONE | C | `mpc` protocols are empty structs | 11 §3; WP 5.3; guide 02.06b |  |
| g4 | Connect to confidential voting (governance/DAO tally without revealing ballots | NONE | C | needs the MPC protocols, which are empty structs | 11 §3; WP 5.3; guide 02.06b |  |
| g5 | Connect to collaborative analytics (AevorData Market) | NONE | C | needs the MPC protocols, which are empty structs | 11 §3; WP 5.3; guide 02.06b |  |
| g6 | Connect to DeSci combined datasets (AevorResearch) | NONE | C | needs the MPC protocols, which are empty structs | 11 §3; WP 5.3; guide 02.06b |  |
| g7 | Connect to cross-org aggregation | NONE | C | needs the MPC protocols, which are empty structs | 11 §3; WP 5.3; guide 02.06b |  |
| g8 | e2e `mpc-secure-aggregation-without-revealing-inputs` | NONE | C | needs the MPC protocols, which are empty structs | 11 §3; WP 5.3; guide 02.06b |  |
| g9 | e2e `tee-enhanced-mpc-in-fabric` | NONE | C | needs the MPC protocols, which are empty structs | 11 §3; WP 5.3; guide 02.06b |  |
| g10 | e2e `confidential-voting-tally` | NONE | C | needs the MPC protocols, which are empty structs | 11 §3; WP 5.3; guide 02.06b |  |
| g11 | Index Part 11.23 (MPC patterns) — BOTH modes | DOC-NONE | C |  | 11 §3; WP 5.3; guide 02.06b |  |
| h1 | Add `SecretShared` to `aevor_core::privacy::PrivacyLevel` (4 → 5 levels) | BUILT | R | level added and enforced for TEE access; no multi-party enforcement | guides 02.06, 02.06b; WP 5.2-5.3 |  |
| h2 | Extend object ownership for N-of-M multi-party objects | BUILT | C | `SecretSharedOwnership` is tested and has no caller | guides 02.06, 02.06b; WP 5.2-5.3 |  |
| h3 | Make `aevor-zk::mpc` operate on `ObjectId` (not abstract bytes) | NONE | C | needs the MPC protocols, which are empty structs | guides 02.06, 02.06b; WP 5.2-5.3 |  |
| h4 | Enable: joint treasuries (balance no co-owner can see) | NONE | C | needs the MPC protocols, which are empty structs | guides 02.06, 02.06b; WP 5.2-5.3 |  |
| h5 | Enable: sealed-bid auctions (bids secret-shared until reveal) | NONE | C | needs the MPC protocols, which are empty structs | guides 02.06, 02.06b; WP 5.2-5.3 |  |
| h6 | Enable: threshold-controlled objects (N-of-M joint authorize/compute) | BUILT | C | `SecretSharedOwnership` is tested and has no caller | guides 02.06, 02.06b; WP 5.2-5.3 |  |
| h7 | Enable: confidential-voting tally objects (`SecureAggregation` on a shared obj | NONE | C | needs the MPC protocols, which are empty structs | guides 02.06, 02.06b; WP 5.2-5.3 |  |
| h8 | e2e `secret-shared-object-updates-via-mpc` | NONE | C | needs the MPC protocols, which are empty structs | guides 02.06, 02.06b; WP 5.2-5.3 |  |
| h9 | e2e `no-single-party-reads-value` | BUILT | C | `SecretSharedOwnership` is tested and has no caller | guides 02.06, 02.06b; WP 5.2-5.3 |  |
| h10 | e2e `threshold-object-authorize` | BUILT | C | `SecretSharedOwnership` is tested and has no caller | guides 02.06, 02.06b; WP 5.2-5.3 |  |
| h11 | Index Part 2.06 (4→5 levels) | DOC | C | guides 02.06 and 02.06b exist | guides 02.06, 02.06b; WP 5.2-5.3 |  |
| h12 | Index Part 10.15 (privacy-object-model + SecretShared/MPC-object) | DOC-PART | C |  | guides 02.06, 02.06b; WP 5.2-5.3 |  |
| i1 | REMOVE `aevor-security::slashing` (duplicate) | DONE | R | duplicate compared, then deleted (§17.106, §17.183) | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i2 | Confirm `aevor-consensus::GraduatedSlashingPolicy` is the one canonical slashe | LIVE | R | canonical slasher used by the node | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i3 | `aevor-config::SlashingConfig` kept as its params | LIVE | R | canonical slasher used by the node | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i4 | Wire `threat_detection` → node | BUILT | C | `aevor-security` is used by no other crate | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i5 | Wire `mitigation` → node | BUILT | C | `aevor-security` is used by no other crate | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i6 | Wire `byzantine` → node/consensus | BUILT | C | `aevor-security` is used by no other crate | 22 §10; 28 §2; guide 09.07; WP 11 | D5 |
| i7 | Wire `network_security` (DDoS/sybil/eclipse) → node + aevor-network | BUILT | C | `aevor-security` is used by no other crate | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i8 | Wire `tee_integrity` ↔ aevor-tee | BUILT | C | `aevor-security` is used by no other crate | 22 §10; 28 §2; guide 09.07; WP 11 | D5 |
| i9 | Wire `cross_platform` ↔ aevor-tee | BUILT | C | `aevor-security` is used by no other crate | 22 §10; 28 §2; guide 09.07; WP 11 | D10 |
| i10 | Wire `audit` → node | BUILT | C | `aevor-security` is used by no other crate | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i11 | Wire `validation` → node | BUILT | C | `aevor-security` is used by no other crate | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i12 | Verify `aevor-security::auth` vs `aevor-client::auth` boundary | NONE | C | `aevor-security` has no live caller, so there is one live authentication surface (`aevor-api`) | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i13 | e2e `DDoS-rate-limit` | BUILT | C | unit tests in `aevor-security` only; validator links and RPC have their own limits | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i14 | e2e `sybil-resistance` | DONE | R | tests exist | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i15 | e2e `eclipse-prevention` | DONE | R | tests exist | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i16 | e2e `byzantine-coordinated-attack` | BUILT | C | unit tests in `aevor-security` only; validator links and RPC have their own limits | 22 §10; 28 §2; guide 09.07; WP 11 |  |
| i17 | e2e `TEE-integrity-inconsistency` | BUILT | C | `aevor-security` is used by no other crate | 22 §10; 28 §2; guide 09.07; WP 11 | D5 |
| i18 | e2e `cross-platform-5TEE-consistency` | BUILT | C | `aevor-security` is used by no other crate | 22 §10; 28 §2; guide 09.07; WP 11 | D10 |
| j1 | Wire `registry` → node + aevor-api | BUILT | C | crate tested; used by no other crate | 01 B9; index FA13b |  |
| j2 | Wire `resolver` → node + aevor-api (name-resolution RPC) | BUILT | C | crate tested; used by no other crate | 01 B9; index FA13b |  |
| j3 | Wire `tee_discovery` → node | BUILT | C | crate tested; used by no other crate | 01 B9; index FA13b |  |
| j4 | Tie registry to the object model (domain = owned object) | NONE | C | registry is a name map, not owned objects | 01 B9; index FA13b |  |
| j5 | SCOPE DECISION: full DNS-compatible layer (records/zones/resolver/cache/DNSSEC | NONE | C | owner decision | 01 B9; index FA13b |  |
| j6 | Add tests to untested `multi_network` | NONE | C | no tests; the module holds types only | 01 B9; index FA13b |  |
| j7 | Add tests to untested `privacy` | NONE | C | no tests; the module holds types only | 01 B9; index FA13b |  |
| j8 | e2e `register-and-resolve` | BUILT | C | unit tests in `aevor-ns`; no node serves names | 01 B9; index FA13b |  |
| j9 | e2e `dnssec-verify-and-reject-tampered` | BUILT | C | unit tests in `aevor-ns`; no node serves names | 01 B9; index FA13b |  |
| j10 | e2e `tee-service-discovery` | BUILT | C | unit tests in `aevor-ns`; no node serves names | 01 B9; index FA13b |  |
| j11 | e2e `multi-network-domain` | NONE | C | no test and no multi-network registry | 01 B9; index FA13b |  |
| k1 | Wire `proposals` → node + aevor-api | BUILT | C | crate tested; used by no other crate | WP 9; Tokenomics; index FA9 |  |
| k2 | Wire `voting` → node + aevor-api | BUILT | C | crate tested; used by no other crate | WP 9; Tokenomics; index FA9 |  |
| k3 | Wire `treasury` → node + aevor-api | BUILT | C | crate tested; used by no other crate | WP 9; Tokenomics; index FA9 |  |
| k4 | Wire `quorum` | BUILT | C | crate tested; used by no other crate | WP 9; Tokenomics; index FA9 |  |
| k5 | Wire `delegation` | BUILT | C | crate tested; used by no other crate | WP 9; Tokenomics; index FA9 |  |
| k6 | Wire on-chain execution of passed proposals | NONE | C | nothing executes a passed proposal | WP 9; Tokenomics; index FA9 |  |
| k7 | Wire `parameters` changes → `aevor-config` (gas schedule, consensus thresholds | NONE | C | nothing executes a passed proposal | WP 9; Tokenomics; index FA9 |  |
| k8 | Wire confidential voting to BOTH MPC modes (native SecretShared tally vs dApp- | NONE | C | needs the MPC protocols, which are empty structs | WP 9; Tokenomics; index FA9 |  |
| k9 | Add tests to untested `timing` | NONE | C | one or two functions, no tests | WP 9; Tokenomics; index FA9 |  |
| k10 | Add tests to untested `upgrades` | NONE | C | no tests; the module holds types only | WP 9; Tokenomics; index FA9 |  |
| k11 | Add tests to untested `validator_governance` | NONE | C | no tests; the module holds types only | WP 9; Tokenomics; index FA9 |  |
| k12 | e2e `propose-vote-execute` | BUILT | C | unit tests in `aevor-governance`; no chain integration | WP 9; Tokenomics; index FA9 |  |
| k13 | e2e `quorum-met` / `quorum-not-met` | BUILT | C | unit tests in `aevor-governance`; no chain integration | WP 9; Tokenomics; index FA9 |  |
| k14 | e2e `treasury-spend-reserve` / `treasury-reject` | BUILT | C | unit tests in `aevor-governance`; no chain integration | WP 9; Tokenomics; index FA9 |  |
| k15 | e2e `private-vote-via-mpc` | NONE | C | needs the MPC protocols, which are empty structs | WP 9; Tokenomics; index FA9 |  |
| k16 | e2e `parameter-change-applies-to-config` | NONE | C | nothing executes a passed proposal | WP 9; Tokenomics; index FA9 |  |
| k17 | e2e `protocol-upgrade` | NONE | C | nothing executes a passed proposal | WP 9; Tokenomics; index FA9 |  |
| k18 | Doc: keep infrastructure governance distinct from the AevorTreasury/DAO dApp ( | DOC-NONE | C |  | WP 9; Tokenomics; index FA9 |  |
| l1 | Wire bridge → node/aevor-api (lock/mint records) | NONE | C | bridge is used by no other crate | WP 10; index FA11 |  |
| l2 | Wire TEE-secured ops → aevor-tee | NONE | C | bridge is used by no other crate | WP 10; index FA11 |  |
| l3 | Wire `ZkCrossChainProof` → aevor-zk | NONE | C | bridge is used by no other crate | WP 10; index FA11 |  |
| l4 | CHAIN-SCOPE DECISION: commit to the mainnet chain set (EVM, Bitcoin/UTXO, Move | NONE | C | owner decision | WP 10; index FA11 |  |
| l5 | Keep BOTH native-bridge and OpenAccord (pros/cons split captured §5.3b) | BUILT | C | crate tested; used by no other crate | WP 10; index FA11 |  |
| l6 | e2e `lock-and-mint-wrapped` | BUILT | C | unit tests in `aevor-bridge`; no chain connection | WP 10; index FA11 |  |
| l7 | e2e `burn-and-unlock` | BUILT | C | unit tests in `aevor-bridge`; no chain connection | WP 10; index FA11 |  |
| l8 | e2e `cross-chain-state-verify` (EVM / Bitcoin / Move) | BUILT | C | unit tests in `aevor-bridge`; no chain connection | WP 10; index FA11 |  |
| l9 | e2e `relayer-consensus` | BUILT | C | unit tests in `aevor-bridge`; no chain connection | WP 10; index FA11 |  |
| l10 | e2e `ZK-cross-chain-proof` | NONE | C | bridge is used by no other crate | WP 10; index FA11 |  |
| l11 | e2e `TEE-secured-transfer` | NONE | C | bridge is used by no other crate | WP 10; index FA11 |  |
| l12 | Doc: distinguish from the Cross-Chain TEE Access Layer (separate capability) | DOC-NONE | C |  | WP 10; index FA11 |  |
| m1 | DECISION (resolved): bytecode is the canonical consensus ISA; languages are fr | DECIDED | R | recorded decision | WP 7; guides 3.06, 10.30 |  |
| m2 | Sub-decision: custom bytecode (smaller TCB) vs WASM as canonical — lean custom | DECIDED | R | recorded decision | WP 7; guides 3.06, 10.30 |  |
| m3 | Design the 18-instruction e2e-minimal ISA into a real contract ISA | PART | R | instruction set grew to a usable contract set (WU-26); not declared final | WP 7; guides 3.06, 10.30 |  |
| m4 | Remove `aevor-vm::move_runtime` (duplicate) — same as c2 | NONE | C | module still present; removal or decision owed | WP 7; guides 3.06, 10.30 |  |
| m5 | Make `aevor-move`'s compiler target aevor-vm's canonical codec (Option A) | NONE | R | Move compiler accepts anything and emits nothing (§17.202) | WP 7; guides 3.06, 10.30 |  |
| m6 | Build the shared AEVOR IR (LLVM-style: frontends → IR → bytecode) | BUILT | C | `aevor-ir` lowers and runs reference contracts; no language produces it | WP 7; guides 3.06, 10.30 |  |
| m7 | IR/bytecode enforce: object model | BUILT | C | `aevor-ir` lowers and runs reference contracts; no language produces it | WP 7; guides 3.06, 10.30 |  |
| m8 | IR/bytecode enforce: the 5 privacy levels (incl. SecretShared) | PART | C | levels and TEE use are enforced at run time; the fifth level has no share protocol | WP 7; guides 3.06, 10.30 |  |
| m9 | IR/bytecode enforce: TEE primitives (`TeeEnter`/`TeeAttest`) | BUILT | C | `aevor-ir` lowers and runs reference contracts; no language produces it | WP 7; guides 3.06, 10.30 |  |
| m10 | IR/bytecode enforce: gas metering | LIVE | R | gas charged per instruction | WP 7; guides 3.06, 10.30 |  |
| m11 | IR/bytecode enforce: determinism + cross-TEE-platform portability | PART | C | the interpreter is deterministic and tested; never run on two TEE platforms | WP 7; guides 3.06, 10.30 | D1 |
| m12 | Frontend 1: Move (aevor-move — resource model, Aptos/Sui ecosystem) | NONE | R | Move compiler accepts anything and emits nothing (§17.202) | WP 7; guides 3.06, 10.30 |  |
| m13 | Frontend 2: Rust eDSL (ink!/anchor-style) | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m14 | Frontend 3: WASM path — deterministic-WASM → bytecode transpiler (opens Rust/C | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m15 | Frontend 4: Solidity/EVM — Solidity→IR→bytecode or EVM-bytecode compat layer ( | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m16 | Frontend 5 (optional): AEVOR-native high-level language (declare SecretShared  | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m17 | Per-frontend requirement: deterministic lowering | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m18 | Per-frontend requirement: express objects + 5 privacy levels + TEE calls + met | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m19 | Conformance: equivalent programs in any language → equivalent bytecode behavio | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m20 | PRIORITY (testnet-first): Move + Rust eDSL + WASM core three first; Solidity/E | DECIDED | R | recorded decision | WP 7; guides 3.06, 10.30 |  |
| m21 | e2e `compile-move-and-execute-on-vm` | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m22 | e2e `compile-rust-edsl-and-execute` | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m23 | e2e `compile-wasm-and-execute` | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m24 | e2e `compile-solidity-and-execute` | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m25 | e2e `move-privacy-annotation-enforced` (incl. 5th SecretShared) | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m26 | e2e cross-language conformance suite (identical results for equivalent program | NONE | C | no such front end exists | WP 7; guides 3.06, 10.30 |  |
| m27 | Index: Languages & Compiler doc set (Part 3) — IR, each frontend, shared bytec | DOC-NONE | C |  | WP 7; guides 3.06, 10.30 |  |
| n1 | Solana adapter (Sealevel accounts + ed25519 + state proofs) — today only a con | NONE | C | no adapter in `aevor-bridge` (one mention of Solana in a test) | WP 10; index FA11 |  |
| n2 | Cosmos/IBC adapter (Tendermint light client + IBC) | NONE | C | no adapter in `aevor-bridge` (one mention of Solana in a test) | WP 10; index FA11 |  |
| n3 | Polkadot/Substrate adapter (GRANDPA/parachain proofs) | NONE | C | no adapter in `aevor-bridge` (one mention of Solana in a test) | WP 10; index FA11 |  |
| n4 | NEAR adapter (light client) | NONE | C | no adapter in `aevor-bridge` (one mention of Solana in a test) | WP 10; index FA11 |  |
| n5 | Keep existing EVM adapter | BUILT | C | crate tested; used by no other crate | WP 10; index FA11 |  |
| n6 | Keep existing Bitcoin/UTXO adapter | BUILT | C | crate tested; used by no other crate | WP 10; index FA11 |  |
| n7 | Keep existing Move/Aptos-Sui adapter | BUILT | C | crate tested; used by no other crate | WP 10; index FA11 |  |
| n8 | Each chain = own verification module + light-client/proof logic | PART | C | EVM, UTXO and Move modules only | WP 10; index FA11 |  |
| n9 | e2e `cross-chain-state-verify-{solana,cosmos,polkadot,near,evm,bitcoin,move}`  | NONE | C | no adapter in `aevor-bridge` (one mention of Solana in a test) | WP 10; index FA11 |  |
| n10 | OpenAccord (chain-agnostic) covers anything without a native adapter | NONE | C | external project | WP 10; index FA11 |  |
| o1 | Faucet server funds addresses via the node HTTP submission interface (aevor-ap | LIVE | C | faucet sends signed transfers (R-11); run against a live node | guide testing/04; §0 R-11 |  |
| o2 | Confirm mainnet-gating (testnet/devnet only) | DONE | R | tests exist | guide testing/04; §0 R-11 |  |
| o3 | Add tests to untested `metrics` | NONE | C | no tests; the module holds types only | guide testing/04; §0 R-11 |  |
| o4 | Add tests to untested `validator_coordination` | NONE | C | one or two functions, no tests | guide testing/04; §0 R-11 |  |
| o5 | e2e `faucet-dispenses-on-testnet` | LIVE | C | faucet sends signed transfers (R-11); run against a live node | guide testing/04; §0 R-11 |  |
| o6 | e2e `faucet-rejects-mainnet` | DONE | R | tests exist | guide testing/04; §0 R-11 |  |
| o7 | e2e `pow-challenge-verify` | DONE | R | tests exist | guide testing/04; §0 R-11 |  |
| o8 | e2e `cooldown-blocks-repeat` | DONE | R | tests exist | guide testing/04; §0 R-11 |  |
| o9 | e2e `rate-limit-over-threshold` | DONE | R | tests exist | guide testing/04; §0 R-11 |  |
| p1 | DELETE `differential_privacy` module (DP noise protects a non-problem, harms o | NONE | C | module still present; removal or decision owed | ADD10; index FA13g |  |
| p2 | DELETE `privacy` (DP) module | NONE | C | module still present; removal or decision owed | ADD10; index FA13g |  |
| p3 | Doc: metrics-privacy guarantee is a collection-scope constraint (never collect | BUILT | R | collectors exist; no started program feeds them | ADD10; index FA13g |  |
| p4 | Wire collector into node | BUILT | C | crate tested; used by no other crate | ADD10; index FA13g |  |
| p5 | Wire metrics endpoint into aevor-api | NONE | C | the node exposes no metrics | ADD10; index FA13g |  |
| p6 | `performance` module = observability for the e2e-established scaling (TPS/para | BUILT | R | collectors exist; no started program feeds them | ADD10; index FA13g |  |
| p7 | Add tests to kept untested `performance` | DONE | R | tests exist | ADD10; index FA13g |  |
| p8 | Add tests to kept untested `consensus` | NONE | C | no tests; the module holds types only | ADD10; index FA13g |  |
| p9 | Add tests to kept untested `network` | NONE | C | no tests; the module holds types only | ADD10; index FA13g |  |
| p10 | Add tests to kept untested `tee` | DONE | R | tests exist | ADD10; index FA13g |  |
| p11 | Clarify `anomaly` vs aevor-security `threat_detection` boundary | NONE | C | neither side is live, so no overlap to settle yet | ADD10; index FA13g |  |
| p12 | e2e `metrics-collected-from-node` | NONE | C | the node exposes no metrics | ADD10; index FA13g |  |
| p13 | e2e `performance-tps-correlates-with-bench` | NONE | C | the node exposes no metrics | ADD10; index FA13g |  |
| p14 | e2e `anomaly-detected` | BUILT | C | tested in `aevor-metrics`, fed by nothing | ADD10; index FA13g |  |
| p15 | Index: Metrics/Observability doc — drop the DP framing | DOC-NONE | C |  | ADD10; index FA13g |  |
| q1 | Wire the API surface (REST) to aevor-client `Client` (over `TcpNodeConnection` | LIVE | R | served by `aevor-api` over REST, GraphQL, gRPC and WebSocket | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q2 | Wire GraphQL surface | LIVE | R | served by `aevor-api` over REST, GraphQL, gRPC and WebSocket | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q3 | Wire gRPC surface | LIVE | R | served by `aevor-api` over REST, GraphQL, gRPC and WebSocket | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q4 | Wire WebSocket surface | LIVE | R | served by `aevor-api` over REST, GraphQL, gRPC and WebSocket | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q5 | Wire middleware + rate limiting | LIVE | R | served by `aevor-api` over REST, GraphQL, gRPC and WebSocket | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q6 | Wire auth | PART | C | checks exist, but no key can be registered and a keyless request passes the write check | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q7 | Wire routing (multi-network) | LIVE | R | served by `aevor-api` over REST, GraphQL, gRPC and WebSocket | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q8 | aevor-api standalone binary = the RPC/API server | LIVE | R | served by `aevor-api` over REST, GraphQL, gRPC and WebSocket | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q9 | Add tests to untested `auth` | DONE | R | tests exist | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q10 | Add tests to untested `graphql` | DONE | R | tests exist | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q11 | Add tests to untested `versioning` | NONE | C | no tests; the module holds types only | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q12 | Add tests to untested `privacy_responses` | NONE | R | module is an empty stub | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q13 | Verify `privacy_responses` vs node-level privacy (don't double-enforce) | NONE | R | module is an empty stub | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q14 | e2e `api-submit-transaction` | DONE | R | tests exist | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q15 | e2e `api-query-object` | DONE | R | tests exist | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q16 | e2e `api-websocket-subscribe` | LIVE | R | served by `aevor-api` over REST, GraphQL, gRPC and WebSocket | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q17 | e2e `api-rate-limit` | DONE | R | tests exist | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q18 | e2e `api-auth` | DONE | R | tests exist | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q19 | e2e `api-multi-network-routing` | DONE | R | tests exist | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q20 | e2e `api-privacy-response-respects-object-level` | NONE | R | module is an empty stub | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q21 | This crate IS the Part 4 (RPC/API) index doc set — 28 docs, co-created with th | DOC-NONE | C |  | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| q22 | Brings the faucet online (faucet→api→node) — ties (o) | LIVE | C | faucet sends signed transfers (R-11); run against a live node | 31 §3; guides 4.13, 4.19, q2-q5 |  |
| r1 | Adopt `aevor_core::error` workspace-wide (domain taxonomy + `is_transient()` + | NONE | C | no crate outside `aevor-core` uses its error type | guide 6.5b; 08 §5 |  |
| r2 | Keep any per-crate error variant not covered by core | NONE | C | no crate outside `aevor-core` uses its error type | guide 6.5b; 08 §5 |  |
| r3 | Adopt `traits` — make impls implement the 14 traits (Verifiable, TeeCompatible | PART | R | 1 of 14 traits implemented | guide 6.5b; 08 §5 |  |
| r4 | Implement `core::traits::Parallelizable` on aevor-dag `ReadWriteSet` | DONE | R | implemented with equivalence tests (m63) | guide 6.5b; 08 §5 |  |
| r5 | Make aevor-consensus USE `core::validator::ValidatorInfo` (rich model) | DONE | R | implemented with equivalence tests (m63) | guide 6.5b; 08 §5 |  |
| r6 | Keep aevor-consensus `validator_set` set-ops (Rotation / SetUpdate / WeightedS | DONE | R | implemented with equivalence tests (m63) | guide 6.5b; 08 §5 |  |
| r7 | Confirm aevor-dag `dependency` is the canonical conflict/parallel engine | DONE | R | implemented with equivalence tests (m63) | guide 6.5b; 08 §5 |  |
| r8 | Move aevor-vm `parallel`'s Execution-DAG into the canonical engine BEFORE dele | LIVE | R | flow commitment bound into every sealed lane | guide 6.5b; 08 §5 |  |
| r9 | Reconcile core `block::MicroDagEntry` / `execution::ParallelPlan` / `coordinat | NONE | C | core types unused by the engine | guide 6.5b; 08 §5 |  |
| r10 | Confirm `core::privacy::MixedPrivacy` canonical (aevor-vm dup removed) | NONE | C | module still present; removal or decision owed | guide 6.5b; 08 §5 |  |
| r11 | Add the 5th `SecretShared` PrivacyLevel here (= h1) | BUILT | R | level added and enforced for TEE access; no multi-party enforcement | guide 6.5b; 08 §5 |  |
| r12 | METHOD (applies to every consolidation): compare feature-by-feature, merge the | DECIDED | R | recorded decision | guide 6.5b; 08 §5 |  |
| r13 | Preserve asymmetry: aevor-metrics `anomaly` vs aevor-security `threat_detectio | NONE | C | neither side is live, so no overlap to settle yet | guide 6.5b; 08 §5 |  |
| r14 | Preserve asymmetry: aevor-api `auth` vs aevor-client `auth` — diff, keep union | NONE | C | `aevor-security` has no live caller, so there is one live authentication surface (`aevor-api`) | guide 6.5b; 08 §5 |  |
| s1 | Merkle — RESOLVED: layered + SELECTIVE, not a dup. PRESERVE the selective spar | DECIDED | R | recorded decision | 09; 15 §1b; 01 B1-B2 |  |
| s2 | Merkle cleanup: storage re-exports crypto cleanly (no capability drop) | NONE | C | tidy-up; no behaviour depends on it | 09; 15 §1b; 01 B1-B2 |  |
| s3 | Pedersen union — crypto::commitment vs crypto::proofs::pedersen vs aevor-zk::c | NONE | C | tidy-up; no behaviour depends on it | 09; 15 §1b; 01 B1-B2 |  |
| s4 | Proof systems — core::crypto metadata vs crypto::proofs verify vs aevor-zk imp | DECIDED | C | Bulletproofs only; groth16, halo2, plonk, stark and recursive verifiers always refuse | 09; 15 §1b; 01 B1-B2 |  |
| s5 | Attestation/TEE — crypto::attestation + tee/nitro vs aevor-tee | LIVE | R | in use | 09; 15 §1b; 01 B1-B2 |  |
| s6 | Fix lib.rs "200,000+ TPS" stale claim | DONE | R | rename or removal done (m55) | 09; 15 §1b; 01 B1-B2 |  |
| s7 | Keep `bls` (O(1) finality), `agility` (schemes), `account` quantum-safe migrat | LIVE | R | in use | 09; 15 §1b; 01 B1-B2 |  |
| t1 | Wire `versioned` (optimistic-lock, rejection-not-retry — matches the conflict  | BUILT | C | store exists and is tested; the node keeps its own state | 26; 15 §1b; 01 B5 |  |
| t2 | Wire `objects` | LIVE | C | the executor stores every object through it; survives restart | 26; 15 §1b; 01 B5 |  |
| t3 | Wire `blocks` | BUILT | C | store exists and is tested; the node keeps its own state | 26; 15 §1b; 01 B5 |  |
| t4 | Wire `transactions` | BUILT | C | store exists and is tested; the node keeps its own state | 26; 15 §1b; 01 B5 |  |
| t5 | Wire `validators` | BUILT | C | store exists and is tested; the node keeps its own state | 26; 15 §1b; 01 B5 |  |
| t6 | Wire `encrypted` (Private/Confidential state) | BUILT | C | store exists and is tested; the node keeps its own state | 26; 15 §1b; 01 B5 |  |
| t7 | Wire `indexing` (owner/type/privacy — for API queries) | BUILT | C | store exists and is tested; the node keeps its own state | 26; 15 §1b; 01 B5 |  |
| t8 | Wire `snapshots` (fast sync) | BUILT | C | store exists and is tested; the node keeps its own state | 26; 15 §1b; 01 B5 |  |
| t9 | Wire `pruning` (state growth) | BUILT | C | store exists and is tested; the node keeps its own state | 26; 15 §1b; 01 B5 |  |
| t10 | Wire `cache` (reads) | BUILT | C | store exists and is tested; the node keeps its own state | 26; 15 §1b; 01 B5 |  |
| t11 | KEEP the selective `Sorted`(default)-vs-`Sparse` Merkle dispatch — do NOT coll | DECIDED | R | recorded decision | 26; 15 §1b; 01 B5 |  |
| t12 | e2e `object-store-persistence` | LIVE | C | the executor stores every object through it; survives restart | 26; 15 §1b; 01 B5 |  |
| t13 | e2e `versioned-conflict-rejection` | BUILT | C | unit tests in `aevor-storage`; the node does not use the store | 26; 15 §1b; 01 B5 |  |
| t14 | e2e `sparse-vs-sorted-merkle-selective` | DONE | C | `sparse_merkle_backend_reproduces_state_and_proves_in_engine` | 26; 15 §1b; 01 B5 |  |
| t15 | e2e `snapshot-fast-sync` | BUILT | C | unit tests in `aevor-storage`; the node does not use the store | 26; 15 §1b; 01 B5 |  |
| t16 | e2e `pruning-state-growth` | BUILT | C | unit tests in `aevor-storage`; the node does not use the store | 26; 15 §1b; 01 B5 |  |
| t17 | e2e `indexing-query` | BUILT | C | unit tests in `aevor-storage`; the node does not use the store | 26; 15 §1b; 01 B5 |  |
| t18 | e2e `encrypted-store-for-confidential` | BUILT | C | unit tests in `aevor-storage`; the node does not use the store | 26; 15 §1b; 01 B5 |  |
| t19 | Index Part 10 | DOC-NONE | C |  | 26; 15 §1b; 01 B5 |  |
| u1 | Move `aevor-vm::parallel::ExecutionDagTracer` INTO aevor-dag (owns micro+macro | LIVE | R | flow commitment bound into every sealed lane | guides 02.03, 02.xx; 29 §2.4 |  |
| u2 | Delete the aevor-vm duplicate half after the move | DONE | R | duplicate compared, then deleted (§17.106, §17.183) | guides 02.03, 02.xx; 29 §2.4 |  |
| u3 | Rename `speculative` → `pre_execution` | DONE | R | rename or removal done (m55) | guides 02.03, 02.xx; 29 §2.4 |  |
| u4 | Implement `core::traits::Parallelizable` on `ReadWriteSet` (= r4) | DONE | R | implemented with equivalence tests (m63) | guides 02.03, 02.xx; 29 §2.4 |  |
| u5 | Tidy internal conflict representation (dependency/conflict/micro_dag use one c | NONE | C | tidy-up; no behaviour depends on it | guides 02.03, 02.xx; 29 §2.4 |  |
| u6 | e2e `execution-dag-attestation` | LIVE | R | flow commitment bound into every sealed lane | guides 02.03, 02.xx; 29 §2.4 |  |
| u7 | e2e `fork-resolution-determinism` | LIVE | R | in use | guides 02.03, 02.xx; 29 §2.4 | D6 |
| u8 | Index: the Dual-DAG (→ Triple-DAG) headline doc | DOC-PART | C |  | guides 02.03, 02.xx; 29 §2.4 |  |
| v1 | Wire `multi_tee` (distributed execution + cross-platform consistency) | BUILT | R | library only; `multi_tee` has no live caller | guide 6.5a; 05; §17.185-190 | D10 |
| v2 | Wire `privacy_boundaries` (mixed-privacy execution across the 5 levels) | BUILT | C | module exists, not called | guide 6.5a; 05; §17.185-190 |  |
| v3 | Wire `scheduler` (resource-aware lane scheduling + priority — further scaling) | DECIDED | R | superseded or re-scoped, not needed (§17.185) | guide 6.5a; 05; §17.185-190 |  |
| v3b | TEE hardware-slot limiting for parallel execution — the one real, unserved nee | LIVE | R | wired into the executor or node (§17.188-190) | guide 6.5a; 05; §17.185-190 | D1 |
| v4 | Wire `pipeline` (7-stage) | DECIDED | R | superseded or re-scoped, not needed (§17.185) | guide 6.5a; 05; §17.185-190 |  |
| v5 | Wire `aggregation` (fuller) | DECIDED | R | superseded or re-scoped, not needed (§17.185) | guide 6.5a; 05; §17.185-190 |  |
| v6 | Wire `lifecycle` (contract lifecycle + upgrades) — see the `v6.x` granular bre | LIVE | R | wired into the executor or node (§17.188-190) | guide 6.5a; 05; §17.185-190 |  |
| v6.1 | A stable contract identity separate from the deploying (sender, nonce) pair —  | LIVE | R | wired into the executor or node (§17.188-190) | guide 6.5a; 05; §17.185-190 |  |
| v6.2 | Ownership/permission enforcement for who may redeploy at a shared, already-own | LIVE | R | wired into the executor or node (§17.188-190) | guide 6.5a; 05; §17.185-190 |  |
| v6.3 | Explicit handling of a contract's accumulated state versus its bytecode during | LIVE | R | wired into the executor or node (§17.188-190) | guide 6.5a; 05; §17.185-190 |  |
| v6.4 | e2e (security/negative) `upgrading_a_contract_without_ownership_permission_is_ | LIVE | R | wired into the executor or node (§17.188-190) | guide 6.5a; 05; §17.185-190 |  |
| v6.5 | e2e `upgrading_a_contract_preserves_its_identity_while_changing_its_bytecode`  | LIVE | R | wired into the executor or node (§17.188-190) | guide 6.5a; 05; §17.185-190 |  |
| v7 | Wire `cross_contract` (→ the Execution-DAG) | LIVE | R | flow commitment bound into every sealed lane | guide 6.5a; 05; §17.185-190 |  |
| v8 | Rename `rollback` → `rejection` | DONE | R | rename or removal done (m55) | guide 6.5a; 05; §17.185-190 |  |
| v9 | `speculative` (execution) REDUNDANT → fold rejection-rate into aevor-metrics o | DONE | R | rename or removal done (m55) | guide 6.5a; 05; §17.185-190 |  |
| v10 | Rename `aevor-dag::speculative` → `pre_execution` (= u3) | DONE | R | rename or removal done (m55) | guide 6.5a; 05; §17.185-190 |  |
| v11 | Build the `context_factory` stub | DONE | R | rename or removal done (m55) | guide 6.5a; 05; §17.185-190 |  |
| v12 | Dedupe `metrics` vs aevor-metrics (execution EMITS → aevor-metrics COLLECTS) | DONE | R | rename or removal done (m55) | guide 6.5a; 05; §17.185-190 |  |
| v13 | DECISION: evolve ComposedExecutor into/with the full pipeline vs keep composed | DECIDED | R | recorded decision | guide 6.5a; 05; §17.185-190 |  |
| v14 | e2e `multi-tee-distributed-consistency` | BUILT | R | library only; `multi_tee` has no live caller | guide 6.5a; 05; §17.185-190 |  |
| v15 | e2e `privacy-boundary-enforcement` | PART | C | the interpreter refuses confidential objects outside TEE mode, tested; `privacy_boundaries` unused | guide 6.5a; 05; §17.185-190 |  |
| v16 | e2e `cross-contract-call` | LIVE | R | flow commitment bound into every sealed lane | guide 6.5a; 05; §17.185-190 |  |
| v17 | e2e `resource-aware-scheduling` | DONE | C | TEE slot limiter has a concurrency test | guide 6.5a; 05; §17.185-190 |  |
| v18 | e2e `contract-upgrade` | LIVE | R | wired into the executor or node (§17.188-190) | guide 6.5a; 05; §17.185-190 |  |
| v19 | Index Part 3/10 Execution Pipeline | DOC-NONE | C |  | guide 6.5a; 05; §17.185-190 |  |
| s6.1 | Contract code as a gated object (`ObjectId = BLAKE3("aevor-contract-code" ‖ ad | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.2 | `Instruction::CallContract` — additive (does not alter `Call`/`Ret`'s existing | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.3 | Nested interpreter dispatch on `CallContract`, gated by the same declared `Rea | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.4 | `TransactionType::Deploy` dispatch in `ComposedExecutor`, intercepted before g | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.5 | Address return threaded through the transaction outcome/receipt | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.6 | `CrossContractTracer` wired at the real dispatch point (closes WU-08 A1–A5 for | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.7 | Submission path (CLI `aevor contract deploy` + REST/gRPC) | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.8 | e2e `contract_deployed_and_looked_up_by_returned_address` | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.9 | e2e `cross_contract_call_reads_callees_real_bytecode_and_executes_it` | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.10 | e2e (security/negative) `calling_an_undeclared_contract_is_rejected_not_silent | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.11 | e2e `redeploying_at_the_same_address_overwrites_like_any_other_object_write` | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.12 | e2e `cross_contract_call_depth_respects_max_call_depth` | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.13 | e2e `execution_dag_commitment_reflects_a_real_cross_contract_call_and_independ | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.14 | e2e `a_transaction_that_never_calls_another_contract_still_produces_the_well_d | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| s6.15 | Docs 3.05 (deploy, currently 🔒), 3.17 (upgrade, currently 🔒), new deploy/invok | LIVE | R | deploy, call and trace through the real node (WU-23) | guides 3.05, 10.11c |  |
| w1 | `engine` + `slashing` wired (single-node e2e) | BUILT | C | `finalize_block` has no live caller and signs for the whole committee itself | 33; 29 §1-2; guides 02.02c-02.08 |  |
| w2 | `slashing` is CANONICAL → remove aevor-security::slashing (= i1) | DONE | R | duplicate compared, then deleted (§17.106, §17.183) | 33; 29 §1-2; guides 02.02c-02.08 |  |
| w3 | Keep aevor-config `SlashingConfig` as params (= i3) | LIVE | R | canonical slasher used by the node | 33; 29 §1-2; guides 02.02c-02.08 |  |
| w4 | Keep `security_levels` / SecurityLevelAccelerator (Minimal→Full + escalation + | DECIDED | C | security levels are information for dapps, never a consensus rule; showing them is P-2 | 33; 29 §1-2; guides 02.02c-02.08 | D3,D4 |
| w5 | Wire multi-validator: attestation verification | BUILT | C | attestation gate tested; the network path never consults it | 33; 29 §1-2; guides 02.02c-02.08 | D2 |
| w6 | Wire multi-validator: finality gadget | BUILT | C | `finalize_block` has no live caller and signs for the whole committee itself | 33; 29 §1-2; guides 02.02c-02.08 | D2,D3 |
| w7 | Wire multi-validator: timing/clock | NONE | C | blocked by the Tendermint patch, which is to be removed (P-3); design in `33` §8 | 33; 29 §1-2; guides 02.02c-02.08 |  |
| w8 | Wire multi-validator: checkpoint + long-range protection | NONE | C | blocked by the Tendermint patch, which is to be removed (P-3); design in `33` §8 | 33; 29 §1-2; guides 02.02c-02.08 | D5 |
| w9 | Wire multi-validator: byzantine detection/isolation | NONE | C | blocked by the Tendermint patch, which is to be removed (P-3); design in `33` §8 | 33; 29 §1-2; guides 02.02c-02.08 | D5 |
| w10 | Wire multi-validator: validator rotation/selection | PART | C | scheduled set changes in every node's config; tested. No on-chain rotation | 33; 29 §1-2; guides 02.02c-02.08 | D8 |
| w11 | Wire multi-validator: consensus economics | NONE | C | blocked by the Tendermint patch, which is to be removed (P-3); design in `33` §8 | 33; 29 §1-2; guides 02.02c-02.08 |  |
| w12 | Overlap: frontier 3-way (core::state=type / dag=advancement / consensus=proof) | NONE | C | blocked by the Tendermint patch, which is to be removed (P-3); design in `33` §8 | 33; 29 §1-2; guides 02.02c-02.08 | D5 |
| w13 | Overlap: attestation (crypto/tee/consensus layered — no re-impl) | LIVE | C | layered and shared | 33; 29 §1-2; guides 02.02c-02.08 |  |
| w14 | Overlap: byzantine (consensus-participation vs aevor-security pattern — comple | NONE | C | neither side is live, so no overlap to settle yet | 33; 29 §1-2; guides 02.02c-02.08 |  |
| w15 | Overlap: validator_set (use core::validator rich model + these set ops) (= r5/ | DONE | R | implemented with equivalence tests (m63) | 33; 29 §1-2; guides 02.02c-02.08 |  |
| w16 | Overlap: economics (config/core/consensus layered) | NONE | C | tidy-up; no behaviour depends on it | 33; 29 §1-2; guides 02.02c-02.08 |  |
| w17 | e2e `multi-validator-attestation-finality` | NONE | C | blocked by the Tendermint patch, which is to be removed (P-3); design in `33` §8 | 33; 29 §1-2; guides 02.02c-02.08 | D2,D3 |
| w18 | e2e `security-level-escalation` | DECIDED | C | security levels are information for dapps, never a consensus rule; showing them is P-2 | 33; 29 §1-2; guides 02.02c-02.08 | D4 |
| w19 | e2e `validator-rotation` | PART | C | scheduled set changes in every node's config; tested. No on-chain rotation | 33; 29 §1-2; guides 02.02c-02.08 |  |
| w20 | e2e `byzantine-isolation` | NONE | C | blocked by the Tendermint patch, which is to be removed (P-3); design in `33` §8 | 33; 29 §1-2; guides 02.02c-02.08 | D5 |
| w21 | e2e `checkpoint-long-range` | NONE | C | blocked by the Tendermint patch, which is to be removed (P-3); design in `33` §8 | 33; 29 §1-2; guides 02.02c-02.08 |  |
| w22 | e2e `BLS-finality-aggregation` | BUILT | C | `finalize_block` has no live caller and signs for the whole committee itself | 33; 29 §1-2; guides 02.02c-02.08 | D3 |
| w23 | Index: Part 2 PoU consensus headline doc | DOC-PART | C |  | 33; 29 §1-2; guides 02.02c-02.08 |  |
| w24 | 🔒 NOTE: multi-validator items need a multi-validator testnet/devnet | DECIDED | C | a note, not work | 33; 29 §1-2; guides 02.02c-02.08 |  |
| x1 | Benchmark the sequential→parallel crossover on real MULTI-CORE hardware | NONE | C | needs multi-core hardware | 23; 12; 17; BENCHMARK_LEDGER | D6 |
| x2 | Tune `PARALLEL_CONFLICT_THRESHOLD` (currently hardcoded ~4096) or make it adap | NONE | C | needs multi-core hardware | 23; 12; 17; BENCHMARK_LEDGER | D6 |
| x3 | Add a benchmark showing the parallel pass actually BEATS sequential above the  | NONE | C | needs multi-core hardware | 23; 12; 17; BENCHMARK_LEDGER |  |
| x4 | KEEP the equivalence e2e (`parallel_conflict_detection_matches_sequential_abov | LIVE | R | in use | 23; 12; 17; BENCHMARK_LEDGER |  |
| x5 | Revisit other hardcoded scaling constants as benchmark-tunable: lane counts | NONE | C | needs multi-core hardware | 23; 12; 17; BENCHMARK_LEDGER | D6 |
| x6 | …batch sizes | NONE | C | needs multi-core hardware | 23; 12; 17; BENCHMARK_LEDGER |  |
| x7 | …cache sizes | NONE | C | needs multi-core hardware | 23; 12; 17; BENCHMARK_LEDGER |  |
| x8 | Note in §5.4 that all current benches run DEBUG at nproc=1 — real numbers need | LIVE | R | in use | 23; 12; 17; BENCHMARK_LEDGER |  |
| y1 | `transport` — make PLUGGABLE: light TCP (loopback/local/dev/fallback) + TLS/QU | PART | C | Noise-encrypted validator links and TLS for RPC; no QUIC or RDMA | 24; WP 8; §17.201 | D6 |
| y2 | `routing` — topology-aware (90–95% bandwidth) | BUILT | C | module exists; the live path does not use it | 24; WP 8; §17.201 | D6 |
| y3 | `rdma` — zero-copy high-throughput | BUILT | C | module exists; the live path does not use it | 24; WP 8; §17.201 | D6 |
| y4 | `geographic` — DECISION: replace claimed-location with passive-RTT peer scorin | DECIDED | R | recorded decision | 24; WP 8; §17.201 |  |
| y5 | `discovery` — bootstrap + anonymous DHT | BUILT | C | module exists; the live path does not use it | 24; WP 8; §17.201 |  |
| y6 | `propagation` — fanout/TTL | BUILT | C | module exists; the live path does not use it | 24; WP 8; §17.201 |  |
| y7 | `bandwidth` — rate-limit/shaping | BUILT | C | module exists; the live path does not use it | 24; WP 8; §17.201 |  |
| y8 | `availability` — erasure-coded data availability (Reed-Solomon/GF256) | BUILT | C | module exists; the live path does not use it | 24; WP 8; §17.201 | D5 |
| y9 | `topology` — peer scoring | BUILT | C | module exists; the live path does not use it | 24; WP 8; §17.201 |  |
| y10 | Resolve DDoS/sybil/eclipse overlap: network::bandwidth (rate-limit primitive)  | BUILT | C | `aevor-security` is used by no other crate | 24; WP 8; §17.201 |  |
| y11 | Decide `privacy` scope (network-metadata obfuscation / timing jitter — need vs | BUILT | C | module exists; the live path does not use it | 24; WP 8; §17.201 |  |
| y12 | Dedupe `metrics` vs aevor-metrics::network | NONE | C | neither side is live, so no overlap to settle yet | 24; WP 8; §17.201 |  |
| y13 | Test `protocol` (untested) | NONE | C | no tests; the module holds types only | 24; WP 8; §17.201 |  |
| y14 | e2e `rdma-zero-copy` | BUILT | C | module exists; the live path does not use it | 24; WP 8; §17.201 |  |
| y15 | e2e `topology/geographic-routing` | BUILT | C | unit tests in `aevor-network`; peers come from the config file | 24; WP 8; §17.201 |  |
| y16 | e2e `erasure-coded-availability-recovery` | BUILT | C | module exists; the live path does not use it | 24; WP 8; §17.201 |  |
| y17 | e2e `peer-discovery` | BUILT | C | unit tests in `aevor-network`; peers come from the config file | 24; WP 8; §17.201 |  |
| y18 | Index Part 8 networking | DOC-NONE | C |  | 24; WP 8; §17.201 |  |
| z1 | execution executes VM bytecode INSIDE `aevor-tee::runtime` (deterministic encl | PART | C | runs in the ordinary process; inside hardware only if the whole node runs in a confidential VM | 25; 27; 28 §2; 05; guide 02.02b | D1 |
| z2 | …and PRODUCES an execution attestation | LIVE | C | one path for every platform: evidence, code list, declared platform (`33` §2 D1); never run on hardware | 25; 27; 28 §2; 05; guide 02.02b | D1 |
| z3 | → `aevor-tee::attestation` 5-platform verify | LIVE | C | one path for every platform: evidence, code list, declared platform (`33` §2 D1); never run on hardware | 25; 27; 28 §2; 05; guide 02.02b | D1 |
| z4 | → `aevor-consensus` verifies it → finality | BUILT | C | attestation gate tested; the network path never consults it | 25; 27; 28 §2; 05; guide 02.02b | D2 |
| z5 | config→tee (TeeConfig) | PART | C | accepted code, platforms and trust roots are set by the `[tee]` config; the consensus gate's own policy is unused | 25; 27; 28 §2; 05; guide 02.02b | D2,D11 |
| z6 | security↔tee (integrity / cross-platform) | BUILT | C | `aevor-security` is used by no other crate | 25; 27; 28 §2; 05; guide 02.02b | D5,D10 |
| z7 | move→tee (`tee_extensions`) — as a BYTECODE-level primitive, not language-spec | PART | R | bytecode instructions exist; no language reaches them | 25; 27; 28 §2; 05; guide 02.02b |  |
| z8 | zk→tee (`TeeEnhancedMpc`) — bytecode/host surface | NONE | C | `mpc` protocols are empty structs | 25; 27; 28 §2; 05; guide 02.02b |  |
| z9 | bridge→tee | NONE | C | bridge is used by no other crate | 25; 27; 28 §2; 05; guide 02.02b |  |
| z10 | crypto↔tee (attestation/acceleration, keep superset) | LIVE | R | shared crypto layering and pinned root | 25; 27; 28 §2; 05; guide 02.02b |  |
| z11 | metrics→tee | BUILT | C | crate tested; used by no other crate | 25; 27; 28 §2; 05; guide 02.02b |  |
| z12 | TEE-aaS `service` → node/api | LIVE | R | registration and allocation only (§17.209) | 25; 27; 28 §2; 05; guide 02.02b |  |
| z13 | remove `aevor-vm::tee_integration` (dup) | DONE | R | duplicate compared, then deleted (§17.106, §17.183) | 25; 27; 28 §2; 05; guide 02.02b |  |
| z14 | node ← tee (runtime / isolation / anti_snooping / registry / evidence) | LIVE | C | one path for every platform: evidence, code list, declared platform (`33` §2 D1); never run on hardware | 25; 27; 28 §2; 05; guide 02.02b | D1 |
| z15 | e2e `in-enclave-execution-produces-attestation` | PART | C | runs in the ordinary process; inside hardware only if the whole node runs in a confidential VM | 25; 27; 28 §2; 05; guide 02.02b |  |
| z16 | e2e `consensus-verifies-real-tee-attestation-per-platform` (all 5) | LIVE | C | one path for every platform: evidence, code list, declared platform (`33` §2 D1); never run on hardware | 25; 27; 28 §2; 05; guide 02.02b |  |
| z17 | e2e `multi-tee-consistency-majority` | BUILT | R | library only; `multi_tee` has no live caller | 25; 27; 28 §2; 05; guide 02.02b | D10 |
| z18 | e2e `tee-service-allocation-QoS-failover` | LIVE | R | registration and allocation only (§17.209) | 25; 27; 28 §2; 05; guide 02.02b |  |
| z19 | e2e `tee-runtime-deterministic-execution` | LIVE | R | slot limiter and deterministic context on the execution path | 25; 27; 28 §2; 05; guide 02.02b |  |
| z20 | e2e `anti-snooping` | BUILT | R | library tests only | 25; 27; 28 §2; 05; guide 02.02b |  |
| z21 | e2e `registry-fails-closed` | LIVE | C | one path for every platform: evidence, code list, declared platform (`33` §2 D1); never run on hardware | 25; 27; 28 §2; 05; guide 02.02b |  |
| z22 | Index: Part 3/9 TEE headline doc (the PoU foundation) | DOC-NONE | C |  | 25; 27; 28 §2; 05; guide 02.02b |  |
| z23 | Contract-level `CallTeeService` — bridge a contract's own bytecode to an alloc | NONE | C | allocation only; nothing runs, bills or meshes a service | 25; 27; 28 §2; 05; guide 02.02b |  |
| z24 | `z12` usage/dispatch — an allocated handle does not yet let anyone actually ru | NONE | C | allocation only; nothing runs, bills or meshes a service | 25; 27; 28 §2; 05; guide 02.02b |  |
| z25 | `z12` billing/settlement — `price_per_request_nano` is populated but nothing e | NONE | C | allocation only; nothing runs, bills or meshes a service | 25; 27; 28 §2; 05; guide 02.02b |  |
| z26 | `ServiceMeshCoordinator` — the broader multi-provider mesh type in `aevor-tee: | NONE | C | allocation only; nothing runs, bills or meshes a service | 25; 27; 28 §2; 05; guide 02.02b |  |
| z27 | `TeeServiceAllocator`'s own restart-persistence (§17.209 → tracked and owned b | LIVE | R | registration and allocation only (§17.209) | 25; 27; 28 §2; 05; guide 02.02b |  |
| aa1 | Wire the `aevor_tee` edge at the integration point | LIVE | C | one path for every platform: evidence, code list, declared platform (`33` §2 D1); never run on hardware | 26; 30; 24; 33 |  |
| aa2 | Wire the `aevor_network` edge (pluggable transport per §6.4y) | LIVE | C | rounds run over `aevor-network`'s secure transport | 26; 30; 24; 33 | D6 |
| aa3 | Wire sharded mode (`sharding` is monolithic today — deterministic object→shard | PART | C | lane verification is spread by platform on the live path; state sharding is not | 26; 30; 24; 33 | D8 |
| aa4 | Benchmark cross-shard cost | NONE | C | needs multi-core hardware | 26; 30; 24; 33 |  |
| aa5 | Keep the selective MerkleBackend | DECIDED | R | recorded decision | 26; 30; 24; 33 |  |
| aa6 | Tune `PARALLEL_CONFLICT_THRESHOLD` (= x2) | NONE | C | needs multi-core hardware | 26; 30; 24; 33 |  |
| aa7 | e2e `sharded-mode-cross-shard` | PART | C | lane verification is spread by platform on the live path; state sharding is not | 26; 30; 24; 33 | D8 |
| aa8 | e2e `light-node-checkpoint-sync` | PART | C | a light node checks a proof against a trusted root; no sync | 26; 30; 24; 33 |  |
| aa9 | e2e `subnet-fee-models` | BUILT | C | `open_on_subnet` tested; a started node cannot select a subnet | 26; 30; 24; 33 |  |
| aa10 | e2e `multi-node-consensus` | PART | C | four processes on one machine agree, lose one and recover; not multi-machine | 26; 30; 24; 33 | D3,D6 |
| aa11 | Index Part 10/11 node operations | DOC-NONE | C |  | 26; 30; 24; 33 |  |

## Gaps found earlier

| Item | What | Verdict | Finding | Read first |
|---|---|---|---|---|
| G-01 | Oracle network | NONE | nothing exists | WP 6.4; LAUNCH_GUIDE; index FA12 |
| G-02 | Agentic transaction layer | NONE | nothing exists | LAUNCH_GUIDE; index FA12 |
| G-03 | Cross-chain TEE access layer | NONE | nothing exists | WP 10; index FA11 |
| G-04 | SDKs in five languages | NONE | Rust client library only | 31; index FA6 |
| G-05 | Hardware wallet | NONE |  | 32 §6 |
| G-06 | Property testing | NONE |  | guide 09.00 |
| G-07 | Published test vectors | NONE |  | index FA13c |
| G-08 | Version negotiation | PART | rules version is attested; no negotiation or deprecation | 21 §2.3 |
| G-09 | Validator failover without double signing | PART | vote journal prevents double votes after a restart; no failover | 33 §4.2 |
| G-10 | Subnet SLA measurement | NONE |  | 18 |
| G-11 | Vesting | NONE |  | Tokenomics |
| G-12 | Attestation provisioning | NONE |  | 25; 27 |
| G-13 | Platform migration | NONE |  | 28 §2.4 |
| G-14 | Archive and RPC node mode | NONE | mode is parsed; behaviour is the same as full | 30 |
| G-15 | dApp suite | NONE |  | LAUNCH_GUIDE; 18 |
| G-16 | TEE and CPU acceleration | BUILT | detection only, no caller | 23 §4 |
| G-17 | Audit of review documents 00-28 | DONE | read in full in the 2026-12 review | this file |
| G-18 | Value transfer | LIVE | R-11 | 22 §7; 29 §1.4 |
| G-19 | Disclosure authorisation | DONE | §17.138 | WP 5 |
| G-20 | Two attestation mechanisms | PART | flow commitment merged; the PoU gate still expects the other type | 33 §2 D2 |
| G-21 | Program deployment | LIVE | WU-23 | guides 3.05, 10.11c |
| G-22 | VM jit, stdlib, privacy modules | BUILT | no caller; removal of `privacy` recommended | guide 09.xx |
| G-23 | Latency-based peer choice | BUILT | §17.201; no live caller | WP 8 |

## Documents

| Item | Document | Verdict | Where | Distil from |
|---|---|---|---|---|
| 1.01 | What is AEVOR? (one-page orientation) | DOC-NONE |  | 06; 32; guides/testing |
| 1.02 | Install a wallet | DOC-NONE |  | 06; 32; guides/testing |
| 1.03 | Create and back up an account (seed, key rotation) | DOC-NONE |  | 06; 32; guides/testing |
| 1.04 | Get testnet tokens (faucet) | DOC-PART | tester guide `testing/04.md` | 06; 32; guides/testing |
| 1.05 | Send your first transaction | DOC-PART | tester guide `testing/04.md` | 06; 32; guides/testing |
| 1.06 | Check a transaction and its finality | DOC-NONE |  | 06; 32; guides/testing |
| 1.07 | Understanding security levels as a user | DOC-PART | covered in part by another guide (see row) | 06; 32; guides/testing |
| 1.08 | Public vs private transactions (FIVE levels) | DOC-NONE |  | 06; 32; guides/testing |
| 1.09 | Fees: when you pay, when you don't (feeless subnets) | DOC-NONE |  | 06; 32; guides/testing |
| 1.10 | Wallet security best practices | DOC-NONE |  | 06; 32; guides/testing |
| 1.11 | Recovering / rotating a key without a new wallet | DOC-NONE |  | 06; 32; guides/testing |
| 1.12 | Hardware-wallet integration | DOC-NONE |  | 06; 32; guides/testing |
| 1.13 | Post-quantum migration for your account | DOC-NONE |  | 06; 32; guides/testing |
| 1.14 | Troubleshooting common user errors | DOC-NONE |  | 06; 32; guides/testing |
| 2.01 | Proof of Uncorruption in plain terms | DOC | 02.01-proof-of-uncorruption.md | WP 3-4; 29; guides part02 |
| 2.02 | Why TEE attestation replaces re-execution | DOC | 02.02-why-attestation-replaces-reexecution.md | WP 3-4; 29; guides part02 |
| 2.02b | ADD-1 in-enclave execution → attestation → finality FLOW | DOC | 02.02b-in-enclave-execution-attestation-finality.md | WP 3-4; 29; guides part02 |
| 2.02c | ADD-1 cont. how verified attestation drives finality | DOC | 02.02c-attestation-drives-finality.md | WP 3-4; 29; guides part02 |
| 2.03 | The dual-DAG (micro + macro) | DOC | 02.03-the-dual-dag.md | WP 3-4; 29; guides part02 |
| 2.04 | Deterministic finality: "valid until proven corrupted" | DOC | 02.04-deterministic-finality.md | WP 3-4; 29; guides part02 |
| 2.05 | Security Level Acceleration explained | DOC | 02.05-security-level-acceleration.md | WP 3-4; 29; guides part02 |
| 2.06 | Mixed privacy: the FIVE object privacy levels | DOC | 02.06-five-privacy-levels.md | WP 3-4; 29; guides part02 |
| 2.06b | ADD-2 native object-level MPC (Secret-Shared 5th level) | DOC | 02.06b-native-object-level-mpc.md | WP 3-4; 29; guides part02 |
| 2.07 | The five TEE platforms and cross-attestation | DOC | 02.07-five-tee-platforms.md | WP 3-4; 29; guides part02 |
| 2.08 | Uncorrupted frontier & real-time corruption detection | DOC | 02.08-uncorrupted-frontier.md | WP 3-4; 29; guides part02 |
| 2.09 | How AEVOR scales without a throughput ceiling | DOC-PART | covered in part by another guide (see row) | WP 3-4; 29; guides part02 |
| 2.10 | No-degradation-as-validators-join (BLS aggregate finality) | DOC-PART | covered in part by another guide (see row) | WP 3-4; 29; guides part02 |
| 2.11 | Hybrid trust: PoU + staking/slashing | DOC-NONE |  | WP 3-4; 29; guides part02 |
| 2.12 | AEVOR vs PoW/PoS (honest comparison) | DOC-NONE |  | WP 3-4; 29; guides part02 |
| 2.13 | AEVOR vs BFT chains & the decentralization trade | DOC-NONE |  | WP 3-4; 29; guides part02 |
| 2.14 | Cryptography overview | DOC-NONE |  | WP 3-4; 29; guides part02 |
| 2.15 | Post-quantum readiness | DOC-NONE |  | WP 3-4; 29; guides part02 |
| 2.16 | The object model & ownership | DOC-NONE |  | WP 3-4; 29; guides part02 |
| 2.17 | Consensus time authority (logical ordering) | DOC-NONE |  | WP 3-4; 29; guides part02 |
| 2.18 | Glossary | DOC-PART | covered in part by another guide (see row) | WP 3-4; 29; guides part02 |
| 2.xx | ADD-6 The Execution-DAG (third DAG) | DOC | 02.xx-the-execution-dag.md | WP 3-4; 29; guides part02 |
| 3.01 | Developer quickstart (hello-world dApp) | DOC-NONE |  | WP 7; guides part03 |
| 3.02 | Local devnet setup | DOC | 3.02-local-devnet-setup.md | WP 7; guides part03 |
| 3.03 | The object model for developers | DOC-NONE |  | WP 7; guides part03 |
| 3.04 | Writing a smart contract — intro (bytecode-canonical, multi-frontend) | DOC-NONE |  | WP 7; guides part03 |
| 3.05 | Building, testing, deploying a contract | DOC | 3.05-building-testing-deploying-a-contract.md | WP 7; guides part03 |
| 3.06 | Transaction structure & signing (any scheme) | DOC-NONE | guide 3.06 covers the contract environment, a different subject | WP 7; guides part03 |
| 3.07 | Reading state with verified Merkle proofs | DOC-NONE |  | WP 7; guides part03 |
| 3.08 | Privacy-aware programming (five levels) | DOC-NONE |  | WP 7; guides part03 |
| 3.09 | Confidential computation with TEE | DOC-NONE |  | WP 7; guides part03 |
| 3.10 | Confidential amounts with range proofs (Bulletproofs) | DOC-NONE |  | WP 7; guides part03 |
| 3.11 | Parallelism-friendly contract design | DOC | 3.11-parallelism-friendly-contract-design.md | WP 7; guides part03 |
| 3.12 | Events & subscriptions | DOC-NONE |  | WP 7; guides part03 |
| 3.13 | Client SDKs overview (per language) | DOC-NONE |  | WP 7; guides part03 |
| 3.14 | Error handling & transaction lifecycle for devs | DOC-NONE |  | WP 7; guides part03 |
| 3.15 | Cross-object / multi-object transactions | DOC-NONE |  | WP 7; guides part03 |
| 3.16 | Gas/fees model for developers | DOC-NONE |  | WP 7; guides part03 |
| 3.17 | Upgrading contracts | DOC | 3.17-upgrading-contracts.md | WP 7; guides part03 |
| 3.18 | Formal verification & testing patterns | DOC-NONE |  | WP 7; guides part03 |
| 3.19 | Oracles & external data | DOC-NONE |  | WP 7; guides part03 |
| 3.20 | Bridges & cross-network calls | DOC-NONE |  | WP 7; guides part03 |
| 3.21 | Indexing & querying at scale | DOC-NONE |  | WP 7; guides part03 |
| 3.22 | Name service (NS) integration | DOC-NONE |  | WP 7; guides part03 |
| 3.23 | Best practices & security checklist for dApps | DOC-NONE |  | WP 7; guides part03 |
| 3.24 | Worked example — DEX | DOC-NONE |  | WP 7; guides part03 |
| 3.25 | Worked example — NFT | DOC-NONE |  | WP 7; guides part03 |
| 3.26 | Worked example — payments | DOC-NONE |  | WP 7; guides part03 |
| 3.27 | Worked example — DAO | DOC-NONE |  | WP 7; guides part03 |
| 3.28 | Worked example — confidential voting | DOC-NONE |  | WP 7; guides part03 |
| 3.29 | Worked example — escrow | DOC-NONE |  | WP 7; guides part03 |
| 3.30 | Worked example — subscription | DOC-NONE |  | WP 7; guides part03 |
| 3.xx | ADD-4 compiler pipeline: frontends → IR → bytecode | DOC-NONE |  | WP 7; guides part03 |
| 4.01 | RPC overview & endpoints | DOC-NONE |  | 31; guides part04 |
| 4.02 | Authentication & rate limits | DOC-NONE |  | 31; guides part04 |
| 4.03 | JSON-RPC: submit transaction | DOC-NONE |  | 31; guides part04 |
| 4.04 | JSON-RPC: query object / account / state | DOC-NONE |  | 31; guides part04 |
| 4.05 | JSON-RPC: get transaction & finality status | DOC-NONE |  | 31; guides part04 |
| 4.06 | JSON-RPC: get block / frontier | DOC-NONE |  | 31; guides part04 |
| 4.07 | Merkle proof retrieval & verification | DOC-NONE |  | 31; guides part04 |
| 4.08 | WS subscriptions: new blocks, finality | DOC-NONE |  | 31; guides part04 |
| 4.09 | WS subscriptions: object/account changes | DOC-NONE |  | 31; guides part04 |
| 4.10 | WS subscriptions: events | DOC-NONE |  | 31; guides part04 |
| 4.11 | Attestation & security-level queries | DOC-NONE |  | 31; guides part04 |
| 4.12 | NS RPC | DOC-NONE |  | 31; guides part04 |
| 4.13 | Validator/committee/staking RPC | DOC | 4.13-validator-committee-staking-rpc.md | 31; guides part04 |
| 4.14 | Error codes reference | DOC-NONE |  | 31; guides part04 |
| 4.15 | Pagination, batching, and limits | DOC-NONE |  | 31; guides part04 |
| 4.16 | Client library reference (language 1 — name to resolve) | DOC-NONE |  | 31; guides part04 |
| 4.17 | Client library reference (language 2) | DOC-NONE |  | 31; guides part04 |
| 4.18 | Client library reference (language 3) | DOC-NONE |  | 31; guides part04 |
| 4.19 | gRPC interface — DECISION owed: expose or not | DOC | 4.19-grpc-interface.md | 31; guides part04 |
| 4.20 | Running your own RPC/archive node | DOC | 4.20-live-events.md | 31; guides part04 |
| 4.21 | Deprecation & versioning policy | DOC-NONE |  | 31; guides part04 |
| 4.22–4.28 | Per-method deep dives / examples (7) | DOC-NONE |  | 31; guides part04 |
| 5.01 | Node types overview (full / validator / light) | DOC-NONE |  | 30; 05; guides part05 |
| 5.02 | Hardware & OS requirements (per-TEE matrix) | DOC-NONE |  | 30; 05; guides part05 |
| 5.03 | Install the node software | DOC-NONE |  | 30; 05; guides part05 |
| 5.04 | Run a full node (sync, config, ports) | DOC | 5.04-run-a-full-node.md | 30; 05; guides part05 |
| 5.05 | Run a validator: overview & prerequisites | DOC-PART | tester guide `testing/03.md` | 30; 05; guides part05 |
| 5.06 | Provision a TEE for validation | DOC-NONE |  | 30; 05; guides part05 |
| 5.07 | Generate consensus (BLS) & signing (Ed25519) keys | DOC-NONE |  | 30; 05; guides part05 |
| 5.08 | Stake, register, join the validator set | DOC | 5.08-stake-register-join-validator-set.md | 30; 05; guides part05 |
| 5.09 | Validator configuration reference | DOC-NONE |  | 30; 05; guides part05 |
| 5.10 | Monitoring & metrics | DOC-NONE |  | 30; 05; guides part05 |
| 5.11 | Run a light node | DOC | 5.11-run-a-light-node.md | 30; 05; guides part05 |
| 5.12 | Upgrades & version management | DOC-NONE |  | 30; 05; guides part05 |
| 5.13 | Slashing: triggers and avoidance | DOC-NONE |  | 30; 05; guides part05 |
| 5.14 | Key management & rotation for validators | DOC-NONE |  | 30; 05; guides part05 |
| 5.15 | Backup, failover, high availability | DOC-NONE |  | 30; 05; guides part05 |
| 5.16 | Networking & firewall setup | DOC-NONE |  | 30; 05; guides part05 |
| 5.17 | Performance tuning | DOC-NONE |  | 30; 05; guides part05 |
| 5.18 | Running an archive node | DOC-NONE |  | 30; 05; guides part05 |
| 5.19 | Running in a permissioned subnet | DOC-NONE |  | 30; 05; guides part05 |
| 5.20 | Disaster recovery | DOC-NONE |  | 30; 05; guides part05 |
| 5.21 | Validator economics & reward optimization | DOC-NONE |  | 30; 05; guides part05 |
| 5.22 | Decommissioning a validator | DOC-NONE |  | 30; 05; guides part05 |
| 5.23–5.26 | Per-cloud/bare-metal deployment recipes (4) | DOC-NONE |  | 30; 05; guides part05 |
| 5.xx | ADD-3 Sharding (horizontal scaling) | DOC-NONE |  | 30; 05; guides part05 |
| 5.xx | ADD-9 Extending the CI gate to all 23 crates | DOC-NONE |  | 30; 05; guides part05 |
| 6.01 | TEE & attestation overview (why, threat model) | DOC-NONE |  | 05; 25; 27; 28 |
| 6.02 | Intel SGX: setup for validation | DOC-NONE |  | 05; 25; 27; 28 |
| 6.03 | AMD SEV: setup for validation | DOC-NONE |  | 05; 25; 27; 28 |
| 6.04 | ARM TrustZone: setup for validation | DOC-NONE |  | 05; 25; 27; 28 |
| 6.05 | RISC-V Keystone: setup for validation | DOC-NONE |  | 05; 25; 27; 28 |
| 6.06 | AWS Nitro Enclaves: setup for validation | DOC-NONE |  | 05; 25; 27; 28 |
| 6.07 | Verifying an attestation | DOC-PART | covered in part by another guide (see row) | 05; 25; 27; 28 |
| 6.08 | Cross-platform attestation & why it matters | DOC | 06.08-cross-platform-attestation.md | 05; 25; 27; 28 |
| 6.09 | Measurement, SVN, production vs debug | DOC | 06.09-measurement-svn-production-vs-debug.md | 05; 25; 27; 28 |
| 6.10 | Attestation freshness & nonce handling | DOC-PART | covered in part by another guide (see row) | 05; 25; 27; 28 |
| 6.11 | Handling TEE vulnerabilities & platform revocation | DOC-NONE |  | 05; 25; 27; 28 |
| 6.12–6.16 | Per-platform troubleshooting (5) | DOC-NONE |  | 05; 25; 27; 28 |
| 6.17 | Remote attestation services & provisioning | DOC-NONE |  | 05; 25; 27; 28 |
| 6.18 | TEE-as-a-Service overview | DOC-NONE |  | 05; 25; 27; 28 |
| 6.19 | Sealing & secret management inside the enclave | DOC-NONE |  | 05; 25; 27; 28 |
| 6.20 | Performance characteristics per platform | DOC-NONE |  | 05; 25; 27; 28 |
| 6.21 | Migrating between TEE platforms | DOC-NONE |  | 05; 25; 27; 28 |
| 6.22 | Security hardening checklist | DOC-NONE |  | 05; 25; 27; 28 |
| 7.01 | Deployment models overview | DOC-NONE |  | 18; 19; WP 12 |
| 7.02 | The three axes: permission × fee × privacy | DOC-NONE |  | 18; 19; WP 12 |
| 7.03 | Deploy a permissioned subnet | DOC-NONE |  | 18; 19; WP 12 |
| 7.04 | Deploy a feeless permissioned subnet | DOC-NONE |  | 18; 19; WP 12 |
| 7.05 | Deploy a permissioned subnet with fees | DOC-NONE |  | 18; 19; WP 12 |
| 7.06 | Hybrid deployment (public + private) | DOC-NONE |  | 18; 19; WP 12 |
| 7.07 | Subnet governance & membership control | DOC-NONE |  | 18; 19; WP 12 |
| 7.08 | Cross-subnet interoperability & the frontier | DOC-NONE |  | 18; 19; WP 12 |
| 7.09 | Subnet resource allocation & quotas | DOC-NONE |  | 18; 19; WP 12 |
| 7.10 | Privacy policy per subnet | DOC-NONE |  | 18; 19; WP 12 |
| 7.11 | Bridging a subnet to public mainnet | DOC-NONE |  | 18; 19; WP 12 |
| 7.12 | Enterprise onboarding playbook | DOC-NONE |  | 18; 19; WP 12 |
| 7.13 | Compliance & data-residency options | DOC-NONE |  | 18; 19; WP 12 |
| 7.14 | Subnet monitoring & SLAs | DOC-NONE |  | 18; 19; WP 12 |
| 7.15 | Migrating a subnet between modes | DOC-NONE |  | 18; 19; WP 12 |
| 7.16–7.18 | Reference configs (public / feeless / hybrid) (3) | DOC-NONE |  | 18; 19; WP 12 |
| 8.01 | Token overview & utility | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.02 | Fees vs feeless: how each works | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.03 | Staking: delegators & validators | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.04 | Rewards & inflation | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.05 | Slashing policy (graduated) | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.06 | Governance overview & proposal lifecycle | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.07 | Voting & on-chain parameters | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.08 | Treasury & funding | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.09 | Feeless-subnet economics in depth | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.10 | Fee markets & priority | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.11 | Validator economics modeling | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.12 | Token distribution & vesting (launch-time params) | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.13 | Governance security & timelocks | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.14 | Emergency governance & upgrades | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.15 | Cross-subnet economic coordination | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 8.16 | Economic parameters reference | DOC-NONE |  | 19-21; Tokenomics; WP 9 |
| 9.00 | ADD-8 Master invariants & fails-closed guarantees | DOC | 09.00-master-invariants.md | 22 §10; 28; guides part09 |
| 9.01 | Security model overview (what PoU guarantees/assumes) | DOC-NONE |  | 22 §10; 28; guides part09 |
| 9.02 | Key management (users, devs, validators) | DOC-NONE |  | 22 §10; 28; guides part09 |
| 9.03 | Incident response & the corruption-detection path | DOC-NONE |  | 22 §10; 28; guides part09 |
| 9.04 | Upgrade & fork policy | DOC-NONE |  | 22 §10; 28; guides part09 |
| 9.05 | Bug bounty & responsible disclosure | DOC-NONE |  | 22 §10; 28; guides part09 |
| 9.06 | Auditing & formal methods | DOC-NONE |  | 22 §10; 28; guides part09 |
| 9.07 | Threat model: TEE compromise scenarios & mitigations | DOC | 09.07-threat-model-tee-compromise.md | 22 §10; 28; guides part09 |
| 9.08 | Network attacks & defenses | DOC-NONE |  | 22 §10; 28; guides part09 |
| 9.09 | Data privacy & confidentiality guarantees | DOC-NONE |  | 22 §10; 28; guides part09 |
| 9.10 | Post-quantum transition operations | DOC-NONE |  | 22 §10; 28; guides part09 |
| 9.11 | Monitoring & alerting reference | DOC-NONE |  | 22 §10; 28; guides part09 |
| 9.12 | Backup & recovery reference | DOC-NONE |  | 22 §10; 28; guides part09 |
| 9.13 | Compliance overview | DOC-NONE |  | 22 §10; 28; guides part09 |
| 9.14 | Security FAQ | DOC-NONE |  | 22 §10; 28; guides part09 |
| 10.01 | Transaction format & lifecycle | DOC-NONE |  | 29; WP; guides part10 |
| 10.02 | Block & frontier structure | DOC-NONE |  | 29; WP; guides part10 |
| 10.02b | ADD-6 the Execution-DAG (third DAG, spec-level) | DOC | 10.02b-execution-dag-spec.md | 29; WP; guides part10 |
| 10.03 | Micro-DAG conflict model (pre-execution rejection) | DOC-PART | covered in part by another guide (see row) | 29; WP; guides part10 |
| 10.04 | Macro-DAG concurrent block production | DOC-PART | covered in part by another guide (see row) | 29; WP; guides part10 |
| 10.05 | Finality & BLS aggregate proofs | DOC-NONE |  | 29; WP; guides part10 |
| 10.06 | Attestation format (per platform) | DOC-NONE |  | 29; WP; guides part10 |
| 10.06b | ADD-1 the PoU flow (spec-level) | DOC | covered by another guide (see row) | 29; WP; guides part10 |
| 10.07 | Security-level state machine | DOC-PART | covered in part by another guide (see row) | 29; WP; guides part10 |
| 10.08 | State model & Merkle commitment (selective Sorted-vs-Sparse) | DOC-NONE |  | 29; WP; guides part10 |
| 10.08b | ADD-7 storage architecture (log + snapshots + pruning + versioned) | DOC-NONE |  | 29; WP; guides part10 |
| 10.09 | Consensus messages & flow | DOC-NONE |  | 29; WP; guides part10 |
| 10.10 | Cryptographic primitives spec (with the layering note) | DOC-NONE |  | 29; WP; guides part10 |
| 10.11 | AevorVM instruction set & execution | DOC-NONE |  | 29; WP; guides part10 |
| 10.11b | ADD-4 compiler pipeline (spec-level) | DOC-NONE |  | 29; WP; guides part10 |
| 10.12 | NS protocol & DNSSEC | DOC-NONE |  | 29; WP; guides part10 |
| 10.13 | Networking & gossip protocol | DOC-NONE |  | 29; WP; guides part10 |
| 10.13b | ADD-5 erasure-coded DA + measured-latency peer scoring | DOC-NONE |  | 29; WP; guides part10 |
| 10.14 | Wire formats & serialization | DOC-NONE |  | 29; WP; guides part10 |
| 10.15 | Privacy object model spec (5 levels + two MPC modes) | DOC-NONE |  | 29; WP; guides part10 |
| 10.15b | ADD-2 native object-level MPC (spec-level) | DOC-NONE |  | 29; WP; guides part10 |
| 10.16 | Bridge protocol | DOC-NONE |  | 29; WP; guides part10 |
| 10.17 | Governance protocol | DOC-NONE |  | 29; WP; guides part10 |
| 10.18 | Economic protocol (fees/feeless/slashing) | DOC-NONE |  | 29; WP; guides part10 |
| 10.19 | Deployment/subnet protocol | DOC-NONE |  | 29; WP; guides part10 |
| 10.20 | Error & status codes (canonical) | DOC-NONE |  | 29; WP; guides part10 |
| 10.21 | Genesis & chain parameters | DOC | 10.21-genesis-and-chain-parameters.md | 29; WP; guides part10 |
| 10.22 | Versioning & upgrade protocol | DOC-NONE |  | 29; WP; guides part10 |
| 10.23 | Reference test vectors | DOC-NONE |  | 29; WP; guides part10 |
| 10.24 | Formal properties & invariants | DOC | covered by another guide (see row) | 29; WP; guides part10 |
| 11.01 | Internal infrastructure vs a deployed dApp (the hard line) | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.02 | TEE-as-a-Service overview (Compute/Edge/Index/Deploy/Storage) | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.03 | Compute module (serverless, attested execution) | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.04 | Edge module (CDN, anti-snooping) | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.05 | Index module (privacy-preserving indexing) | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.06 | Deploy module (reproducible attested CI/CD) | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.07 | Storage module + AevorPin | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.08 | Oracle Network (TEE-attested feeds) | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.09 | Agentic Transaction Layer (AI agents via TEE sessions) | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.10 | OpenAccord on AEVOR | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.11 | SparkPool integration (gas sponsorship) | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.12 | Cross-Chain TEE Access Layer overview | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.13 | Cross-Chain TEE Adapter Kit | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.14 | Specialized engines (gaming/matching/oracle/AI/CI-CD) | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.15 | OpenAccord cross-chain swap funnel & relayers | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.16 | Native Bridge vs OpenAccord — when to use which | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.17 | Phase 1 — DeFi hub | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.18 | Phase 2 — coordination | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.19 | Phase 3 — communications & social | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.20 | Phase 4 — creator/dev/media/gaming | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.21 | Phase 5 — enterprise/institutional/AI/RWA | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.22 | Object-level privacy for application developers | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.23 | MPC patterns — the TWO modes | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.x | §6.5f NEW PART object-level-MPC dApps (Sealed-bid Auction, Joint/Threshold Tre | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.24 | Multi-TEE application coordination | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.25 | Building a vertical marketplace on OpenAccord | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| 11.26 | Launch & ecosystem master guide | DOC-NONE |  | LAUNCH_GUIDE; WP 10; 18 |
| ADD-10 | Benchmark methodology & scaling verification (Part 5 / Part 9) | DOC | covered by another guide (see row) | 29; PROMPTS |
| ADD-11 | The removal & deprecation log (Part 9 / Part 10) | DOC | covered by another guide (see row) | 29; PROMPTS |
| ADD-12 | Determinism & cross-platform conformance (Part 6 / Part 10) | DOC-NONE |  | 29; PROMPTS |
| ADD-13 | The engineering method: compare-superset consolidation (contributor doc) | DOC-NONE |  | 29; PROMPTS |
| ADD-14 | Node CLI & startup reference (Part 5) | DOC-NONE |  | 29; PROMPTS |
| ADD-15 | Honest status: what is wired vs built-but-not-yet-connected (Part 1 / Part 9) | DOC-NONE |  | 29; PROMPTS |
| ADD-16 | Contributing & repository guide (contributor doc) | DOC-NONE |  | 29; PROMPTS |
