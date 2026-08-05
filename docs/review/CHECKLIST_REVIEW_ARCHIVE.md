# AEVOR — CHECKLIST REVIEW ARCHIVE (§5.3b per-crate body-level review)

**Status: COMPLETE.** This is the finished 1×1 body-level wiring audit of all 23 crates, moved out of the
working `CHECKLIST.md` so the mandatory full-`cat` of the working files stays cheap. Nothing here is pending —
every finding has been carried forward into `CHECKLIST.md` §6.4 (build items a–aa), §9 (build phase), and the
index docs (`00b` feature-area e2e map / `00c` per-item audit). Consult this file for the *evidence* behind a
build item (which tests exist, which modules are wired, which duplicates were compared).

### 5.3b Ungated-crate body-level review (1×1) — tying each crate into the e2e concepts

Reviewing the 12 ungated crates first (the gate has been hiding them), reading test
bodies and checking each is complementary to — not redundant with — the e2e suite.
Verdict format per crate: what it does · does it tie into e2e concepts · redundancy · ☑/⚠.

**⚠ `aevor-vm` (119 tests, 16 modules) — WIRING AUDITED (traced call sites, not assumed).**
Path: e2e → `node` engine → `aevor_execution::ComposedExecutor` → aevor-vm. The node has
**zero** direct aevor-vm references; ComposedExecutor is the only bridge and it uses **only**
`bytecode` + `vm`/`interpreter` + `gas`. **~11 of 16 modules are orphaned** (used nowhere
outside aevor-vm/src) and several **duplicate** the actually-wired crates. This corrects my
earlier "everything complementary, zero redundancy, all finalized" verdict — that was wrong.

*WIRED — on the production path, genuinely e2e-exercised* (ComposedExecutor `par_iter` →
`AevorVm::execute` → `Interpreter::execute`, confirmed at composed/mod.rs:314):
- `bytecode` (8): verifier_accepts_nonempty_bytecode, verifier_rejects_empty_bytecode,
  bytecode_module_stores_fields, function_definition_stores_name_and_locals,
  codec_round_trips_all_instruction_kinds, codec_empty_round_trips, codec_rejects_unknown_opcode,
  codec_rejects_truncated_ld_operand. → `BytecodeCodec::decode` used by ComposedExecutor. ✅
- `instructions` (4): tee_instructions_require_tee, branch_instructions_are_branches,
  nop_costs_zero_gas, tee_attest_costs_most. ✅
- `gas` (6): gas_meter_charges_correctly, gas_meter_rejects_over_limit, gas_meter_fee_calculation,
  tee_premium_multiplier, estimator_tee_call_greater_than_base, estimator_fee_is_gas_times_price.
  ✅ gas_used flows to node settlement — real tie to `fee_market_simulation`/`balance_settlement`.
- `interpreter` (18): arithmetic_add_mul, subtraction_order_is_tos1_minus_tos,
  division_by_zero_aborts, division_works, stack_underflow_aborts, out_of_gas_halts,
  gas_is_metered_deterministically, nop_and_pop_behave, unconditional_jump_skips_code,
  conditional_jump_taken_when_zero, conditional_jump_not_taken_when_nonzero,
  jump_out_of_bounds_aborts, call_depth_overflow, call_ret_balances_depth,
  alloc_pushes_handle_and_free_pops, store_moves_tos_to_memory, tee_attest_requires_active_context,
  tee_enter_attest_exit_flow. ✅ genuinely runs under `full_pipeline` (Ld,Ld,Add=5) and
  `failed_program` (Ld,Ld,Div abort). This part of my earlier claim was correct.
- `vm` (7, PARTIAL): vm_config_default_values, vm_capabilities_default_all_enabled,
  aevor_vm_capabilities_match_default → `AevorVm::new/execute` WIRED ✅. BUT
  contract_registry_register_and_get, contract_registry_get_missing_returns_none,
  contract_registry_overwrite_on_redeploy, aevor_vm_deploy_and_lookup → **`ContractRegistry`
  is orphaned** ⚠ (Subject 6 must wire deployment through it).

*ORPHANED — tested in isolation, NOT on the node/e2e path* (⚠ used nowhere outside aevor-vm/src):
- `parallel` (14) ⚠ **DUPLICATES aevor-dag** (node does conflict detection via
  `aevor_dag::dependency::ReadWriteSet`, NOT this): vm_parallel_scheduler_assigns_lane_deterministically,
  vm_parallel_scheduler_distributes_across_lanes, object_dag_analyzer_conflict_free_no_overlap,
  object_dag_analyzer_detects_write_read_conflict, object_dag_analyzer_detects_write_write_conflict,
  execution_lane_manager_lane_count, object_dag_analyzer_pre_execution_model,
  parallel_contract_set_no_conflicts_flag, object_dag_read_read_sharing_is_never_a_conflict,
  execution_dag_tracer_records_nodes_and_edges, execution_dag_commitment_is_zero_when_empty,
  execution_dag_commitment_nonzero_with_nodes, double_dag_object_and_execution_coordinate,
  object_dag_three_disjoint_contracts_are_conflict_free. **My "primitive under
  conflicting_transactions_are_rejected" claim was WRONG — that path is aevor-dag.**
- `privacy` (6) ⚠ **DUPLICATES subnet-policy privacy**: effective_level_is_max, all_public_stays_public,
  requires_tee_when_private, build_plan_captures_effective_level, strict_enforcer_rejects_downgrade,
  lenient_enforcer_allows_downgrade.
- `move_runtime` (8) ⚠ **DUPLICATES aevor-move** (which does NOT depend on aevor-vm — separate impl):
  move_runtime_load_and_get_module, move_runtime_get_missing_returns_none,
  move_runtime_load_replaces_existing, resource_table_insert_and_get, resource_table_get_missing_returns_none,
  move_type_vector_wraps_inner, move_value_variants_roundtrip, move_function_is_public_and_entry_flags.
- `tee_integration` (6) ⚠ (node TEE is aevor-tee): tee_contract_context_stores_platform_and_nonce,
  tee_isolated_vm_all_five_platforms_constructable, tee_vm_executor_runs_closure_on_each_platform,
  tee_vm_executor_propagates_error, attestation_integration_required_platforms_all_five,
  attestation_integration_disabled_by_default_empty_platforms.
- `cross_contract` (7) ⚠: depth_guard_allows_up_to_max, depth_guard_allows_reentry_after_exit,
  receipt_success_has_correct_flag, receipt_failure_has_empty_return, failed_sub_call_receipt_commits_no_state,
  cross_contract_call_stores_gas_budget, depth_guard_overflow_does_not_enter.
- `objects` (7) ⚠: coin_type, object_type_qualified_name, resource_size_matches_bytes,
  vm_object_starts_at_version_zero, vm_object_version_increments_on_write,
  vm_object_version_enables_pre_execution_conflict_detection, shared_object_flag.
- `context` (5) ⚠: transaction_context_stores_sender_and_gas, block_context_stores_height_and_timestamp,
  tee_context_all_five_platforms, vm_execution_context_with_tee, vm_execution_context_without_tee.
- `memory` (5) ⚠: private_heap_capacity, public_heap_capacity, tee_protected_memory_is_encrypted_and_protected,
  memory_isolation_add_and_count_regions, memory_manager_capacities.
- `jit` (4) ⚠: jit_cache_insert_and_get, jit_cache_get_missing_returns_none,
  warmup_tracker_triggers_at_threshold, hot_path_optimizer_compiled_after_insert.
- `stdlib` (5) ⚠: registry_has_expected_count, hash_blake3_is_crypto_category, tee_functions_require_tee,
  non_tee_functions_do_not_require_tee, unknown_function_returns_none.

*Findings (aevor-vm):*
- ⚠ **~11 of 16 modules orphaned** — the crate is a wired execution core plus a large tested-but-
  unwired remainder. NOT "all finalized and tied together".
- ⚠ **Duplication** to resolve: `parallel` vs aevor-dag · `privacy` vs subnet policy · `move_runtime`
  vs aevor-move · `tee_integration` vs aevor-tee · `ContractRegistry` (unwired, Subject 6).
- ⚠ **Stale doc:** composed/mod.rs:17 says "does not yet invoke the VM interpreter (which is not
  implemented)" — FALSE (line 314 invokes it). Fix in build phase.
- ⚠ **Gate:** add aevor-vm to `test_aevor.sh` gate 3.
- **Build-phase decision per orphaned module — WIRE-IN vs REMOVE-AS-DEAD-CODE** (e.g. is aevor-vm's
  Object-DAG the intended conflict engine, or is aevor-dag? is move_runtime dead given aevor-move?).
  Each kept module then needs e2e coverage — the e2e suite must ultimately exercise every shipped
  crate. Added to §6.

*Scaling & economics deep-dive (aevor-vm) — correcting my too-blunt "redundant":*
- **The `parallel` module has two halves with OPPOSITE verdicts.** (a) `ObjectDagAnalyzer` +
  `VmParallelScheduler` + `ExecutionLaneManager` are a **naive, incomplete** version of the wired
  engine: `aevor-dag`'s `dependency` has the real `ConflictDetector::conflict_type` **and
  `parallel_execution_levels(graph)`** (the independent sets that actually run in parallel), plus
  `micro_dag` + `macro_dag` (99 tests, 11 modules). aevor-vm's one-line `conflict_free` + tx-hash-
  modulo lanes are a subset → **consolidate into aevor-dag / remove the duplicate** (build phase).
  (b) **`ExecutionDagTracer` is NOT redundant** — it is the ONLY implementation of the **Execution
  DAG** anywhere (grep of node/execution/tee for execution_dag/causal = empty): the whitepaper's
  "Double DAG" second half — an attested causal chain with a `commitment()` giving "mathematical
  proof of execution flow correctness". **Designed but unwired** — the attestation commits to state
  (root + balance commitment), NOT to an execution-flow DAG.
- **Scaling alignment vs the e2e-established scaling.** The WIRED scaling e2e proves is aevor-dag's:
  micro-DAG conflict rejection (`conflicting_transactions_are_rejected`), macro-DAG concurrent lanes
  + deterministic ordering (`multi_lane_round`), bounded-slice sharded verification
  (`sharded_verification_bounded_slice_full_coverage`). The Execution DAG is a **potential FURTHER
  verification-scaling path** — committing to execution flow lets a verifier check flow correctness
  beyond the state root. **Decision to capture (build phase):** wire `ExecutionDagTracer` into the
  attestation + add e2e `execution_dag_commitment_verifies_execution_flow`, OR remove it and correct
  the whitepaper's Double-DAG claim. Whitepaper-vs-implementation gap (feeds the WHITEPAPER audit) +
  index-doc need.
- **Economics/gas alignment vs the tokenomics sweet spot — NOW RESOLVED (see aevor-config §5.3b).**
  `total_gas = intrinsic + execution`, priced by `base_fee`. **Intrinsic** = `aevor-core::economics::
  intrinsic_gas` (`DEFAULT_INTRINSIC_TX_GAS=100`, `DEFAULT_GAS_PER_BYTE=1`), computed in the node
  engine; **its sweet-spot IS asserted in aevor-core tests** (`assert_eq!(ed25519_tx, 480)`,
  `assert_eq!(ml_dsa_tx, 5_645)`). **Execution** = aevor-vm `GasMeter`. **Price** = aevor-config
  `FeeConfig.base_fee_nano=1000`. So my earlier "pinned by no test" was half-right: the **intrinsic**
  portion is pinned (aevor-core); the **total** (intrinsic+execution through the node, ~485/24,461) is
  only *measured* by `bench_gas_and_fee_estimates` (println) → add a **total** sweet-spot e2e in the
  build phase. aevor-vm's `GasEstimator` (`21_000 + 16/byte`, gas/mod.rs:140) is a generic, **orphaned/
  inconsistent** estimator (NOT the production intrinsic source) → reconcile/remove in the build phase.

**☑ `aevor-client` (95 tests, 13 modules) — WIRING AUDITED. 3 modules wired (e2e-exercised), 9 are
NOT-YET-WIRED primitives to be wired in Subject 2 (like everything else — there is NO "unwired by
design"), and 1 (`privacy`/onion) is UNNECESSARY → remove.** lib.rs frames it as "connection and
authentication primitives… not a comprehensive SDK"; that means the CLI/API will compose these — not
that they stay unwired. Callers: `node` + e2e (exec/transport), and `aevor-cli` **depends but does not
call** `exec::Client` (confirms the Subject-2 CLI-wiring gap). `exec::Client` composes: tx-signing via
**aevor-crypto** `sign_transaction` (not this crate's `signing`), submit via the `NodeConnection` trait,
proof-check via `verification::MerkleVerifier`.

*WIRED — on the e2e production path:*
- `exec` (0 unit; e2e-tested) — `Client` + the `NodeConnection` trait (submit_transaction,
  query_object). ✅ `client_submits_and_queries_verified_state` / `..._over_real_socket`.
- `transport` (0 unit; e2e-tested) — `TcpNodeConnection`. ✅ real-socket e2e.
- `verification` (9): empty_proof, make_attestation, verified_response_is_verified,
  trusted_response_is_not_verified, merkle_verifier_empty_siblings_returns_false,
  attestation_verifier_empty_report_returns_false,
  attestation_verifier_non_empty_report_with_non_zero_input_hash,
  response_verifier_no_proof_returns_trusted, response_verifier_proof_no_root_returns_unverified.
  ✅ WIRED via `exec::Client.get_object`; complements e2e (e2e checks happy path, these check
  empty/no-root/unverified). Ties to the client-verifies-proof concept.

*NOT-YET-WIRED primitives — to be wired into the CLI/API/SDK in Subject 2 (each maps to an index
doc + a future e2e). These are finalized-but-not-yet-connected, same as everything else under review:*
- `transaction` (11) — signed_transaction_request_wraps_tx, submit_returns_error_when_disconnected,
  submit_result_stores_hash_and_status, transaction_poller_stores_hash_and_interval,
  transaction_client_endpoint, transaction_client_get_status_returns_error_when_disconnected,
  minimal_signed_tx, minimal_signed_tx_is_transfer_type, minimal_signed_tx_inputs_and_outputs.
  Submit + **status polling** primitives → Subject 2 (submit + track). e2e-to-add: submit-and-poll-status.
- `query` (13) — object_query_by_id_sets_id_and_limit_one, object_query_by_owner_sets_owner,
  object_query_default_is_empty, block_query_at_height, block_query_by_hash,
  validator_query_active_sets_active_only, validator_query_all_includes_inactive,
  query_result_is_empty_when_no_items, query_result_len_and_total_are_independent,
  pagination_offset_is_page_times_per_page, pagination_default_is_first_page_twenty,
  query_client_returns_error_when_disconnected. → index Part 4.04 (RPC query) + pagination.
  e2e-to-add: query-by-owner + pagination.
- `subscription` (8) — event_filter_all_is_open, event_filter_for_types_is_not_open,
  event_filter_with_address_adds_address, event_filter_for_types_with_address_both_set,
  event_subscription_new_stores_id_and_filter, block_subscription_new_stores_id,
  transaction_subscription_new_stores_hash, subscription_client_returns_error_when_disconnected.
  **Real-time WebSocket streaming** (blocks/finality/txs/objects) → index Part 4.08–4.10. A UX/scaling
  capability. e2e-to-add: subscribe→receive events.
- `auth` (9) — api_key_valid_when_non_empty, jwt_auth_valid_when_non_empty, auth_credentials_from_api_key,
  auth_credentials_from_jwt, auth_credentials_empty_when_both_none, auth_token_valid_before_expiry,
  auth_token_invalid_when_empty, client_auth_from_api_key, client_auth_from_jwt.
  API-key/JWT/token-expiry → index Part 4.02 (RPC auth) for aevor-api. e2e-to-add: authenticated request.
- `signing` (7) — signing_key_from_seed_is_deterministic, public_key_is_32_bytes_and_deterministic,
  different_seeds_produce_different_public_keys, sign_and_verify_roundtrip, verify_with_wrong_key_returns_false,
  verify_with_wrong_length_key_returns_false, signing_key_generate_produces_non_zero_key.
  **Request-auth signing** (`SignedRequest`) — DISTINCT from tx signing (not an aevor-crypto duplicate);
  for aevor-api request authentication.
- `connection` (10) — connection_config_default_is_localhost, builder_sets_endpoint,
  builder_empty_endpoint_returns_error, builder_sets_tls, builder_sets_timeout, builder_sets_pool_size,
  new_connection_starts_disconnected, mark_connected_and_disconnected, connection_pool_starts_empty,
  connection_pool_full_when_at_max. Connection mgmt (builder/pool, Validator/Archive connection) →
  index Part 4.20 (RPC/archive node), Part 5.
- `multi_network` (15) — network_id_constants, network_id_display, network_handle_is_mainnet,
  network_selector_finds_correct_handle, network_selector_returns_none_for_missing,
  multi_client_connect_and_get, multi_client_connect_replaces_existing, multi_client_empty_endpoint_fails,
  multi_client_bad_scheme_fails, multi_client_disconnect_removes_network,
  multi_client_disconnect_not_connected_returns_error, subnet_router_routes_to_correct_network,
  subnet_router_connected_networks, subnet_router_detects_enterprise_subnet, network_id_subnet_display.
  **Cross-network / subnet-routing client** — aligns with the multi-network deployment story (a scaling
  dimension). Largest module. e2e-to-add: client spans subnets + subnet routing.
- `light_client` (8) — light_client_config_default_no_checkpoint, header_sync_state_genesis_is_not_synced,
  light_client_starts_unsynced, light_client_with_checkpoint_uses_it_as_root,
  light_client_advance_updates_height_and_root, light_client_advance_rejects_non_increasing_height,
  merkle_verified_response_is_verified_flag. **Light-client header sync** — ties to the e2e `node_modes`
  LightNode concept (client side). Scaling for resource-constrained clients. e2e-to-add: light header sync.
- `privacy` (9) ⚠ **REMOVE — UNNECESSARY.** privacy_routing_config_default_no_privacy,
  maximum_privacy_enables_all_features, onion_only_enables_routing_not_mixing,
  is_private_true_if_either_feature_on, privacy_connection_stores_config,
  anonymous_connection_default_is_three_hops, anonymous_connection_with_hops,
  connection_obfuscation_standard_pads_and_delays, connection_obfuscation_new_stores_params.
  This is **client-side onion routing / anonymous 3-hop connections / traffic obfuscation** —
  AEVOR does **not** offer onion routing; a client that wants network anonymity arranges it
  itself, and the node simply doesn't block such connections. This module is unwanted scope →
  **delete it (and its 9 tests) in the build phase.** (NOT an index-doc capability — correcting
  my prior turn, which wrongly promoted it.)

*Findings (aevor-client):*
- ☑ Clean crate. **3 wired / 9 to-be-wired primitives / 1 to-remove.** The 9 (transaction, query,
  subscription, auth, signing, connection, multi_network, light_client) are finalized-but-not-yet-
  connected — Subject 2 wires them into the CLI + aevor-api. There is no "unwired by design".
- ☑ **Re-verified each of the 8 to-be-wired modules 1×1 on its own API (not relabeled):** all are
  genuinely-needed interface primitives — transaction (submit + `get_status` polling), query
  (ObjectQuery by_id/by_owner, BlockQuery, ValidatorQuery), subscription (EventFilter + Block/Tx/Event
  subscriptions), auth (ApiKey/JWT/**TeeBackedClientAuth**), signing (`SignedRequest`/`RequestSigner`
  for authenticated RPC), connection (Builder/Pool/Validator/Archive), multi_network (NetworkSelector,
  SubnetRouter), light_client (HeaderSyncState + `LightClientProof::verify` vs trusted root). **None is
  over-scoped scope-creep** — only `privacy`/onion was, and it is the single REMOVE.
- `signing` (request-auth) is distinct from tx signing — not an aevor-crypto duplicate.
- ⚠ **`privacy` (onion routing / anon hops / obfuscation) → DELETE** (unwanted scope; clients handle
  their own network anonymity). Removed the index-doc item I wrongly added last turn.
- **⚠ gate:** add aevor-client to gate 3.
- **Subject-2 build map (captured §6):** wire transaction/query/subscription/auth/connection/
  multi_network/light_client into the CLI + aevor-api, each with its own e2e; these ARE the index
  Part 4 (RPC/API) + Part 3 (SDK) docs, co-created with the wiring.
- **Scaling alignment:** subscription (real-time streaming), multi_network (cross-subnet), light_client
  (light verification) are capability/scaling extensions that must each gain e2e coverage when wired,
  consistent with the e2e-established model.

**◐ `aevor-zk` (72 tests, 14 modules) — WIRING AUDITED: ENTIRE crate is TO-BE-WIRED (off the
production path today), plus a proof-system SCOPE question.** lib.rs: "Zero-Knowledge with
Multi-Party Computation" — ZK enables *public verification of private computation results*,
complementary to TEE. **`node`, `aevor-bridge`, and `aevor-governance` all have 0 `aevor_zk`
references in src** (they depend on it in Cargo.toml but never call it), and there are **no range
proofs / confidential amounts anywhere in node or e2e**. So none of this is wired — it is a
complete, tested ZK+MPC library awaiting connection to the confidential-DeFi / DeSci / governance
features. **This is the MPC the earlier review worried was missing — it is here (`mpc`), real, and
unwired.** Nothing here is a duplicate-to-REMOVE; the open question is proof-system scope (below).

*All 72 tests 1×1 (every module TO-BE-WIRED — capability present, not yet on the e2e path):*
- `bulletproofs` (5) — valid_amount_proves_and_verifies, tampered_commitment_is_rejected,
  tampered_proof_is_rejected, confidential_transaction_balances, unbalanced_transaction_is_rejected.
  **The confidential-amounts / range-proof primitive** (whitepaper names Bulletproofs). Wire into the
  confidential-DeFi tx path + e2e (`range_proof_verifies_in_tx`, `confidential_balance`).
- `commitments` (9) — params_hash, kzg_commitment_stores_point, kzg_verifier_accepts_nonempty_commitment_and_proof,
  kzg_verifier_rejects_empty_commitment_point, kzg_verifier_rejects_empty_proof, pedersen_commitment_new_stores_fields,
  pedersen_commitment_compatible_with_same_params, pedersen_commitment_incompatible_with_different_params,
  inner_product_argument_stores_proof. KZG + Pedersen + IPA commitments. (aevor-crypto's `proofs::pedersen`
  pairs with `aevor_zk::bulletproofs` for the range proof — a layered design, not a duplicate.)
- `verification` (8) — vkey, inputs, proof_verifier_accepts_valid_proof_and_inputs, proof_verifier_rejects_empty_proof,
  proof_verifier_rejects_empty_key_bytes, batch_verifier_all_valid, batch_verifier_empty_is_true,
  batch_verifier_fails_if_any_invalid. Proof + **batch** verification (a verification-scaling primitive).
- `proving` (4) — pkey, proof_generator_produces_nonempty_proof, circuit_stores_stats, circuit_stats_stores_timing.
- `tee_integration` (7) — tee_accelerated_prover_all_five_platforms, witness_generator_all_five_platforms,
  witness_generates_correct_bytes, commitment_non_zero_for_non_empty_inputs, commitment_zero_for_empty_inputs,
  same_inputs_produce_same_commitment_across_platforms, different_inputs_produce_different_commitments.
  **The ZK+TEE core** (TEE computes, ZK proves it computed correctly) across all 5 platforms — the crate's stated raison d'être.
- `mpc` (4) — party, mpc_coordinator_add_parties, mpc_protocols_distinct, mpc_output_stores_result_and_proof.
  **MPC:** `MpcCoordinator`, `MpcParty/Input/Output`, protocol enum `Shamir`/`BeaverTriple`/`Gmw`.
  ⚠ **thinly implemented** — `SecureAggregation`/`PrivacyPreservingMpc`/`TeeEnhancedMpc` are marker
  structs; the coordinator only tracks parties. So MPC needs **BUILD (real protocols) + wire + e2e**,
  not just wiring. `TeeEnhancedMpc` → MPC inside the TEE-as-a-Service fabric. For DeSci (AevorResearch),
  AevorData Market, confidential voting. See the privacy-stack capture in §4 and build item §6.4(g).
- `trusted_setup` (7) — hash, contribution, ceremony_starts_open, contribute_adds_until_min_then_finalizes,
  contribute_rejected_when_not_open, ceremony_status_variants_distinct, contribution_stores_all_fields.
  Trusted-setup ceremony (for Groth16/PLONK).
- `circuits` (3) — range_circuit_bit_width, merkle_circuit_constraint_count_scales_with_depth, privacy_circuit_op_count.
- `groth16` (7) — circuit_hash, pkey, vkey, groth16_circuit_stores_fields, groth16_prover_produces_192_byte_proof,
  groth16_verifier_accepts_matching_circuit_hash, groth16_verifier_rejects_wrong_circuit_hash.
- `halo2` (4) — halo2_prover_produces_large_proof, halo2_verifier_accepts_nonempty_proof,
  halo2_witness_affects_circuit_hash, recursive_proof_stores_aggregation.
- `plonk` (9) — circuit_hash, pkey, vkey, universal_srs_supports_degree, plonk_prover_can_prove_within_srs_degree,
  plonk_prover_generates_nonempty_proof, plonk_verifier_accepts_matching_vkey_hash, plonk_verifier_rejects_wrong_vkey_hash,
  proving_key_is_universal_flag.
- `stark` (7) — stark_config_default_values, stark_prover_produces_nonempty_proof,
  stark_prover_encodes_blowup_and_queries_in_fri_params, stark_prover_estimate_proof_size_is_nonzero,
  stark_verifier_accepts_valid_proof, stark_verifier_rejects_empty_proof_bytes, stark_circuit_id_as_hash.
- `recursive` (9) — proof, proof_accumulator_count_and_aggregate, proof_accumulator_empty_aggregate,
  recursive_prover_aggregate_returns_commitment, recursive_prover_empty_set_produces_zero_commitment,
  recursive_verifier_accepts_nonempty_aggregated_proof, recursive_verifier_rejects_empty_proof_set,
  verify_with_commitment_roundtrip, verify_with_commitment_rejects_wrong_commitment.
  **Recursive proof aggregation** — a verification-scaling primitive (aggregate many proofs into one).

*Findings (aevor-zk):*
- ◐ **Entire crate TO-BE-WIRED** — nothing on the e2e/node path uses it; confidential amounts and MPC
  are claimed capabilities not yet connected. Wire with the confidential-DeFi / DeSci / voting features.
- ⚠ **SCOPE decision (build phase): SIX proof systems** (bulletproofs, groth16, halo2, plonk, stark,
  recursive) + KZG/Pedersen/IPA is a large surface to build/audit/secure. Decide the committed set
  (whitepaper names Bulletproofs for range proofs; a general SNARK + recursion may suffice) and either
  wire it or prune the speculative systems. Do NOT assume the resolution — this is an architecture call.
- ⚠ **Scaling alignment:** `verification` batch-verify and `recursive` aggregation are genuine
  verification-scaling primitives (aggregate/batch many proofs) — align them with the e2e verification
  model when wired; `tee_integration` is the ZK-proves-TEE core.
- **Whitepaper gap:** confidential amounts via Bulletproofs are claimed but unwired (like the Execution
  DAG) — flag for the WHITEPAPER audit.
- **⚠ gate:** add aevor-zk to gate 3.
- **Index/e2e captured (§6):** confidential-amounts (Part 3.10, exists) + MPC doc + proof-system-scope
  doc; e2e-to-add: range-proof-in-tx, confidential-balance, MPC-secure-aggregation, ZK-proof-of-TEE,
  recursive-aggregation — all co-created when the features are wired.

**☑ `aevor-config` (70 tests, 10 modules) — WIRING AUDITED. 2 sections wired (e2e-exercised), 8
to-be-wired for Subjects 3/4. RESOLVES the gas thread.** Only `node` calls it (4 refs):
`node::subnet::SubnetPolicy` wraps `aevor_config::economics::FeeConfig` +
`aevor_config::deployment::SubnetDeploymentConfig`, and the e2e `fee_market`/`feeless` tests use
`SubnetPolicy` — so those two are WIRED. **aevor-config::economics vs aevor-core::economics are
COMPLEMENTARY, not duplicate:** aevor-core holds the runtime economics *logic* (Balance/Fee/FeePolicy/
`intrinsic_gas`), aevor-config holds the configurable *parameters* (FeeConfig/Staking/Reward/Slashing).

*GAS THREAD RESOLVED (three crates collaborate, all wired):* `total_gas = intrinsic + execution`,
priced by `base_fee`. **Intrinsic** = `aevor-core::economics::intrinsic_gas(size, DEFAULT_INTRINSIC_TX_GAS=100,
DEFAULT_GAS_PER_BYTE=1)`, computed in the node engine (`tx_intrinsic_gas`) — and **the sweet-spot IS
asserted in aevor-core tests**: `assert_eq!(ed25519_tx, 480)` (100 + 380 bytes) and
`assert_eq!(ml_dsa_tx, 5_645)` (100 + 5545). **Execution** = aevor-vm `GasMeter` (per-instruction).
**Price** = aevor-config `FeeConfig.base_fee_nano=1000`. So the earlier "sweet-spot pinned by no test"
was only half right — the **intrinsic** portion (480/5645) is pinned in aevor-core; the **total**
(intrinsic+execution through the node, ~485/24461) is not — that is the e2e to add. aevor-vm's generic
`GasEstimator` (21_000) remains the orphaned/inconsistent odd-one-out → reconcile/remove in build phase.

*WIRED (e2e-exercised via node::subnet::SubnetPolicy):*
- `economics::FeeConfig` (in the 13 economics tests) — the price/congestion side (base_fee_nano 1000,
  min_gas_price 100, block_gas_limit 30M, target_utilization 5000bps, fee_adjustment 125bps). ✅ e2e
  `fee_market_simulation` (congestion), `feeless_subnet...` (FeeConfig::feeless). **Scaling alignment:**
  block_gas_limit is a per-block budget NOT an aggregate cap (comment says so), and target_utilization +
  adjustment ARE the congestion-scaling knobs the e2e exercises.
- `deployment::SubnetDeploymentConfig` (in the 8 deployment tests) — ✅ e2e subnet tests.

*TO-BE-WIRED (finalized params; node reads 0 refs today — wire with their subjects):*
- `economics::{StakingConfig, RewardConfig, SlashingConfig}` → **Subject 4 (validator)**. Values:
  StakingConfig (min_validator_stake 100k AEVOR, min_delegation 1 AEVOR, max_delegations 16, unbonding
  14 epochs); RewardConfig (validator 70% / **TEE-service 20%** / treasury 10%, 2× max bonus — the
  TEE-service share is aspirational until TEE-aaS is built); SlashingConfig (double-sign harsher than
  downtime, invalid-attestation penalty, open evidence). ⚠ e2e `corruption_detection` slashes via
  aevor-consensus `GraduatedSlashingPolicy` (1%), NOT via this SlashingConfig — reconcile which is
  canonical when wiring Subject 4.
- `consensus` (6), `tee` (7), `network` (6), `privacy` (5), `defaults` (8), `loader` (7),
  `validation` (7) → **Subject 3 (node lifecycle/genesis: config load + validation)**. `loader`
  (mainnet/testnet/devnet sources, file load, overrides) + `validation` (field checks, reward-bps-sum,
  max-peers) are exactly the node-startup config path; `defaults` gives the per-network presets; the
  `consensus`/`tee`/`network`/`privacy` config sections feed the started node.

*All 70 tests 1×1:*
- economics (13): economics_default_supply_less_than_max, economics_zero_max_supply_means_uncapped,
  fee_config_min_less_than_base, fee_config_feeless_for_enterprise_subnets,
  fee_config_block_gas_limit_is_configurable, reward_shares_sum_to_ten_thousand_bps,
  reward_tee_service_share_nonzero, reward_performance_bonus_allows_up_to_2x,
  slashing_double_sign_harsher_than_downtime, slashing_invalid_attestation_penalty_present,
  slashing_open_evidence_submission_by_default, staking_min_validator_greater_than_delegation,
  staking_max_delegations_per_address_bounded.
- deployment (8): deployment_config_default_is_mainnet, default_data_dir_contains_aevor,
  default_log_dir_contains_aevor_logs, deployment_mode_is_public, deployment_mode_is_production,
  deployment_mode_enables_faucet_only_for_test_and_dev, hybrid_deployment_config_fields,
  enterprise_config_audit_and_kyc_defaults.
- defaults (8): mainnet_defaults_chain_id_and_mode, mainnet_defaults_requires_production_attestation,
  mainnet_defaults_validator_stake_is_nonzero, testnet_defaults_chain_id_and_mode,
  testnet_defaults_simulation_attestation_not_production, testnet_defaults_lower_stake_than_mainnet,
  devnet_defaults_lowest_stake_and_smallest_epoch, enterprise_defaults_no_fees_no_stake_requirement.
- tee (7): tee_config_default_required_for_validator_not_fail_if_unavailable, platform_preference_default_is_auto,
  platform_preference_prefer_stores_platform, attestation_config_default_is_local_no_production,
  attestation_mode_simulation_is_not_local, isolation_config_default_uses_encrypted_memory,
  tee_service_config_stores_all_fields.
- validation (7): valid_result_has_no_errors, invalid_result_has_error,
  config_validation_error_formats_field_and_message, mainnet_defaults_pass_full_validation,
  zero_max_peers_fails_validation, mismatched_reward_bps_fails_validation,
  validate_config_trait_returns_valid_for_defaults.
- loader (7): config_override_new_stores_field_and_value, config_loader_defaults_source_loads_mainnet,
  config_loader_defaults_source_loads_testnet, config_loader_defaults_source_loads_devnet,
  config_loader_empty_override_field_returns_error, config_loader_nonexistent_file_returns_error,
  config_source_debug_shows_variant.
- consensus (6): consensus_config_default_validators, security_level_config_default_levels,
  validator_set_config_default_unbonding, finality_timeouts_are_ordered,
  round_timing_config_proposal_less_than_round, attestation_config_default_is_required_and_parallel.
- network (6): network_config_default_is_mainnet, network_type_is_production_only_for_mainnet,
  genesis_default_has_supply, peer_discovery_default_enables_dht, topology_default_enables_routing,
  network_config_default_has_listen_address.
- privacy (5): privacy_config_default_is_enabled_and_strict, default_privacy_level_is_public,
  selective_disclosure_default_enabled_no_zk, cross_privacy_default_requires_auth_and_audits,
  anti_snooping_default_is_minimal.

*Findings (aevor-config):*
- ☑ Clean config crate. **2 wired / 8 to-be-wired (Subjects 3 & 4).** No REMOVE, no duplicate of
  aevor-core (complementary: params vs runtime logic).
- **Gas thread fully resolved** (above): intrinsic (aevor-core, sweet-spot 480/5645 asserted) + execution
  (aevor-vm) priced by FeeConfig (aevor-config); aevor-vm's 21k GasEstimator is the orphan to reconcile.
- ⚠ **Reconcile SlashingConfig (aevor-config) vs GraduatedSlashingPolicy (aevor-consensus)** when wiring
  Subject 4 — the wired e2e slash uses the latter.
- **⚠ gate:** add aevor-config to gate 3.
- **Captured (§6):** Subject-3 e2e (config-load-and-validation, per-network defaults), Subject-4 e2e
  (staking/reward/slashing config applied), and the **total** sweet-spot e2e (intrinsic+execution through
  the node, ~485/24461). Index: the config schema feeds Part 5 (node ops) + Part 7 (tokenomics params).

**◐ `aevor-security` (59 tests, 12 modules) — WIRING AUDITED: a security defense/monitoring layer,
ENTIRELY off the node path (node has 0 `aevor_security` refs), with 1 REMOVE (slashing duplicate).**
lib.rs: "Multi-TEE Security Validation" — threat detection, attack mitigation, cross-platform
consistency, privacy-preserving intelligence (never builds user profiles). **Note:** the SecurityLevel
progression (Minimal→Full — the actual UX/scaling dimension, and the internal-infra "Security Level
Accelerator") is in **aevor-consensus::security_levels** (wired), NOT here; this crate is the defense layer.

*REMOVE (duplicate of a wired crate):*
- `slashing` (5) ⚠ **DUPLICATE of aevor-consensus::slashing** — aevor-security has a simple
  `PenaltyCalculator`(double_sign_pct)/`SlashingCoordinator`; aevor-consensus has the wired graduated,
  evidence-based `GraduatedSlashingPolicy`/`SeverityClassifier` (used by `corruption_detection` e2e).
  Tests: penalty_calculator_percentage_of_stake, penalty_zero_for_zero_stake, coordinator_records_and_counts,
  coordinator_zero_for_unknown_validator, slashing_decision_fields. → remove; **reconcile the THREE
  slashing things** (aevor-consensus GraduatedSlashingPolicy = canonical/wired; aevor-config SlashingConfig
  = params, to-be-wired Subject 4; this = delete).

*TO-BE-WIRED (a genuine, needed security defense/monitoring layer — NOT over-scoped for a production chain):*
- `threat_detection` (7) — anomaly_score_constants_ordered, anomaly_score_is_anomalous_at_and_above_warning,
  privacy_preserving_detector_threshold, threat_detector_add_and_count, infrastructure_threat_variants,
  threat_alert_stores_all_fields (+sig). Privacy-preserving anomaly/threat detection (no user profiling).
- `mitigation` (6) — automatic_mitigation_add_and_count, mitigation_strategy_ban_permanent,
  mitigation_strategy_throttle_rate, mitigation_result_success_and_failure, no_action_strategy (+target).
  Automatic attack response (ban/throttle).
- `byzantine` (7) — coordinated_attack_detector_short_window_threshold_3,
  coordinated_attack_detector_long_window_threshold_2, byzantine_analyzer_three_faults_is_coordinated,
  byzantine_analyzer_two_faults_not_coordinated, byzantine_pattern_stores_fields (+vid,fault). Coordinated
  byzantine-fault detection.
- `network_security` (9) — ddos_protection_rate_limited_above_threshold, sybil_resistance_passes_sufficient_stake,
  eclipse_prevention_protected_when_enough_peers, monitor_status_ddos_active_when_over_limit,
  monitor_status_no_ddos_under_limit, monitor_status_eclipse_risk_100_below_min_peers,
  monitor_status_eclipse_risk_zero_with_enough_peers, monitor_passes_sybil_check (+nano). **DDoS / Sybil /
  Eclipse defense** → wire into aevor-network. Real network-layer security.
- `tee_integrity` (4) — tee_integrity_monitor_consistent_measurements, tee_integrity_monitor_detects_inconsistency,
  tee_health_status_fields (+proof). TEE measurement-consistency monitoring → aevor-tee.
- `cross_platform` (7) — all_five_platforms_consistent_same_hash, divergence_detected_between_two_platforms,
  empty_and_single_platform_always_consistent, violation_reports_correct_platforms, audit_passes_when_no_failures,
  compliance_report_overall_not_compliant_when_any_audit_fails (+h). **Cross-platform (5-TEE) behavioural
  CONSISTENCY verification** — aligns with the multi-TEE determinism/correctness story (a security-correctness
  property); wire into aevor-tee + node.
- `audit` (6) — immutable_audit_trail_append_and_count, audit_query_filters_by_event_type,
  audit_query_no_filter_returns_up_to_limit, security_audit_log_delegates_to_trail, audit_privacy_levels_distinct
  (+entry). Immutable security audit trail.
- `auth` (5) — challenge_expires_after_10_rounds, authenticator_rejects_zero_signature,
  authenticator_accepts_nonzero_signature, tee_backed_identity_stores_all_five_platforms (+pub_key).
  Infrastructure/validator challenge-response auth + TEE-backed identity. (Overlaps aevor-client::auth's
  TeeBackedClientAuth by *name*, but that is client-side; this is validator/infra — distinct, verify at build.)
- `validation` (8) — validation_result_ok_all_passed, validation_result_failed_not_all_passed,
  pass_count_counts_passed_checks, infrastructure_policy_default_requires_tee_and_distribution,
  security_validator_passes_with_sufficient_validators, security_validator_fails_with_insufficient_validators
  (+ctx,rule). Infrastructure security policy (requires TEE + distribution).
- `metrics` (0), `lib` (0).

*Findings (aevor-security):*
- ◐ **Entire crate off the node path** (0 refs) — a security defense/monitoring layer awaiting wiring;
  **1 REMOVE** (`slashing` duplicate). The 11 defense modules are legitimate and needed for a production
  chain (threat/DDoS/sybil/eclipse/byzantine/TEE-integrity/cross-platform/audit) — not over-scoped.
- **Scaling/security alignment:** `cross_platform` (5-TEE consistency) + `tee_integrity` align with the
  multi-TEE correctness story (behavioural consistency across platforms — a security-correctness property
  complementing the e2e determinism); `network_security` is the network-layer defense.
- ⚠ **Reconcile the three slashing implementations** (canonical = aevor-consensus GraduatedSlashingPolicy).
- ⚠ **`auth` overlap** with aevor-client::auth — verify infra-vs-client boundary at wiring.
- **⚠ gate:** add aevor-security to gate 3.
- **Captured (§6):** wire the defense layer into node/aevor-network/aevor-tee; e2e-to-add — DDoS-rate-limit,
  sybil-resistance, eclipse-prevention, byzantine-coordinated-attack, TEE-integrity-inconsistency,
  cross-platform-consistency. Index: a **Security Operations** doc set (threat/mitigation/network-defense/
  TEE-integrity/audit) under Part 9 — likely missing; add it.

**◐ `aevor-ns` (50 tests, 11 modules) — WIRING AUDITED: full DNS + name-service infrastructure,
ENTIRELY off the node path (node has 0 `aevor_ns` refs) → TO-BE-WIRED; plus a DNS-SCOPE question.**
lib.rs: "Privacy-Aware Domain Resolution" — standard DNS (A/AAAA/MX/TXT/CNAME/NS/PTR/SRV) + DNSSEC + TEE
service discovery + privacy-preserving resolution + multi-network domains. This is the internal-infra
"Aevor-NS core". No REMOVE (nothing wired to duplicate); the open question is scope (below).

*All 50 tests 1×1 (every module TO-BE-WIRED):*
- `registry` (8) — register_new_domain_succeeds, register_duplicate_domain_fails, lookup_registered_domain,
  lookup_unregistered_returns_none, count_tracks_registrations, domain_record_hash_differs_for_different_names
  (+addr,req helpers). **The blockchain-relevant core: name → owner registry.** Should tie to the object
  model (a domain as an owned object).
- `resolver` (8) — resolver_config_default_upstream_and_dnssec, recursive_resolver_stores_config,
  recursive_resolver_resolves_real_domain, authoritative_resolver_add_zone_and_check,
  authoritative_resolver_empty_is_not_authoritative, caching_resolver_miss_returns_none,
  caching_resolver_insert_and_get, dns_resolver_first_resolve_caches_result. Recursive/authoritative/caching resolver.
- `cache` (9) — dns_cache_hit_rate_zero_when_empty, dns_cache_hit_rate_all_hits, dns_cache_hit_rate_half,
  cache_entry_not_expired_during_ttl, cache_entry_expired_after_ttl, response_cache_insert_and_get,
  response_cache_get_missing_returns_none_and_increments_misses, response_cache_get_expired_returns_none,
  response_cache_evict_expired_removes_stale_entries. DNS cache (TTL/eviction/hit-rate).
- `dnssec` (5) — dnssec_chain_key_commitment_nonzero_for_nonempty_key, dnssec_chain_key_commitment_zero_for_empty_chain,
  dnssec_signer_produces_rrsig, dnssec_verifier_accepts_valid_and_rejects_tampered, ds_record_stores_digest
  (+key). DNSSEC cryptographic verification.
- `protocol` (6) — query_message_is_not_response, nxdomain_response_mirrors_query_id_and_opcode,
  is_success_true_for_no_error_response, is_success_false_for_nxdomain, is_success_false_for_query,
  dns_rcode_variants_are_distinct. DNS wire protocol.
- `zones` (3) — authoritative_zone_origin, zone_delegate_stores_ns_records, soa_record_stores_all_timing_fields
  (+soa). DNS zones (SOA, delegation).
- `records` (3) — dns_record_type_from_variants, dns_record_set_filters_by_type, srv_record_stores_port_and_priority
  (+record). DNS record types.
- `tee_discovery` (2) — service_discovery_find_by_type, service_discovery_empty_result (+record). **TEE service
  discovery via DNS** — aligns with TEE-as-a-Service (finding TEE providers).
- `multi_network` (0 tests, HAS code) ⚠ — multi-network domain coordination; **untested** — flag.
- `privacy` (0 tests, HAS code) ⚠ — privacy-preserving resolution; **untested** — flag.
- `lib` (8) — top-level integration.

*Findings (aevor-ns):*
- ◐ **Entire crate TO-BE-WIRED** (node 0 refs). Wire the registry + resolver into node/aevor-api (name
  resolution RPC); tie the registry to the object model (domain = owned object).
- ⚠ **SCOPE question (build-phase decision):** AEVOR ships a **full DNS stack** (records, zones, recursive
  resolver, cache, DNSSEC, wire protocol) — much more than a blockchain name registry (ENS-style). lib.rs
  frames the DNS-compatibility as intentional (internet integration + TEE discovery), but it is a large
  surface. Decide: commit to the DNS-compatible naming layer, or trim to the blockchain registry +
  tee_discovery core. Do NOT assume — architecture call.
- ⚠ **`multi_network` and `privacy` modules have code but 0 tests** — add tests (or confirm/trim) at build.
- **Scaling/capability alignment:** `tee_discovery` (TEE-aaS provider discovery), `multi_network` (naming
  across networks), `privacy` (private resolution) align with the TEE-aaS / multi-network / privacy stories
  — naming/UX layer, not throughput-scaling.
- **⚠ gate:** add aevor-ns to gate 3.
- **Captured (§6):** wire registry/resolver/tee_discovery into node+aevor-api; e2e-to-add — register-and-
  resolve, dnssec-verify-and-reject-tampered, tee-service-discovery, multi-network-domain. Index: a
  **Naming/NS** doc set (registrar, resolution, DNSSEC, TEE discovery, privacy) — confirm/extend (Phase-1
  "NS registrar" exists in the suite; the full DNS-compat layer needs its own docs).

**◐ `aevor-governance` (50 tests, 11 modules) — WIRING AUDITED: complete infrastructure-governance
system, ENTIRELY off the node path (node 0 refs) → TO-BE-WIRED.** lib.rs: governs **infrastructure
parameters** (consensus thresholds, gas schedules, TEE-service allocation, network params, protocol
upgrades) — explicitly NOT organizational/business governance (that is the app-layer AevorTreasury/DAO
dApp, a distinct thing). Confidential by default. No REMOVE (nothing wired to duplicate).

*All 50 tests 1×1 (every module TO-BE-WIRED):*
- `proposals` (8) — active_proposal_is_active_not_final, pending_proposal_is_not_active_not_final,
  passed_proposal_is_final_not_active, all_terminal_statuses_are_final, executed_status_is_not_final_via_is_final,
  all_proposal_types_constructable, proposal_execution_records_success, proposal_lifecycle_history_is_ordered.
  Proposal lifecycle (the governance core).
- `voting` (8) — vote_choice_variants_distinct, vote_tally_yes_fraction_all_yes, vote_tally_yes_fraction_majority,
  vote_tally_passes_above_threshold, vote_tally_zero_total_does_not_pass, vote_stores_weight_and_choice,
  **private_vote_stores_commitment_and_proof, tally_proof_includes_zk_proof**. Voting + **confidential
  voting scaffolding** — ⚠ commitment/proof types are governance-local, **NOT wired to aevor-zk**. This is
  the confidential-voting tie-in: wire to the **two MPC modes** (native SecretShared tally object OR
  dApp-level `SecureAggregation`) per §4.
- `treasury` (6) — treasury_balance_total_is_sum, treasury_balance_can_fund_exact_amount,
  treasury_spend_new_stores_fields, treasury_manager_queue_spend_reserves_funds,
  treasury_manager_queue_spend_rejects_if_insufficient_funds, treasury_manager_multiple_queued_spends.
  Governance treasury (spend proposals) — index Part 8.08.
- `delegation` (6) — delegation_stores_and_retrieves, delegation_no_record_returns_none,
  delegation_chain_depth_and_final_delegate, delegation_chain_empty_final_delegate_is_none,
  revoke_delegation_stores_fields, **private_delegation_commitment**. Vote delegation (+ private delegation).
- `quorum` (4) — quorum_requirement_default_sensible, quorum_check_participation_pct,
  quorum_check_zero_total_returns_zero, quorum_check_meets_quorum_at_threshold.
- `parameters` (4) — parameter_stores_key_value_description, parameter_range_defines_governance_bounds,
  parameter_change_proposal_bundles_multiple_changes, parameter_simulation_records_projected_impact.
  **Governs the infrastructure params — ties directly to `aevor-config`** (a passed proposal should change
  aevor-config's FeeConfig/consensus/etc.). Capture this governance→config wiring.
- `records` (3) — decision_record_stores_fields, historical_governance_tracks_total,
  governance_record_stores_type_and_data.
- `timing` (0 tests, HAS code) ⚠ · `upgrades` (0 tests, HAS code) ⚠ · `validator_governance` (0 tests,
  HAS code) ⚠ — voting periods / protocol upgrades / validator-set governance; **untested** — add tests/confirm.
- `lib` (11) — top-level integration.

*Findings (aevor-governance):*
- ◐ **Entire crate TO-BE-WIRED** (node 0 refs). Wire proposals/voting/treasury/quorum into node + aevor-api
  (governance RPC + on-chain execution); **wire `parameters` changes to `aevor-config`** (governance is how
  infra params change).
- ⚠ **Confidential voting is scaffolded but unwired to aevor-zk** — wire to the two MPC modes (native
  SecretShared tally vs dApp-level SecureAggregation; note the AevorTreasury/DAO dApp uses both, per §4).
- ⚠ **3 untested modules** (timing/upgrades/validator_governance) — add tests at build.
- **Scaling/capability alignment:** governance is a coordination/UX layer (not throughput-scaling); the
  `parameters`→aevor-config link means governance can tune the *economic/consensus* params that DO drive
  scaling (gas schedule, consensus thresholds) — so it governs the scaling knobs.
- **Distinction:** this crate = **infrastructure** governance; the **AevorTreasury/DAO dApp** = app-layer
  organizational governance. Keep them separate in docs.
- **⚠ gate:** add aevor-governance to gate 3.
- **Captured (§6):** wire governance into node/aevor-api + parameters→aevor-config; wire confidential voting
  to MPC; e2e-to-add — propose-vote-execute, quorum-met/not-met, treasury-spend-reserve-and-reject,
  private-vote-via-mpc, parameter-change-applies-to-config, protocol-upgrade. Index Part 8 (8.07 voting,
  8.08 treasury) exists — extend with delegation, quorum, parameter-change, upgrades, confidential-voting-modes.

**◐ `aevor-bridge` (46 tests, 11 modules) — WIRING AUDITED: native TEE-secured cross-chain bridge,
ENTIRELY off the node path (node 0 refs) → TO-BE-WIRED; headline TEE/ZK claims are scaffolded but
unwired.** lib.rs: TEE-secured cross-chain ops (hardware-backed, "exceeds multi-sig/economic bridges")
with privacy preservation. This is the **native** side of the **native-bridge vs OpenAccord** choice.
No REMOVE (nothing wired to duplicate). ⚠ **The bridge does NOT import `aevor_tee` or `aevor_zk`** — its
`ZkCrossChainProof` and "TEE-secured" config are bridge-local scaffolding, not wired to the real engines.

*All 46 tests 1×1 (every module TO-BE-WIRED):*
- `bridge` (5) — bridge_starts_initializing, bridge_start_transitions_to_active,
  bridge_pause_transitions_to_paused, tee_secured_config, cross_chain_message_nonce_is_replay_protection.
  Bridge lifecycle + replay protection.
- `assets` (4) — asset_standards_distinct, asset_lock_stores_amount_and_hash,
  wrapped_asset_stores_original_and_wrapper, asset_burn_requires_proof. Lock/mint/burn/wrap asset bridging.
- `relayer` (4) — relayer_set_tracks_active_count, relayer_consensus_threshold,
  relay_message_cross_chain_routing, relay_confirmation_tracks_confirmers. Relayer network + consensus.
- `verification` (5) — verify_state_accepts_nonempty_proof, verify_state_rejects_empty_proof,
  verify_finality_rejects_empty_signatures, merkle_verification_stores_validity, zk_cross_chain_proof_stores_inputs.
  Cross-chain state/proof/finality verification — **`ZkCrossChainProof` here, unwired to aevor-zk**.
- `evm` (3) — evm_bridge_stores_config, evm_event_has_topics, ethereum_state_proof_has_storage_proof.
  **EVM/Ethereum** support (storage proofs).
- `utxo` (3) — utxo_bridge_stores_network_and_confirmations, utxo_state_proof_has_merkle_path,
  bitcoin_spv_has_header_and_proof. **UTXO/Bitcoin** support (SPV header + proof).
- `move_chain` (1) — move_chain_bridge_stores_config. **Move/Sui-Aptos** support.
- `message_queue` (4) — queue_enqueue_dequeue_fifo, queue_is_empty_initially, queue_is_not_empty_after_enqueue,
  deduplication_tracks_seen_ids. Cross-chain message ordering + dedup.
- `metrics` (4) — bridge_metrics_default_zero, success_rate_all_success, success_rate_empty_is_one,
  success_rate_partial. Bridge metrics.
- `privacy` (2) — cross_chain_privacy_proof_stores_bytes, empty_proof_is_representable. Cross-chain privacy.
- `lib` (11) — top-level integration.

*Native bridge vs OpenAccord — TWO complementary interop paths (pros/cons, keep BOTH):*
**Native bridge (`aevor-bridge`)** — + TEE-secured (hardware-backed, stronger than multi-sig/economic),
direct canonical asset lock/mint/burn/wrap, native per-chain verification (EVM storage proofs, Bitcoin SPV,
Move), privacy-preserving; − AEVOR maintains per-chain light-client/SPV/proof verification (large surface),
each new chain = new integration, must run a relayer network. **OpenAccord (external intent protocol, Part
11.10)** — + intent/outcome-based (declare outcome, solvers fulfill), chain-agnostic (no per-chain
light-client for AEVOR to maintain), composable with external solver networks, absorbs SuiRamp/SuiTrust
(ramps); − relies on solver/relayer economics (not pure TEE hardware security), outcome-based (less direct
control), external dependency. *Split:* **native** for canonical asset bridging (wrapped BTC/ETH),
TEE-secured high-value transfers, directly-supported chains; **OpenAccord** for intent-based cross-chain
actions, unsupported chains, solver-fulfilled outcomes, fiat ramps.

*Findings (aevor-bridge):*
- ◐ **Entire crate TO-BE-WIRED** (node 0 refs). Wire the bridge into node + aevor-api (bridge RPC + on-chain
  lock/mint records).
- ⚠ **Headline claims scaffolded but unwired:** TEE-secured ops → **wire to aevor-tee**; `ZkCrossChainProof`
  → **wire to aevor-zk**. These are the security guarantees that make the native bridge "exceed multi-sig" —
  they must be real. (Whitepaper/lib-doc-vs-implementation gap, like Execution DAG / confidential amounts.)
- ⚠ **Chain-scope decision (build phase):** three external chain families (EVM, Bitcoin/UTXO, Move) is a large
  verification surface — commit to the mainnet chain set or stage them. Do NOT assume. **⚠ Solana is NOT
  actually supported** — it appears only as a config *string* in a test (`bridge/mod.rs:60`); there is no
  Sealevel/account-proof/ed25519 Solana adapter like evm/utxo/move_chain. Add a **Solana adapter** + decide
  on other major chains (Cosmos/IBC, Polkadot, NEAR, TON, Cardano). Captured §6.4(n).
- **Scaling/capability alignment:** interoperability layer (not throughput-scaling); TEE-secured verification +
  ZK cross-chain proofs align with the TEE/ZK stories once wired. Distinguish from the **Cross-Chain TEE
  Access Layer** (accessing TEE *services* across chains — the cross-chain TEE engine framework, flagged ❓
  earlier) which is separate from this asset bridge.
- **⚠ gate:** add aevor-bridge to gate 3.
- **Captured (§6):** wire bridge→node/aevor-api + TEE + ZK; e2e-to-add — lock-and-mint-wrapped, burn-and-unlock,
  cross-chain-state-verify (EVM/Bitcoin/Move), relayer-consensus, ZK-cross-chain-proof, TEE-secured-transfer.
  Index: native-bridge doc set (asset bridging, chain support, TEE/ZK verification, relayer) + the
  native-vs-OpenAccord selection criteria; Part 11.10 (OpenAccord) exists.

**◐ `aevor-move` (42 tests, 11 modules) — WIRING AUDITED: the real Move language integration,
ENTIRELY off the node path (node + ComposedExecutor 0 refs) → TO-BE-WIRED. RAISES A MAJOR
BYTECODE-ALIGNMENT question.** lib.rs: "Move Language TEE Integration" — extends Move with TEE service
access, object-level privacy, mixed-privacy execution, cross-platform attestation; pipeline
`Source → Parse → Type Check → Borrow Check → Privacy Check → Bytecode`.

*⚠⚠ BYTECODE ALIGNMENT — Move does NOT align with the wired native bytecode.* Three disconnected
Move-related things exist:
1. **aevor-vm native `BytecodeCodec`** (18 instrs Ld/Add/Div/Call/Ret/Jmp/TeeEnter/TeeAttest…) — the
   **WIRED** execution the e2e runs (via ComposedExecutor → `AevorVm::execute` → Interpreter). It is a
   **custom stack machine, NOT Move**.
2. **aevor-move compiler** → `VerifiedModule { bytecode: Vec<u8> }` — **opaque bytecode, NOT aevor-vm's
   format** (aevor-move depends only on aevor-core, **not aevor-vm**; its runtime test uses a `0xDE 0xAD`
   placeholder). Entirely **unwired**.
3. **aevor-vm::move_runtime** — the orphaned **duplicate** stub (flagged in the aevor-vm review, REMOVE).
   So the "Move-First Architecture" claim (aevor-vm lib.rs, whitepaper) is **NOT reflected in the wired
   execution** — the node runs a custom bytecode, and the real Move pipeline (aevor-move) is disconnected.

*All 42 tests 1×1 (every module TO-BE-WIRED):*
- `compiler` (6) — parse_preserves_module_name, type_check_preserves_parsed_module,
  verify_reflects_privacy_option, full_pipeline_succeeds, compile_options_default_is_enabled (+unit).
  Move frontend: parse → type-check → verify → `VerifiedModule{bytecode}`. **Compiler output = opaque
  Vec<u8>, target_version 1 — NOT aevor-vm bytecode.**
- `verifier` (3) — verifier_accepts_nonempty_bytecode, verifier_rejects_empty_bytecode,
  security_analysis_no_issues_is_passed. Move bytecode verifier (+ privacy consistency).
- `runtime` (6) — module_loader_stores_and_retrieves, module_loader_count_tracks_entries,
  module_loader_returns_none_for_missing, function_dispatch_formats_correctly,
  function_dispatch_handles_empty_strings, runtime_adapter_loader_accessible. Move runtime (loads opaque bytecode).
- `types` (3) — privacy_type_stores_level, tee_type_optional_platform, aevor_move_type_standard_variant.
- `stdlib` (4) — stdlib_has_five_core_modules, stdlib_includes_privacy_module, stdlib_includes_tee_module,
  stdlib_includes_consensus_module. Move stdlib (privacy/TEE/consensus core modules).
- `registry` (6) — module_version_display, module_registry_register_and_lookup,
  module_registry_lookup_missing_returns_none, module_registry_count, upgrade_policy_variants (+entry).
  Module registry + **upgrade policy** (ties to program deployment, Subject 6).
- `tee_extensions` (2) — tee_context_stores_platform_and_nonce, tee_attestation_stores_platform_and_hash.
  **Move-level TEE access** (the `tee::execute_confidential` extension).
- `privacy_extensions` (3) — privacy_annotation_stores_level_and_field, privacy_annotation_public_field,
  privacy_levels_are_ordered. **Move-level object privacy annotations** (ties to the privacy levels — and
  the coming 5th SecretShared level).
- `cross_chain` (2) — cross_chain_module_stores_name_and_target, cross_chain_module_different_chains.
- `attributes` (3) — attribute_parser_finds_privacy_attribute, attribute_parser_returns_none_for_no_match,
  mixed_privacy_attribute_stores_levels.
- `lib` (6) — top-level.

*Findings (aevor-move):*
- ◐ **Entire crate TO-BE-WIRED** (node + ComposedExecutor 0 refs). It is the real Move layer.
- ⚠⚠ **BYTECODE-ALIGNMENT DECISION (build phase, architectural — the user flagged this):** unify the
  execution/bytecode story. Options: **(A) make aevor-move's compiler target aevor-vm's native
  `BytecodeCodec`/instruction set** → Move source compiles to aevor-vm bytecode → runs on the WIRED
  interpreter (one engine, Move as the frontend — this is the clean "Move-first" reading, and requires
  aevor-move to depend on aevor-vm + emit its 18-instr codec, possibly extending it for Move semantics);
  or **(B)** aevor-move ships its own real Move VM (two execution engines). **Plus: remove
  aevor-vm::move_runtime** (the duplicate). Decide deliberately — this determines what "Move-first" means
  and whether the e2e's custom-bytecode programs are the low-level target for Move. Do NOT assume.
- ⚠ **Whitepaper/lib-doc gap:** "Move-First Architecture" is claimed but the wired execution is a custom
  bytecode with Move disconnected — reconcile in the WHITEPAPER audit (align Move to the wired engine, or
  restate).
- **Scaling/capability alignment:** Move's `privacy_extensions` (object privacy annotations) + `tee_extensions`
  align with the privacy/TEE stories and the coming **5th `SecretShared`** level (Move must express it);
  `registry` upgrade_policy aligns with program deployment (Subject 6). Not throughput-scaling itself, but
  Move is the language surface over the wired engine.
- **⚠ gate:** add aevor-move to gate 3.
- **Captured (§6):** the bytecode-alignment decision (§6.4m); wire the chosen Move pipeline into
  ComposedExecutor/node; e2e-to-add — compile-move-and-execute-on-vm, move-privacy-annotation-enforced,
  move-tee-extension, module-upgrade-policy. Index: Part 3 (Move programming) + Part 10.11 (VM/execution)
  must document the Move→bytecode→interpreter path and how Move expresses the 5 privacy levels.

**☑ `aevor-faucet` (37 tests, 10 modules incl. `main.rs`) — WIRING AUDITED: a STANDALONE
testnet/devnet faucet SERVICE (binary), correctly mainnet-gated. "node 0 refs" is EXPECTED here (it is
its own binary, not a node library) — NOT an unwired-gap like the other infra crates.** lib.rs:
decentralized testnet/devnet token distribution via validator-coordinated rate limiting + PoW, **no
identity verification** (privacy-preserving; avoids centralized rate-limit servers / OAuth). Has
`main.rs` (the faucet server) + an HTTP API; connects to a node over HTTP (`node_endpoint`). Its wiring =
the node's HTTP submission interface (**Subject 2 / aevor-api / NodeServer**). No REMOVE, no duplicate.

*All 37 tests 1×1:*
- `faucet` (4) — faucet_rejects_mainnet, faucet_accepts_testnet, faucet_accepts_devnet,
  faucet_status_stores_fields. **Core + correct mainnet-gating** (`FaucetError::NetworkNotSupported` on
  "mainnet") — matches aevor-config `deployment_mode_enables_faucet_only_for_test_and_dev`. ✓ testnet/devnet-only.
- `pow` (5) — verifier_rejects_wrong_challenge_hash, verifier_accepts_solution_with_enough_leading_zeros,
  verifier_rejects_insufficient_leading_zeros, generator_produces_challenge_with_configured_difficulty,
  verify_solution_returns_error_for_bad_solution. **PoW Sybil resistance** (leading-zeros difficulty) —
  privacy-preserving alternative to identity.
- `rate_limiting` (7) — rate_limit_state_empty_on_new, rate_limit_state_get_finds_record,
  **validator_rate_consensus_quorum**, check_rate_limit_passes_under_threshold, check_rate_limit_fails_over_threshold,
  check_rate_limit_passes_for_unknown_address, rate_limit_result_denied_carries_retry_time. **Validator-
  consensus rate limiting** (decentralized, no central server) — aligns with the decentralized design.
- `cooldown` (7) — entry_not_expired_during_cooldown, entry_expired_after_duration, remaining_seconds_before_expiry,
  remaining_seconds_after_expiry_is_zero, tracker_allows_address_not_in_cooldown, tracker_blocks_address_in_cooldown,
  tracker_allows_after_expiry. Per-address cooldown.
- `http` (3) — faucet_server_stores_listen_addr, faucet_server_config_cors_enabled, faucet_response_success_fields.
  The faucet's HTTP server (CORS, responses).
- `records` (4) — distribution_history_total_distributed, address_record_tracks_requests, record_query_optional_address,
  record_verification_valid_flag. Distribution history/records.
- `main` (4) — binary entry-point tests.
- `metrics` (0 tests, HAS code) ⚠ · `validator_coordination` (0 tests, HAS code) ⚠ — faucet metrics /
  validator-coordinated distribution; **untested** — add tests/confirm.
- `lib` (3) — top-level.

*Findings (aevor-faucet):*
- ☑ Clean standalone service. **Correctly mainnet-gated** (testnet/devnet only) — directly relevant to the
  **testnet/devnet-first launch**. It is a binary, so "node 0 refs" is correct (distinct from the unwired
  infra crates).
- **Wiring = Subject 2:** the faucet binary needs the node's HTTP submission API (aevor-api/NodeServer) to
  actually fund addresses — so it comes online when Subject 2 exposes HTTP submission. Capture: faucet↔node HTTP.
- ⚠ **2 untested modules** (metrics, validator_coordination) — add tests at build.
- **Scaling/capability alignment:** not a throughput mechanism; validator-consensus rate limiting aligns with
  the decentralized (no-central-server) design. **Priority for testnet/devnet** (the near-term milestone).
- **⚠ gate:** add aevor-faucet to gate 3 (and note it has a binary + main.rs).
- **Captured (§6):** faucet↔node-HTTP wiring (with Subject 2); e2e-to-add — faucet-dispenses-on-testnet,
  faucet-rejects-mainnet, pow-challenge-verify, cooldown-blocks-repeat, rate-limit-over-threshold (faucet+node
  integration). Index: a **Faucet / testnet-tooling** doc (running the faucet, PoW, rate limits, gating) under
  Part 5 (node ops) / testnet guide — likely needed for the testnet launch.

**◐ `aevor-metrics` (34 tests, 12 modules) — WIRING AUDITED: privacy-preserving monitoring, ENTIRELY
off the node path (node 0 refs) → TO-BE-WIRED; strongest scaling-observability alignment; 6 untested
modules.** lib.rs: monitors infrastructure health, throughput, latency, validator/TEE/consensus/network
performance, anomalies — but **never** user tx patterns / contract invocation / behavioral profiles
(no financial surveillance). Uses **differential privacy** so aggregates don't leak individuals. No REMOVE
(⚠ `anomaly` overlaps aevor-security threat_detection — infra-metric-based here vs security-event-based
there; verify boundary at wiring, like the auth overlap).

*All 34 tests 1×1:*
- `aggregation` (8) — histogram_mean_with_values, histogram_mean_empty_is_zero, counter_increment_and_add,
  gauge_set_and_get, moving_average_tracks_correct_average, percentiles_empty_are_zero, percentiles_single_value,
  percentiles_ordered_values. Metric aggregation primitives (histogram/counter/gauge/percentiles).
- `differential_privacy` (8) ⚠ **REMOVE — OVER-ENGINEERING** — dp_config_consensus_defaults_moderate_epsilon,
  dp_config_validator_defaults_stronger_privacy, laplace_mechanism_scale_is_sensitivity_over_epsilon,
  laplace_mechanism_scale_with_epsilon_1_equals_sensitivity, laplace_noise_is_deterministic_for_a_seed,
  laplace_noise_actually_perturbs_and_varies_by_seed, laplace_noise_is_approximately_zero_mean,
  laplace_mechanism_consumes_epsilon_from_config. Applies Laplace noise to *validator/consensus* metrics to
  "prevent individual validator behavior inference" — but **metrics never touch user data** (grep for object
  content/PrivacyLevel/decrypt = empty), **user privacy is already enforced at the OBJECT level upstream**
  (private objects arrive encrypted; metrics only see observable aggregates), and validator performance
  (blocks/attestations/liveness) is largely **on-chain observable anyway**. So DP here protects a non-problem
  while **harming operability** (noisy operational metrics are worse for operators). The metrics privacy
  guarantee is a **collection-scope design constraint** ("only collect infrastructure aggregates, never user
  tx/object content" — already true), NOT a noise mechanism. → **delete**.
- `collector` (4) — collector_config_default_sensible, metrics_collector_record_new_series,
  metrics_collector_appends_to_existing_series, metrics_collector_multiple_series. Metrics collector.
- `anomaly` (3) — anomaly_detector_triggers_above_warn, anomaly_detector_no_trigger_below_warn,
  threat_indicator_stores_confidence. Infrastructure anomaly/threat detection (⚠ overlaps aevor-security).
- `validators` (2) — validator_metrics_scores_stored, validator_summary_active_count. Validator metrics.
- `performance` (0 tests, HAS code) ⚠ — **TPS, latency distribution, parallelism factor, gas throughput** —
  **the observability for the e2e-established scaling** (measures per-lane tx/s, parallelism, gas throughput);
  **untested**.
- `consensus` (0 tests, HAS code) ⚠ — round timing, security-level distribution, finality latency; untested.
- `network` (0 tests, HAS code) ⚠ — topology quality, propagation latency, bandwidth; untested.
- `tee` (0 tests, HAS code) ⚠ — attestation latency, execution overhead, platform utilization; untested.
- `privacy` (0 tests, HAS code) ⚠ **REMOVE — duplicate** (`DifferentialPrivacyConfig` = epsilon/sensitivity,
  overlaps `differential_privacy`) + same over-engineering as above. · `reporting` (0 tests, HAS code) ⚠ — untested.
- `lib` (9) — top-level.

*Findings (aevor-metrics):*
- ◐ **Entire crate TO-BE-WIRED** (node 0 refs). Wire the collector into the node (collect from the running
  node) + aevor-api (metrics endpoint) + monitoring.
- ⚠ **6 of 12 modules untested** (performance/consensus/network/tee/privacy/reporting have code, 0 tests) —
  the biggest untested gap; add tests at build.
- ✅ **Strongest scaling-observability alignment:** the `performance` module measures exactly the scaling the
  e2e establishes (TPS, parallelism factor, gas throughput) — when wired it is the observability for the
  throughput/parallelism story, and should **correlate with the benchmarks** (bench_* measure the same things).
  `consensus` metrics measure finality latency / security-level distribution.
- ⚠ **OVER-ENGINEERING — remove `differential_privacy` + `privacy` (DP) modules.** User privacy is enforced at
  the **object level** (upstream); metrics **never see private object content** (confirmed: 0 references), so
  they cannot leak it — they work *around* object privacy (only observe public/aggregate data), they don't
  bypass or re-enforce it. Applying Laplace noise to validator/consensus metrics protects a non-problem and
  harms operability. The real metrics-privacy guarantee is a **collection-scope design constraint** (never
  collect user tx/object content — already the case), not a DP mechanism. This is the "clean, not
  over-engineered" pass. (My earlier "differential privacy is a real capability" was wrong.)
- ⚠ **`anomaly` overlaps aevor-security threat_detection** — clarify boundary (infra-metric vs security-event) at wiring.
- ⚠ **6 of 12 modules untested** (performance/consensus/network/tee/privacy/reporting) — add tests for the KEPT
  ones (performance/consensus/network/tee); privacy/reporting: privacy→delete, reporting→test or fold.
- **⚠ gate:** add aevor-metrics to gate 3.
- **Captured (§6):** wire collector→node + aevor-api metrics endpoint; e2e-to-add — metrics-collected-from-node,
  differential-privacy-noise-applied, performance-tps-measured-correlates-with-bench, anomaly-detected. Index:
  a **Metrics / Observability** doc (Part 5) incl. the differential-privacy model and the no-user-surveillance boundary.

**◐ `aevor-api` (31 tests, 13 modules incl. `main.rs`) — WIRING AUDITED: the HTTP/RPC surface SHELL,
NOT wired to the node engine. This precisely locates the Subject-2 gap.** lib.rs: "Infrastructure
Primitive Access" — REST/GraphQL/gRPC/WebSocket access to AEVOR primitives (not SDKs/IDE). **⚠ Depends
ONLY on `aevor-core`** (types) — **NOT on aevor-client, node, NodeServer, or EngineConnection**; grep for
engine/submit/NodeServer/Client in src = **empty**. So all the server scaffolding exists but **nothing
actually submits/queries** — it is the interface surface awaiting the wire to the node. Also a standalone
binary (`main.rs`), like the faucet. No REMOVE (⚠ `privacy_responses` — verify vs node-level privacy, below).

*The full Subject-2 chain (now fully mapped across the review):* **aevor-api** (REST/GraphQL/gRPC/WS surface —
this crate, NOT wired) → **aevor-client** (`Client`/`NodeConnection` — wired + e2e-tested via
EngineConnection/TcpNodeConnection) → **node** (`NodeServer`/engine — real, e2e-tested). aevor-client↔node is
DONE; **aevor-api↔aevor-client/node is the missing link** = Subject 2.

*All 31 tests 1×1:*
- `rest` (2) — rest_server_listen_addr, json_response_stores_data_and_flag (+rest_config). REST server shell.
- `websocket` (3) — ws_server_listen_addr, ws_server_max_subscriptions_per_connection,
  subscription_filter_stores_event_types (+ws_config). **WebSocket real-time** (ties to aevor-client `subscription`).
- `grpc` (1) — grpc_server_listen_addr. gRPC server shell.
- `middleware` (6) — builder_default_has_no_rate_limiter_no_cors, builder_with_cors_enabled,
  builder_with_cors_disabled, builder_with_rate_limiter_sets_it, builder_request_logging_is_passthrough,
  middleware_stack_builder_method (+policy). Middleware stack (CORS/rate-limit/logging).
- `rate_limiting` (6) — default_limits_authenticated_higher_than_unauthenticated, rate_limiter_allows_request,
  rate_limiter_unauthenticated_path, fair_rate_limiter_delegates_to_inner, rate_limit_stores_rpm_and_burst,
  custom_policy_can_set_unlimited_authenticated (+default_policy). API rate limiting (auth vs unauth).
- `network_routing` (3) — new_stores_network_and_backend, new_mainnet, clone_is_independent. **Multi-network
  API routing** (ties to aevor-client `multi_network`).
- `types` (4) — api_transaction_stores_fields, api_block_stores_height_and_count, api_error_stores_code_and_message,
  pagination_stores_all_fields. API DTOs.
- `main` (4) — the API server binary.
- `auth` (0 tests, HAS code) ⚠ — API auth (ties to aevor-client `auth`/`signing`); untested.
- `graphql` (0 tests, HAS code) ⚠ — GraphQL server; untested.
- `versioning` (0 tests, HAS code) ⚠ — API versioning; untested.
- `privacy_responses` (0 tests, HAS code) ⚠ — privacy-aware API responses. **UNLIKE metrics DP, this is the
  CORRECT place for a privacy check** (the query boundary: the API must not return private/Confidential object
  content to unauthorized callers). **But verify it doesn't DUPLICATE node-level privacy** (the node/object
  layer should already gate what it returns by privacy level + authorization) — if the node already enforces
  it, privacy_responses is a thin pass-through, not a re-enforcement. Untested; confirm the boundary at wiring.
- `lib` (2) — top-level.

*Findings (aevor-api):*
- ◐ **The API surface shell exists but is NOT wired to the node** (depends only on aevor-core). **This is
  Subject 2**: wire aevor-api → aevor-client `Client` (over TcpNodeConnection) → node, so REST/GraphQL/gRPC/WS
  endpoints actually submit transactions + query state. Standalone binary (main.rs) = the RPC/API server.
- ⚠ **4 untested modules** (auth/graphql/versioning/privacy_responses) — add tests at build.
- ⚠ **`privacy_responses`** — correct concern (query boundary) but **verify vs node-level privacy** (don't
  double-enforce); contrast with metrics DP (which was wrong because metrics don't serve user data).
- **Scaling/capability alignment:** interface layer (not throughput-scaling); `rate_limiting` +
  `network_routing` (multi-network) align with operational/multi-network stories; `websocket` aligns with the
  real-time subscription primitives. It is the surface over the wired engine.
- **⚠ gate:** add aevor-api to gate 3 (has a binary + main.rs).
- **Captured (§6):** **Subject 2 = wire aevor-api → aevor-client → node** (this is the headline interface
  work); e2e-to-add — api-submit-transaction, api-query-object, api-websocket-subscribe, api-rate-limit,
  api-auth, api-multi-network-routing, api-privacy-response-respects-object-level. Index: this crate IS the
  Part 4 (RPC/API) doc set (REST/GraphQL/gRPC/WS, auth, rate limits, versioning, privacy-aware responses),
  co-created with the Subject-2 wiring.

---
#### GATED crates (11) — the wired core that runs the e2e. Review flips: confirm wiring, find orphaned/dup, scaling.

**◐ `aevor-core` (184 tests, 19 modules) — WIRING AUDITED: the FOUNDATION, heavily wired (22 crates depend
on it; `primitives` used in ~152 files), with 3 orphan/duplicate modules + a "many parallel/conflict
representations" theme.** lib.rs: "Revolutionary Blockchain Foundation" — the complete type system +
mathematical primitives every crate composes.

*WIRED foundation modules (confirmed used across the workspace; the primitives the e2e scaling is built on):*
- `primitives` (13) — hash256_zero_is_all_zeros, hash256_roundtrip_hex, address_from_hex_and_display,
  amount_display_whole_aevor, amount_display_fractional_aevor, amount_checked_add_overflow_returns_none,
  amount_checked_sub_underflow_returns_none, gas_price_total_fee, block_height_increments,
  public_key_to_address_is_deterministic, chain_id_mainnet, nonce_increments, validator_index_ordering.
  **Hash256/Address/Amount/GasPrice/Nonce — used in ~152 files.** The bedrock. ✅
- `privacy` (47 — the biggest) — privacy_level_ordering, privacy_level_tee_requirements, privacy_level_anti_snooping,
  privacy_level_max, privacy_level_at_least, privacy_level_gas_multiplier_increases, access_policy_public_allows_all,
  access_policy_explicit_allows_listed_denies_others, privacy_policy_public_default_open_access,
  privacy_policy_private_restricts_access_and_requires_tee, privacy_policy_confidential_anti_snooping_required,
  selective_disclosure_disabled_by_default, mixed_privacy_effective_level_is_max_of_all_objects,
  mixed_privacy_all_same_level_not_isolated, mixed_privacy_empty_objects_defaults_to_public,
  cross_privacy_coordination_zk_mode, cross_privacy_coordination_secure_channel_mode,
  privacy_boundary_allows_crossing_when_modes_present, privacy_boundary_no_crossing_when_no_modes,
  privacy_proof_tee_attestation_type, privacy_proof_composite_combines_techniques, tee_requirement_multi_tee_min_instances,
  + AccessPolicy/ConditionalDisclosure (is_authorized, authorized/unauthorized), ProgressiveDisclosure
  (advance_if_ready, current_level, starts_at_most_private_stage, advances_at_consensus_sequence,
  does_not_advance_past_last_stage), SelectiveDisclosure (current_disclosed_fields, resolve),
  MetadataProtection (has_timing_protection, has_cover_traffic, standard/maximum/basic/none),
  PrivacyInheritance (max_of_components, explicit_ignores_components, from_context, empty_defaults_public),
  CrossNetworkPrivacy (default_allows_up_to_protected, confidential_blocked_at_protected_boundary).
  **THE privacy foundation** — the 4 `PrivacyLevel`s (the **5th `SecretShared` to add here**), and the REAL
  `MixedPrivacy` (aevor-vm's is the orphaned dup). Rich features (Progressive/Conditional disclosure,
  CrossNetwork, MetadataProtection) — confirm which are wired vs defined-for-future at build. ✅ wired (subnet policy).
- `economics` (28) — base_fee_rises_under_congestion_and_falls_when_idle, base_fee_never_drops_below_the_floor,
  intrinsic_gas_prices_post_quantum_bloat_higher, market_policy_advances_with_congestion, balance_debit_success,
  balance_debit_insufficient_returns_none, balance_credit_overflow_returns_none, balance_nonce_increments_on_debit,
  balance_can_afford_boundary, fee_free_has_zero_max_fee, fee_new_computes_max_fee, fee_policy_free_estimates_zero,
  fee_policy_market_based_scales_with_gas, fee_policy_fixed_scales_with_gas, stake_active_on_creation,
  stake_begins_inactive_when_unstaking, stake_not_withdrawable_before_unlock, stake_weight_derived_from_amount,
  validator_reward_compute_total, validator_reward_tee_service_component_present, delegation_capability_composite_weighted_correctly,
  delegation_capability_low_scores_produce_low_composite, delegation_capability_meets_threshold,
  cross_subnet_economics_new_defaults_asset_transfer_enabled, cross_subnet_public_to_permissioned_detection,
  cross_subnet_both_free_not_public_to_permissioned (+nano,gas). **The economics foundation — `intrinsic_gas`
  (the sweet-spot source, 480/5645 asserted here), Balance/Fee/FeePolicy, base_fee congestion, Stake,
  ValidatorReward (TEE-service component).** ✅ wired (node engine). Confirms the gas thread.
- `consensus` (13) — security_level_thresholds_are_ordered, security_level_bft_threshold, consensus_timestamp_genesis_is_zero,
  consensus_timestamp_precedes, logical_sequence_independence, validation_result_constructors, security_level_display,
  security_level_satisfies_itself, security_level_higher_satisfies_lower, security_level_lower_does_not_satisfy_higher,
  confirmation_estimates_are_ordered_not_ceilings, participation_fractions_span_correct_bft_boundary,
  security_level_names_are_nonempty_and_unique. **`SecurityLevel` (Minimal→Full progression) foundation is HERE**
  (aevor-consensus builds on it). ✅ wired (41 files).
- `tee` (6) — all_platforms_support_remote_attestation, keystone_is_only_open_hardware, sgx_memory_limit_is_256_mib,
  enclave_identity_same_code_and_signer, attestation_report_nonce_check, anti_snooping_level_ordering. TEE primitives
  (5 platforms). ✅ wired (40 files).
- `state` (6) — state_version_genesis_is_zero, state_version_advances, world_state_genesis_is_empty,
  uncorrupted_frontier_single_block_is_canonical, uncorrupted_frontier_multiple_blocks_not_canonical,
  state_transition_noop_detection. **`UncorruptedFrontier` (the PoU concept)** + WorldState/StateVersion. ✅ wired.
- `storage` (7) — storage_key_from_hash_is_deterministic, storage_key_domain_separation_produces_different_keys,
  merkle_root_empty_is_zero, merkle_proof_empty_siblings_fails_verification, versioned_state_genesis_version_is_zero,
  versioned_state_advance_increments_version, storage_commitment_unchanged_when_roots_equal. Merkle/StorageKey/
  VersionedState. ✅ wired (24 files).
- `transaction` (5) — transaction_status_finality_progression, transaction_status_pending_checks,
  transaction_status_security_level, transaction_type_contract_modification, signed_transaction_is_not_multi_sig_by_default.
  The Transaction type. ✅ wired (12 files, the e2e tx).
- `block` (5) — block_status_finalized_detection, block_status_in_progress, **micro_dag_entry_root_detection,
  micro_dag_conflict_detection**, block_header_genesis_detection. Block + the block's micro-DAG entry. ✅ wired (6 files).
- `network` (21) — GeographicRegion, NetworkProtocol (ports, grpc_default_port_matches_api_constant), NodeId,
  and **Subnet types** (permissionless/permissioned/isolated/selective/hybrid connectivity; criteria
  application-defined-not-interpreted). ✅ wired (9 files — subnet policy).
- `crypto` (7) — groth16_has_smallest_proof_size, stark_is_post_quantum, groth16_requires_trusted_setup,
  crypto_proof_zk_detection, cross_platform_consistency_with_matching_measurements, security_claims_minimum_production,
  aggregate_signature_signer_count. Crypto/proof primitives + AggregateSignature. ✅ wired (14 files).
- `execution` (7) — access_tracker_read_deduplication, access_tracker_delete_removes_from_writes,
  execution_result_success_fields, execution_result_failure_fields, parallel_plan_single_lane_not_parallel,
  state_change_creation_detection, execution_lane_sequential_is_zero. AccessTracker/ExecutionResult/**ParallelPlan/
  ExecutionLane**. ✅ wired (11 files) — parallel-execution primitives.
- `protocol` (6) — protocol_version_ordering/compatibility/display, network_epoch_current_has_no_end,
  consensus_round_bft_check, checkpoint_full_security_check. ✅ (2 files). `coordination` (6) — dependency_graph_empty_is_fully_independent,
  parallel_coordination_all_lanes_complete, parallel_coordination_conflict_marks_dirty, sync_point_blocks/does_not_block,
  coordination_context_participant_count. Parallel coordination primitives. (2 files).

*⚠ "DEFINED-BUT-UNADOPTED" modules (0 external uses) — COMPARED feature-by-feature: these are the richer
abstraction/SUPERSET → ADOPT, not delete (corrects the initial "orphan to remove" read):*
- `error` (6) — error_from_consensus_wraps_correctly, byzantine_behavior_is_security_violation,
  tee_integrity_violation_is_security_violation, connection_failure_is_transient,
  internal_error_is_not_transient_and_not_security, insufficient_balance_error_displays_values. A **domain-
  structured `AevorError` taxonomy** (Consensus/Crypto/Execution/Network/Privacy/Storage/Tee/Validation/Economic)
  **+ `is_transient()` (retry classification) + `is_security_violation()`** — capabilities per-crate thiserror
  errors LACK. → **adopt workspace-wide** (gains the classification); it is the superset, not dead code.
- `traits` (7) — read_set, write_set, independent_op_has_no_conflicts, write_write_conflict_detected,
  write_read_conflict_detected, read_read_no_conflict, complexity_class_ordering. NOT a conflict duplicate —
  the **14-trait abstract interface layer** (Verifiable/TeeCompatible/BlockchainObject/Parallelizable/
  PrivacyAware/Committable/Executable/Metered/Serializable/StateAccessible/NetworkPropagatable/
  CrossPlatformConsistent/MathematicallyVerifiable) that concrete impls don't yet implement. → **adopt** (impls
  implement them, incl. aevor-dag ReadWriteSet ⇒ Parallelizable) for polymorphism; no runtime capability lost.
- `validator` (8) — full_role_participates_and_provides_tee, consensus_role_does_not_provide_tee, jailed_cannot_vote,
  active_can_vote, tombstoned_is_permanent, validator_performance_participation_rate, validator_performance_below_minimum,
  capabilities_can_provide_service. **COMPLEMENTARY, not a pure duplicate:** core = rich data model
  (Role/Status/Info/Capabilities.can_provide(TeeServiceType)/meets_security_level/Performance.tee_success_rate/
  Commitment); aevor-consensus::validator_set (0 refs to this) = set ops (Rotation/Update/WeightedSelection). →
  make consensus **use** core::validator + keep its set ops = UNION.

*Findings (aevor-core):*
- ✅ **The foundation is genuinely wired** — primitives/privacy/economics/consensus/tee/state/storage/transaction/
  block/network/crypto/execution are all used across the workspace and underpin the e2e concepts.
- ⚠ **3 orphan/duplicate modules** (error, traits, validator) — the core defined comprehensive abstractions the
  implementing crates didn't adopt. **Consolidation decision (build phase): adopt-in-crates vs remove.**
- ⚠ **MANY parallel/conflict representations** across the codebase: aevor-core `traits` (ReadSet/WriteSet),
  `block::MicroDagEntry`, `execution::ParallelPlan`, `coordination::ParallelCoordination`; aevor-vm `parallel`
  (ObjectDagAnalyzer, orphaned); **aevor-dag `dependency` (the WIRED one)**. Capture a **conflict/parallel
  consolidation** decision — one canonical conflict engine (aevor-dag) with core providing the traits it implements.
- ⚠ **MixedPrivacy** lives here (real) AND in aevor-vm (orphaned dup) — confirm aevor-core is canonical.
- **The 5th `SecretShared` privacy level is added HERE** (aevor_core::privacy::PrivacyLevel) — the hook for §6.4h.
- **Scaling alignment:** this crate defines the primitives the e2e scaling is built on (PrivacyLevel, economics/
  congestion, ParallelPlan/lanes, UncorruptedFrontier, SecurityLevel) — the foundation is sound; the work is
  consolidation, not rebuild.
- **Captured (§6):** consolidation decisions (error/traits/validator; conflict-engine; MixedPrivacy canonical);
  add 5th privacy level here; confirm rich-privacy-feature wiring (Progressive/Conditional/CrossNetwork/Metadata).
  Index: this crate IS Part 2 (core types/primitives) — the type-system doc.

**☑ `aevor-crypto` (90 tests, 18 modules) — WIRING AUDITED: the crypto foundation, HEAVILY WIRED
(19 dependents; wallet 12 refs, node 9 refs). Several cross-crate overlaps to COMPARE-and-merge (keep
superset). 1 stale doc.** lib.rs: performance-first crypto (BLAKE3 primary, Ed25519, ML-DSA) — ⚠ still
claims the old **"200,000+ TPS throughput target"** (line 6) → update to the measured per-lane figures.

*WIRED — on the e2e path (the schemes/BLS/hash the e2e wallet + finality use):*
- `agility` (8) — keypair, ed25519_sign_then_verify_through_envelope, tampered_message_fails,
  scheme_mismatch_is_reported, unimplemented_pq_scheme_is_unsupported_not_invalid,
  real_hybrid_roundtrips_and_requires_both_halves, real_ml_dsa_65_roundtrips_through_agility,
  post_quantum_flag_tracks_scheme. **THE signature agility (Ed25519 / ML-DSA-65 / Hybrid) the e2e wallet
  uses** (`aevor_crypto::agility::sign_transaction`, called by Client + ComposedExecutor). ✅ ties to
  `post_quantum_wallet` / `hybrid_wallet` e2e.
- `bls` (6) — participant_bitmap_set_and_check, participant_bitmap_out_of_bounds_is_false,
  participant_bitmap_participation_fraction, bls_aggregator_empty_fails, bls_batch_verifier_empty_succeeds,
  aggregate_verifies_against_precomputed_committee_key. **BLS aggregation = the O(1) finality** (the e2e
  `full_pipeline` verifies a BLS aggregate over the committee — signed_weight 120). ✅ KEY scaling primitive.
- `signatures` (4) — ed25519_sign_verify_roundtrip, ed25519_wrong_message_fails, bls_sign_verify_roundtrip,
  bls_wrong_message_fails. Primitives under agility/bls.
- `keys` (9) — x25519_ecdh_agreement, x25519_different_peers_different_secrets, x25519_reusable_multiple_exchanges,
  x25519_public_key_from_basepoint, hkdf_derive_key_is_deterministic, hkdf_different_domains_produce_different_keys,
  hkdf_different_masters_produce_different_keys, validator_key_path_is_hardened, rfc7748_known_vector. X25519
  ECDH + HKDF + hardened validator key path. ✅ wired (wallet keys).
- `post_quantum` (4) — hybrid_keypair_generates, hybrid_sign_verify_roundtrip, hybrid_wrong_message_fails,
  quantum_resistance_levels; + `ml_dsa` (5). **ML-DSA (the PQ scheme)** ✅ e2e PQ wallet.
- `hash` (7) — blake3_is_deterministic, different_inputs_different_hashes, domain_separation_produces_different_hashes,
  sha256_output_size, sha512_output_size, keccak256_is_deterministic, blake3_incremental_matches_oneshot.
  BLAKE3/SHA/Keccak. ✅ wired (⚠ overlaps aevor-core::hash / core::primitives::Hash256 — compare).
- `encryption` (5) — chacha20_roundtrip, chacha20_wrong_aad_fails, aes_gcm_roundtrip,
  aes_gcm_tampered_ciphertext_fails, nonce_generate_is_unique. ChaCha20 + AES-GCM. ✅ wired (confidential data).
- `account` (6) — account_can_be_created_with_any_scheme, **rotate_classical_to_hybrid_keeps_identity_no_new_wallet**,
  rotation_by_wrong_key_is_rejected, **quantum_safe_migration_activates_even_if_classical_key_is_broken**,
  migration_rejects_wrong_revealed_key, setting_commitment_requires_current_key. **Notable capability: key
  rotation + quantum-safe migration without a new wallet** (even if the classical key is broken). Ties to wallet.
- `acceleration` (3) — detect_does_not_panic, prefer_aes_reflects_aes_ni, has_any_is_false_when_no_features.
  **Hardware acceleration (AES-NI detection)** — performance; scaling-adjacent.
- `attestation` (2) — sign_then_verify_roundtrips, verify_rejects_tampered_body. TEE attestation (⚠ overlaps aevor-tee).

*⚠ CROSS-CRATE OVERLAPS — compare feature-by-feature and merge the superset (do NOT drop capabilities):*
- **Merkle:** `aevor-crypto::merkle` (13 — MerkleTree, SparseTree, IncrementalTree, **SMT** insert/prove/verify/
  update/remove/order-independent) vs `aevor-core::storage` (MerkleRoot/MerkleProof types) vs **`aevor-storage`
  (the backends the node's `sparse_merkle` e2e uses)**. Compare: which impl does the wired backend use? Consolidate
  to one Merkle impl (likely aevor-storage uses aevor-crypto::merkle) — keep SMT + incremental + sparse.
- **Pedersen commitment:** `aevor-crypto::commitment` (5 — Pedersen) vs `aevor-crypto::proofs::pedersen` (4) vs
  `aevor-zk::commitments` (Pedersen/KZG/IPA). THREE places — dedupe within crypto (commitment vs proofs::pedersen)
  and reconcile with zk (crypto=commitment, zk=range-proof pairing) — keep the union.
- **Proof systems:** `aevor-core::crypto` (`ProvingSystem` metadata: name/trusted-setup/PQ/size) vs
  `aevor-crypto::proofs` (3 — groth16_verify, trusted_setup flags) vs `aevor-zk` (full systems). core=metadata,
  crypto=thin verify, zk=impl — decide the canonical proof layer (likely zk), keep crypto's metadata/verify if unique.
- **Attestation/TEE:** `aevor-crypto::attestation` + `tee` (nitro 3 — AWS Nitro) vs **`aevor-tee` (the main TEE
  crate, 144)** vs `aevor-core::tee`. Compare: aevor-crypto has crypto-level attestation + a Nitro device path;
  aevor-tee has the full multi-platform TEE — merge Nitro/attestation into the canonical TEE, keep both capabilities.

*Findings (aevor-crypto):*
- ✅ **Heavily wired crypto foundation** — agility (e2e schemes), bls (O(1) finality), keys, hash, encryption,
  post_quantum, account all used by wallet+node+workspace.
- ⚠ **Stale doc:** lib.rs "200,000+ TPS throughput target" → replace with measured per-lane figures.
- ⚠ **Overlaps to compare-and-merge** (above): Merkle (3), Pedersen (3), proof systems (3), attestation/TEE (3).
  For each: diff capabilities, keep the union, then dedupe. (This is the "don't drop capabilities" method.)
- **Scaling alignment:** `bls` aggregation = the O(1) finality the e2e proves; `agility` = schemes + PQ bloat
  pricing; `acceleration` = hardware perf; `merkle` SMT = state commitment (sparse_merkle e2e). Sound; work is
  overlap-consolidation.
- **Captured (§6):** compare-and-merge the 4 overlaps (keep superset); fix the stale TPS doc; confirm the wired
  Merkle/attestation paths. Index: Part 6 (crypto/security) — agility, BLS, PQ, hardware acceleration, key migration.

**◐ `aevor-storage` (94 tests, 13 modules) — WIRING AUDITED: core state layer; `backend`(LogBackend) +
`merkle`(MerkleProver) are WIRED (the e2e durability + authenticated state), the higher-level stores are
TO-BE-WIRED. The Merkle "overlap" is actually a clean LAYERED + SELECTIVE design (NOT a dup) — correcting
the earlier flag.** lib.rs: core blockchain state only (object state, Merkle trees) — app storage is separate.

*⭐ MERKLE = LAYERED + SELECTIVE (a scaling design to PRESERVE, not a duplicate):*
`aevor-core::storage` = MerkleRoot/MerkleProof **types** → `aevor-crypto::merkle` = tree **impls** (MerkleTree,
IncrementalMerkleTree, **SparseMerkleTree**, SMT) → `aevor-storage::merkle` = the Sorted **MerkleProver**
(WIRED, node uses it) + re-exports the crypto trees → **`node::engine::MerkleBackend`** = the **SELECTIVE
dispatch**: `Sorted` (MerkleProver, the DEFAULT) vs `Sparse` (aevor_crypto SparseMerkleTree, "256-deep,
O(depth) single-key", chosen via `open_with_backend`). **The e2e was deliberately selective — Sparse only
where the large/sparse keyspace makes O(depth) single-key updates win throughput; Sorted elsewhere. KEEP
BOTH; do NOT collapse to one Merkle** (this is a max-scaling/throughput choice).

*WIRED (the e2e path — "durable log-structured persistence, authenticated Merkle state"):*
- `backend` (15) — backend_config_default_path_and_sizes, write_options_default_no_sync_no_wal_disable,
  read_options_default_verify_checksums_and_fill_cache, log_backend_put_get_delete,
  **log_backend_persists_across_reopen**, log_backend_atomic_batch_commit, **log_backend_recovers_from_torn_tail**,
  log_backend_compaction_preserves_live_state, memory_backend_put_and_get, memory_backend_get_missing_returns_none,
  memory_backend_delete_removes_key, memory_backend_delete_missing_key_is_noop, memory_backend_overwrite_existing_key,
  memory_backend_flush_is_noop_ok (+temp_cfg). **`LogBackend` = the durable log-structured persistence the node
  uses** (persists across reopen, atomic batch, torn-tail recovery, compaction). ✅ e2e durability.
- `merkle` (7) — prover_root_changes_after_insert, prove_returns_inclusion_for_present_key,
  prove_returns_exclusion_for_absent_key, real_inclusion_proof_verifies, tampered_value_breaks_verification,
  proof_from_one_tree_fails_against_different_root, single_entry_proof_verifies. **`MerkleProver` (Sorted) = the
  wired authenticated state commitment** (inclusion/exclusion proofs). ✅ e2e Merkle state.

*TO-BE-WIRED (rich stores; the node currently uses raw LogBackend + own logic — 3 refs total, so these await
higher-level wiring, Subjects 3/5):*
- `versioned` (11) — versioned_store_starts_at_zero, advance_increments_version_and_stores_root, read_at_returns_written_value,
  detect_conflict_finds_differing_values, detect_conflict_no_conflict_for_same_value, optimistic_lock_check_passes_when_version_matches,
  conflict_resolution_first_write_wins_lower_version, conflict_resolution_same_version_both_same,
  **loser_version_is_rejected_not_retried, committed_version_is_immutable, optimistic_lock_failure_means_rejection_not_retry**.
  **Aligns with the e2e pre-execution conflict-REJECTION architecture** (rejection not rollback/retry) — a strong
  scaling-alignment; wire as the versioned object state.
- `objects` (7) — put_then_get_returns_record, get_nonexistent_returns_none, exists_false_before_put, exists_true_after_put,
  delete_removes_object, put_returns_correct_version_and_hash (+make_record). Object state store.
- `blocks` (10) — block_index_insert_and_get, block_store_store_and_get_by_hash, block_store_get_by_height,
  block_store_get_required_returns_error_for_missing, block_store_mark_finalized, block_store_mark_finalized_missing_returns_error,
  block_store_count (+bh,height,make_record). Block store.
- `transactions` (9) — store_and_get_by_hash, get_missing_returns_none, store_is_idempotent_for_same_hash,
  count_tracks_unique_receipts, receipt_root_is_zero_when_empty, receipt_root_is_non_zero_with_receipts,
  **receipt_root_same_for_same_set_different_insertion_order** (+tx_hash,make_receipt). Receipt store (order-independent root).
- `validators` (11) — store_and_get_by_id, get_missing_returns_none, get_required_missing_returns_error,
  update_stake_changes_stake, update_stake_missing_returns_error, remove_existing_validator, remove_missing_returns_error,
  active_validators_filters_correctly (+vid,amt,make_record). Validator state store.
- `encrypted` (11) — put_and_get, get_missing_returns_none, get_required_missing_returns_error, delete_removes_record,
  delete_missing_returns_error, record_count_tracks_puts, encrypted_commitment_zero_when_empty,
  encrypted_commitment_non_zero_when_records_present, encrypted_commitment_changes_with_version (+key_ref,make_record).
  **Encrypted store for Private/Confidential object state** — ties to the privacy levels.
- `indexing` (8) — owner_index_add_and_get, owner_index_get_missing_returns_empty_slice, type_index_add_groups_by_type,
  **privacy_index_groups_by_level**, index_manager_index_by_owner_and_retrieve, index_manager_objects_for_unknown_owner_is_empty,
  index_manager_index_by_type (+obj). **Object indexing (by owner/type/privacy) — ties to API queries (Subject 2).**
- `cache` (7) — HotCache/StateRootCache/ObjectIdCache (hit-rate, max-objects). Read-path caching (perf/scaling).
- `snapshots` (6) — snapshot_creator_stores_target_height, snapshot_loader_empty/latest/single (+meta). **State snapshots
  (fast sync) — scaling op.**
- `pruning` (4) — pruning_config_default_enabled, pruner_should_prune_when_far_ahead, pruner_should_not_prune_within_keep_window,
  pruner_disabled_never_prunes. **State pruning (state-growth control) — scaling op.**
- `lib` (3) — top-level.

*Findings (aevor-storage):*
- ◐ **Core wired (LogBackend durable persistence + MerkleProver authenticated state — the e2e durability/Merkle);
  higher-level stores TO-BE-WIRED** (node uses raw LogBackend + own logic today).
- ⭐ **Merkle is LAYERED + SELECTIVE, not a duplicate** (corrects the aevor-crypto flag): core types / crypto impls /
  storage Sorted-prover / node selective Sorted-vs-Sparse. **PRESERVE the selective sparse-Merkle scaling design.**
  The remaining crypto-vs-storage Merkle cleanup is only "storage re-exports crypto cleanly" — no capability drop.
- ✅ **Scaling alignment (strong):** selective Sparse Merkle (O(depth) single-key) = throughput design; LogBackend
  (compaction/torn-tail recovery) = durable-persistence at scale; `versioned` (rejection-not-retry) = the conflict
  architecture; `snapshots` (fast sync) + `pruning` (state growth) + `indexing` (query) + `cache` (reads) = scaling ops.
- **⚠ e2e was already gated-narrow here** — durability + Merkle are e2e-tested via LogBackend + MerkleProver; the
  higher stores need their own e2e when wired.
- **Captured (§6):** wire the higher stores (versioned/objects/blocks/transactions/validators/encrypted/indexing/
  snapshots/pruning/cache) into the node state layer; **keep the selective Sorted-vs-Sparse Merkle**; e2e-to-add —
  object-store-persistence, versioned-conflict-rejection, sparse-vs-sorted-selective, snapshot-fast-sync,
  pruning-state-growth, indexing-query-by-owner/type/privacy, encrypted-store-for-confidential. Index: Part 10
  (storage/state) — LogBackend, the selective Merkle backends, versioned/snapshots/pruning/indexing.

**◐ `aevor-dag` (99 tests, 11 modules) — WIRING AUDITED: THE wired dual-DAG scaling engine (micro-DAG +
macro-DAG), the core parallel-execution architecture. Confirmed the Execution-DAG capability to MOVE IN
(superset), one misnamed module, and complementary conflict/dependency.** lib.rs: "The Uncorrupted
Dual-DAG Frontier" — parallel execution scaling with available resources; conflicts **rejected before
execution begins** (matches the e2e). Wired to node (2) + aevor-execution (2) — the conflict/scheduling entry.

*⭐ THE SCALING ENGINE (strongly aligned with the e2e-established scaling, and it further enhances it):*
- `dependency` (18) — conflict_write_after_write_detected, conflict_read_after_write_detected,
  conflict_write_after_read_detected, no_conflict_for_disjoint_sets, no_conflict_for_read_read_sharing,
  analyzer_produces_graph_with_correct_vertex_count, analyzer_detects_edge_for_conflicting_transactions,
  analyzer_no_edges_for_independent_transactions, conflict_detector_returns_none_for_independent_transactions,
  **conflicting_transaction_is_rejected_not_executed**, dependency_graph_reverse_edges_track_dependents,
  read_read_sharing_never_conflicts, topological_order_respects_dependencies, topological_order_is_complete_for_chain,
  independent_transactions_form_single_parallel_level, dependency_chain_forms_sequential_levels,
  mixed_graph_groups_independent_then_dependent. **The canonical conflict/dependency engine** (ReadWriteSet,
  ConflictDetector, DependencyAnalyzer, parallel_execution_levels) — ✅ WIRED (node/execution); the e2e's
  pre-execution conflict-REJECTION. **← implement `aevor_core::traits::Parallelizable` on its ReadWriteSet** (the
  core-abstraction adoption).
- `micro_dag` (12) — empty_dag_hash_is_zero, dag_hash_differs_for_different_tx_sets, is_fully_parallel_when_all_roots,
  is_not_fully_parallel_with_dependency, root_entries_excludes_dependent_entries, parallelism_ratio_all_roots_is_one,
  parallelism_ratio_empty_dag_is_one, conflict_edge_sequential_for_write_after_write,
  conflict_edge_not_sequential_for_read_after_write, parallel_execution_set_cleared_means_no_conflicts (+tx,make_entry).
  **Micro-DAG (transaction-level parallelism)** — parallelism ratio, root/parallel detection. ✅ e2e.
- `macro_dag` (24) — empty_builder_produces_empty_dag, macro_dag_single_tip_is_canonical,
  macro_dag_multiple_tips_concurrent_producers, builder_single_block_becomes_tip, builder_referenced_block_is_not_a_tip,
  builder_concurrent_blocks_no_mutual_reference_both_tips, builder_multi_parent_block_merges_tips,
  fork_resolution_picks_lexicographically_smallest, fork_resolution_deterministic_regardless_of_input_order,
  fork_resolution_single_tip_returns_it, fork_resolution_empty_returns_none, concurrent_producers_stores_round_and_validators,
  dag_snapshot_canonical_with_one_tip, dag_snapshot_non_canonical_with_multiple_tips, block_ordering_canonical_flag,
  macro_dag_block_can_have_many_parents, concurrent_producers_in_same_round, fork_resolution_selects_not_reverses,
  frontier_advancement_reflects_new_state, fork_resolution_all_validators_agree (+bh,vid,header,block).
  **Macro-DAG: concurrent block production (no leader bottleneck) + DETERMINISTIC fork resolution
  (lexicographically-smallest, input-order-independent)** — ✅ the e2e multi-lane macro-DAG.
- `parallel` (9) — distribute_single_lane_gets_all_transactions, distribute_even_split_across_lanes,
  distribute_more_lanes_than_transactions, distribute_preserves_all_transactions, distribute_no_dependencies_initially,
  parallelism_factor_all_parallel, parallelism_factor_all_serial, parallelism_factor_zero_total_returns_one (+tx).
  **Lane distribution (multi-lane parallelism)** — ✅ e2e multi_lane.
- `ordering` (10) — parallel_group_empty_is_zero_root, parallel_group_is_set_commitment_order_insensitive,
  parallel_group_differs_for_different_transaction_sets, dependency_sequence_is_position_sensitive,
  dependency_sequence_empty_is_zero_root, dependency_sequence_same_order_is_deterministic,
  parallel_and_sequence_commitments_differ_for_same_transactions, dependency_order_fields, causal_order_roots_and_transactions
  (+tx). **Deterministic ordering commitments** (order-insensitive for parallel groups, position-sensitive for chains).
- `frontier` (9) — corruption_detector_intact_when_frontier_has_blocks, corruption_detector_flags_empty_frontier,
  frontier_state_healthy_with_blocks, frontier_state_unhealthy_with_no_blocks, frontier_advancement_records_old_and_new,
  frontier_block_attested_flag, frontier_can_hold_multiple_blocks_simultaneously (+bh,frontier). **The Uncorrupted
  Frontier (PoU) + corruption detection** — ✅ ties to e2e corruption_detection.
- `metrics` (7) — throughput_measurement_zero_period_returns_zero_tps, throughput_measurement_computes_correctly,
  **throughput_measurement_has_no_upper_bound**, dag_metrics_parallel_fraction_zero_for_empty,
  dag_metrics_parallel_fraction_all_parallel, dag_metrics_parallel_fraction_mixed,
  **parallelism_metrics_lanes_and_concurrent_txs_are_unbounded**. **Throughput/parallelism UNBOUNDED (scales with
  resources)** — the core scaling claim.
- `conflict` (8) — conflict_edge_write_after_write_requires_sequential, conflict_edge_read_after_write_does_not_require_sequential,
  **conflict_resolver_lower_hash_wins, conflict_resolver_equal_hashes_first_wins**, conflict_resolver_preserves_conflict_type,
  write_write_conflict_stores_txs_and_object, read_write_conflict_stores_reader_and_writer (+tx). **Conflict types +
  deterministic resolution (lower-hash-wins)** — complementary to `dependency` (detect vs resolve), not a duplicate.
- `speculative` (8) ⚠ **MISNAMED** — pre_execution_decision_accept, pre_execution_decision_reject_stores_reason,
  conflict_free_set_len_and_is_empty, pre_execution_batch_counts_accepts_and_rejects,
  pre_execution_batch_accepted_set_contains_only_accepted, rejected_transaction_never_appears_in_accepted_set,
  all_accepted_batch_is_fully_parallel (+tx). Its OWN doc says "AEVOR does NOT use speculative execution with
  rollback" — this is the **pre-execution accept/reject** module (`PreExecutionDecision`) that ENFORCES the
  no-speculation rule. **The name contradicts its purpose → rename `speculative` → `pre_execution`/`scheduling`.**
- `storage` (7) — dag_store_insert_and_get, dag_store_get_missing_returns_none, dag_storage_entry_with_block_reference,
  dag_store_multiple_entries (+tx,bh,entry). DAG persistence. `lib` (3).

*Findings (aevor-dag):*
- ✅ **THE wired dual-DAG scaling engine** — micro-DAG (parallelism) + macro-DAG (concurrent production + deterministic
  fork resolution) + lane distribution + deterministic ordering + uncorrupted frontier + unbounded throughput
  metrics. This IS the core parallel-execution/multi-lane scaling the e2e establishes. Confirmed wired.
- ⭐ **MOVE the Execution-DAG here (superset):** `aevor-vm::parallel::ExecutionDagTracer` (the attested causal chain
  of contract invocations + commitment hash — the "verification of execution flow", whitepaper Double-DAG 2nd half)
  is a UNIQUE capability aevor-dag lacks → **move it into aevor-dag** so the engine owns micro + macro + Execution
  DAGs; then delete the aevor-vm duplicate half (per the compare-superset method). This FURTHER enhances scaling
  (verification of execution flow).
- ⚠ **Rename `speculative` → `pre_execution`** (it enforces the no-speculation rule; the name misleads).
- **`conflict` vs `dependency` complementary** (resolve vs detect) — minor internal overlap (conflict detection also
  in micro_dag) → use one internal conflict representation consistently.
- **← adopt `aevor_core::traits::Parallelizable`** on ReadWriteSet (the core-abstraction adoption from §6.4r).
- **Scaling alignment (strongest so far):** this is the engine behind the e2e's parallel execution + multi-lane +
  unbounded throughput; the Execution-DAG addition further enhances verification scaling; frontier = PoU.
- **Captured (§6):** move Execution-DAG in; rename speculative; implement core::traits::Parallelizable; tidy the
  internal conflict representation. Index: **Dual-DAG (→ Triple-DAG) architecture** doc — the headline scaling
  mechanism (Part 2/10); e2e already covers multi-lane + rejection + corruption; add execution-dag-attestation +
  fork-resolution-determinism when the Execution-DAG lands.

**◐ `aevor-execution` (79 tests, 13 modules) — WIRING AUDITED: `composed` (ComposedExecutor) is the
WIRED e2e executor; the other 12 modules are the FULL orchestration framework NOT yet wired (real
capabilities to keep). 2 misnamed modules, 1 stub, 2 untested.** lib.rs: "Multi-TEE Orchestration" —
pre-execution (dependency analysis, TEE alloc, gas) → parallel scheduling → deterministic AevorVM
execution + TEE attestation → post-execution commit. **Only `composed` is used externally (node, 1 ref).**

*WIRED — the e2e execution path:*
- `composed` (10) — disjoint_transactions_all_accepted_and_persisted, write_write_conflict_rejects_second_transaction,
  read_write_conflict_is_detected, read_only_transactions_never_conflict, updating_same_object_across_batches_increments_version,
  content_hash_is_real_blake3_of_data, **program_batch_executes_bytecode_and_persists,
  failed_execution_rejects_and_commits_no_state, program_batch_rejects_conflicts_before_execution,
  out_of_gas_execution_is_rejected** (+rw,executor). **`ComposedExecutor` = the wired executor: aevor-dag
  ConflictDetector (reject-before-execution) → par_iter → aevor-vm bytecode → persist; no state on failure.**
  ✅ THE e2e path (pipeline, determinism, conflict-rejection, gas).

*⚠ MISNAMED but WIRED (composed USES them — rename only; same pattern as aevor-dag):*
- `rollback` (6) — rejection_record_stores_fields, rejection_log_count_and_count_reason, rejection_log_empty_default,
  rejection_reasons_are_distinct, pre_execution_conflict_represents_no_execution, rejection_log_records_all_reasons_across_batch
  (+root). Doc: "AEVOR does NOT roll back committed state" — **rejection tracking** (RejectionReason:
  OutOfGas/PrivacyViolation/ExecutionFailed/PreExecutionConflict). **WIRED — `ComposedExecutor` imports
  `crate::rollback::{RejectionLog,RejectionReason,RejectionRecord}` and emits PreExecutionConflict/ExecutionFailed.**
  → **rename `rollback` → `rejection`** (name misleads; it enforces the no-rollback rule).
- `speculative` (5) ⚠ **REDUNDANT (the one genuine over-engineering here)** — conflict_analysis_result_accepted,
  conflict_analysis_result_rejected_stores_conflicting_tx, metrics_default_zero, metrics_rejection_rate_calculation,
  speculative_metrics_alias_works. A pre-execution **metrics** module that **`ComposedExecutor` does NOT use** (composed
  uses `aevor_dag::speculative` for the decision + `crate::rollback` for reasons). It overlaps aevor-metrics. →
  **fold its rejection-rate metric into aevor-metrics (or delete); do not keep a parallel pre-exec metrics module.**

*TO-BE-WIRED — the FULL framework (real capabilities ComposedExecutor lacks; keep & wire, don't drop):*
- `privacy_boundaries` (9) — manager_starts_empty, manager_add_crossable_boundary, manager_non_crossable_boundary_not_crossable,
  strict_enforcement_allows_public_to_private, strict_enforcement_blocks_private_to_public, strict_enforcement_allows_same_level,
  non_strict_allows_crossing_in_both_directions, violation_proof_stores_levels, privacy_aware_execution_stores_effective_level.
  **Privacy-boundary enforcement (mixed-privacy execution across levels)** — ties to the 5 privacy levels (+SecretShared).
- `multi_tee` (9) — all_five_platforms_are_representable, all_agree_with_identical_results, all_agree_fails_with_divergent_result,
  all_agree_empty_and_single_are_consistent, selector_picks_preferred_when_available, selector_falls_back_to_first_when_preferred_unavailable,
  selector_no_preference_returns_first, selector_empty_available_returns_none, orchestrator_add_and_count. **Multi-TEE
  distributed execution + cross-platform consistency (all_agree)** — the headline "Multi-TEE Orchestration"; aligns with
  aevor-tee + aevor-security cross_platform.
- `scheduler` (7) — execution_queue_push_and_pop_fifo, execution_queue_len_and_is_empty, resource_budget_stores_limits,
  scheduler_metrics_default_is_zero, scheduler_assigns_all_transactions, scheduler_round_robins_lanes, scheduler_priority_increases_with_index.
  **Resource-aware lane scheduling (budgets + priority)** — FURTHER scaling beyond composed's simple par_iter.
- `pipeline` (7) — pipeline_config_default_parallel_not_tee_required, pipeline_stage_variants_are_distinct,
  post_execution_commit_true_for_success, post_execution_commit_false_for_failure, pipeline_result_stores_fields,
  execution_pipeline_stage_count_is_seven, execution_pipeline_reflects_config. **The full 7-stage execution pipeline.**
- `aggregation` (9) — consistency_check_all_successful/any_failure/empty, aggregator_sums_gas_correctly,
  aggregator_empty_batch_is_zero, aggregator_includes_failed_gas_in_total, parallel_result_set_successful_changes_from_merged,
  parallel_result_set_inconsistent_marked_correctly, execution_summary_counts_match (+success,failure). Fuller result aggregation
  (gas summing incl. failed, consistency, parallel merge) — composed does some inline.
- `lifecycle` (4) — lifecycle_validator_accepts_nonempty_hash, lifecycle_validator_rejects_zero_hash, contract_lifecycle_add_events,
  **upgrade_record_stores_old_and_new_hash** (+bh). **Contract lifecycle + upgrades** — ties to program deployment (Subject 6).
- `cross_contract` (0 tests, HAS code) ⚠ — CrossContractExecution (caller, callee). **Cross-contract calls → ties to the
  Execution-DAG (causal invocation chain).** Untested + to-be-wired.

*⚠ STUB / untested:*
- `context_factory` (2) — context_factory_returns_none_for_stub, context_factory_try_returns_error_for_stub. **STUB —
  execution-context creation returns None/error; not implemented → BUILD it.**
- `metrics` (0 tests, HAS code) ⚠ — ExecutionMetrics (total_executed/success_rate/avg_gas/avg_latency) — **overlaps
  aevor-metrics::performance** (execution should EMIT → aevor-metrics COLLECTS; dedupe). Untested.
- `lib` (11) — top-level integration.

*Findings (aevor-execution):*
- ✅ **SCALING PATH CONFIRMED = the original e2e goal.** Pre-execution conflict detection → **reject conflicts
  before execution** → run independent txs **in parallel** (no speculation, no rollback) is exactly what the e2e
  encodes (`conflicting_transactions_are_rejected` = "rejected pre-execution"), AND the **detection itself scales**
  (`parallel_conflict_detection_matches_sequential_above_threshold` — a bucketed parallel conflict pass >4096
  objects, proven equivalent to the sequential pass). This is coherent, matches prior work, and is NOT
  over-engineered: the wired `ComposedExecutor` genuinely uses the detection (aevor-dag) + decision
  (aevor-dag::speculative) + rejection-reasons (crate::rollback). Preserve the parallel-conflict-detection-at-scale.
- ✅ **`ComposedExecutor` is the wired e2e executor** (conflict-rejection + par_iter + bytecode + no-state-on-failure).
- ⚠ **Rename `rollback`→`rejection`, `speculative`→`pre_execution`** (both enforce the no-rollback/no-speculation
  rules; names mislead); dedupe speculative with aevor-dag.
- ⭐ **The full framework is TO-BE-WIRED, not redundant** — multi_tee (distributed execution + consistency),
  privacy_boundaries (mixed-privacy), scheduler (resource-aware), pipeline (7-stage), aggregation, lifecycle
  (upgrades), cross_contract (→ Execution-DAG). These are REAL capabilities ComposedExecutor lacks → grow the
  execution path to incorporate them (keep the superset). **Decision:** evolve ComposedExecutor into/with the full
  pipeline vs keep composed + wire modules — either way keep the capabilities.
- ⚠ **`context_factory` is a STUB** → build execution-context creation.
- ⚠ **`cross_contract` + `metrics` untested**; `metrics` overlaps aevor-metrics (emit→collect).
- **Scaling alignment:** composed par_iter = wired parallel; scheduler (resource-aware) + multi_tee (distributed) =
  FURTHER scaling; privacy_boundaries = privacy-aware execution; cross_contract + Execution-DAG = causal execution.
- **Captured (§6):** rename the two modules; wire the full framework (multi-TEE/privacy/scheduler/pipeline/cross-
  contract/lifecycle); build context_factory; dedupe metrics vs aevor-metrics. e2e-to-add: multi-tee-distributed-
  consistency, privacy-boundary-enforcement, cross-contract-call, resource-aware-scheduling, contract-upgrade.
  Index: Part 3/10 Execution Pipeline (ComposedExecutor + full framework).

**◐ `aevor-consensus` (108 tests, 12 modules) — WIRING AUDITED: the PoU consensus crate; `engine` +
`slashing` wired (single-node e2e), the full MULTI-VALIDATOR PoU machinery built+tested but TO-BE-WIRED
(needs a multi-validator network). Resolves the slashing + several overlaps.** lib.rs: "Proof of
Uncorruption" — mathematical certainty via TEE attestation (not probabilistic), immediate finality.
node 2 refs (engine + slashing); e2e 0 direct refs (drives consensus via the node).

*WIRED (via the node / single-node e2e):*
- `slashing` (14) ⭐ **THE CANONICAL slasher** (used in 4 files) — stake, double_sign_slash_is_percentage_of_stake,
  liveness_slash_scales_with_epochs_missed, penalty_accessors_match_constructor, zero_stake_slash_is_zero,
  violation_severity_ordering_minor_lt_moderate_lt_serious, minor_violation_has_no_stake_slash,
  serious_violation_tombstones_and_jails_longest, liveness_classified_as_minor, double_sign_classified_as_serious,
  invalid_attestation_classified_as_moderate, graduated_policy_liveness_produces_no_slash,
  graduated_policy_double_sign_produces_severe_penalty, attestation_collector_reaches_required_count.
  **`GraduatedSlashingPolicy` — the e2e corruption→1% slash.** ✅ **CONFIRMS the 3-slashing reconciliation:
  aevor-consensus = canonical/wired; aevor-config SlashingConfig = params; aevor-security slashing = dup→REMOVE.**
- `engine` (10) — attestation_collection_starts_empty, attestation_collection_meets_level_after_sufficient_weight,
  finalized_round_produces_real_finality_proof, unfinalized_round_has_no_finality_proof,
  proposal_content_hash_is_real_and_deterministic, attestation_collection_zero_total_weight_returns_zero_fraction,
  consensus_engine_starts_at_round_zero, consensus_engine_advance_round_increments,
  consensus_engine_finalize_round_no_attestations, round_result_is_successful_on_valid_validation (+w,bh). The
  consensus engine (attestation collection → finality proof). ✅ node uses it.

*TO-BE-WIRED — the full multi-validator PoU (unit-tested; needs a multi-validator network to wire):*
- `security_levels` (15) ⭐ **the SUPERSET — holds the `SecurityLevelAccelerator`** — security_level_config_for_level_participation_ordered,
  security_level_config_estimate_ordering_reflects_broader_consensus, accelerator_config_for_returns_matching_level,
  accelerator_all_levels_require_tee, validator_participation_fraction_{zero,half,full},
  policy_fixed_returns_base_level_always, policy_escalation_trigger_fires_on_high_value,
  policy_multiple_triggers_returns_highest_applicable, policy_no_degradation_by_default_with_fixed,
  escalation_trigger_fires_strictly_above_threshold, topology_score_composite_higher_for_low_latency_high_reliability,
  topology_score_zero_reliability_gives_zero_composite, topology_score_platform_diversity_trackable. **The
  "Security Level Accelerator" LIVES HERE** (Minimal→Full progression + escalation policies + topology scoring) —
  NOT aevor-security. Superset of aevor-core::consensus::SecurityLevel (which is the enum) → keep; core provides
  the enum, consensus provides the accelerator/escalation logic.
- `attestation` (16) — verifier_accepts_structurally_valid_production/non_production_evidence, verifier_rejects_empty_raw_report,
  all_five_platforms_structurally_valid, verify_with_policy_{accepts_production_when_required,rejects_non_production_when_required,
  accepts_non_production_when_not_required,rejects_empty_report_regardless_of_policy}, collector_starts_empty_not_complete,
  collector_complete_after_required_count, collector_matching_attestations_filters_by_code_measurement,
  cross_platform_set_consistent_when_measurements_match, cross_platform_set_inconsistent_when_measurement_differs
  (+hash,evidence). **PoU attestation verification + cross-platform consistency + collection** — the core of PoU.
  ⚠ overlaps aevor-tee (TEE attestation gen/verify) + aevor-crypto::attestation (signing) — LAYERED (crypto signs →
  tee generates → consensus collects/policies); compare to keep union, avoid re-impl.
- `finality` (10) — gadget_accepts_exact_security_level, gadget_accepts_higher_than_required, gadget_rejects_lower_than_required,
  gadget_full_security_rejects_all_lower, gadget_minimal_accepts_all_levels, immediate_confirmation_stores_hash_and_level,
  mathematical_certainty_stores_all_fields, deterministic_finality_is_alias_for_mathematical_certainty (+proof,certainty).
  **`FinalityGadget` — immediate finality when the security level is met (mathematical certainty).** Complementary to
  aevor-crypto::bls (bls = aggregation primitive; finality = the security-level finality decision). Wire together.
- `timing` (12) — consensus_clock_starts_at_zero, advance_round_resets_sequence, advance_sequence_increments,
  multiple_rounds, timestamp_precedes_by_round/sequence_within_round, does_not_precede_itself, genesis_precedes_any_non_genesis,
  **timestamps_provide_total_order_for_dependency_chains**, clock_timestamps_are_monotonically_increasing,
  epoch_reference_stores_fields, round_duration_complete_when_ended_at_set. Consensus clock / logical time (total order).
- `checkpoint` (11) — new_checkpoint_is_unverified, with_proof_marks_verified, verifier_rejects_without_finality_proof,
  verifier_rejects_zero_content_hash, checkpoint_creator_should_checkpoint_at_interval, long_range_protection_starts_empty,
  long_range_protection_latest_is_highest, long_range_protection_verify_chain (+cp_info,make_checkpoint,make_proof).
  Checkpointing + **long-range attack protection**.
- `byzantine` (7) — byzantine_detector_flags_low_participation, byzantine_detector_boundary, byzantine_isolation_starts_empty,
  byzantine_isolation_isolate_and_check, byzantine_isolation_idempotent, corruption_proof_stores_misbehavior,
  misbehavior_variants_are_distinct. Participation-based byzantine detection + isolation. ⚠ overlaps aevor-security::byzantine
  (coordinated-attack detection) — complementary (consensus-participation vs security-pattern); compare.
- `frontier` (7) — verifier_accepts_matching_security_level, verifier_accepts_higher_than_required,
  verifier_rejects_lower_than_required, frontier_block_stores_fields, frontier_state_no_corruption_initially,
  frontier_corruption_stores_description (+frontier). Consensus frontier (FrontierProof + security-level verify). ⚠ **3-WAY
  frontier: aevor-core::state::UncorruptedFrontier (type) / aevor-dag::frontier (advancement + corruption) / this
  (consensus proof)** → consolidate dag+consensus into one frontier engine (core = type), keep the union.
- `economics` (6) — consensus_reward_total_sums_components, tee_service_reward_is_nonzero,
  total_reward_when_no_tee_service_equals_consensus_only, performance_multiplier_stored, total_reward_zero_when_both_zero
  (+reward). Consensus reward computation (validator + TEE-service + performance). LAYERED with aevor-config RewardConfig
  (params) + aevor-core ValidatorReward (type) — complementary.
- `validator_set` (8) — weighted_selection_empty_set_returns_none, weighted_selection_single_validator_always_selected,
  weighted_selection_returns_a_validator_from_the_set, validator_rotation_stores_epoch_and_lists (+weight,entry,thresholds,make_set).
  Set operations (WeightedSelection, Rotation). **Consolidate: use aevor-core::validator (rich model) + these set ops** (per §6.4r).
- `lib` (7) — top-level.

*Findings (aevor-consensus):*
- ✅ **`engine` + `slashing` wired** (single-node e2e: attestation collection → finality proof; corruption → slash).
- ⭐ **`slashing` is CANONICAL** — resolves the 3-slashing reconciliation (config=params, security=dup→remove).
- ⭐ **`security_levels` holds the `SecurityLevelAccelerator`** (Minimal→Full + escalation + topology) — the progressive-
  security-for-latency scaling; superset of core's enum. This corrects the earlier note — the Accelerator is HERE.
- ⚠ **The full multi-validator PoU is TO-BE-WIRED** (attestation/finality/timing/checkpoint/byzantine/frontier/economics/
  validator_set) — built + unit-tested; needs a multi-validator testnet/devnet to wire + e2e.
- ⚠ **Overlaps to compare-and-merge (keep union):** frontier (3-way → consolidate dag+consensus), attestation (layered
  crypto/tee/consensus), byzantine (consensus vs security), economics (config/core/consensus layered), validator_set
  (use core::validator model). 
- **Scaling alignment (core):** **PoU = immediate finality via attestation (no probabilistic multi-confirmation)** —
  the finality scaling; **SecurityLevelAccelerator** = choose security-vs-latency per value (progressive scaling);
  finality gadget + crypto::bls = O(1) finality; attestation cross-platform consistency = multi-TEE correctness;
  timing total-order = deterministic ordering.
- **Captured (§6):** wire the multi-validator PoU (needs multi-validator net); confirm slashing canonical (remove the
  dup); keep security_levels Accelerator; consolidate the frontier (dag+consensus) + validator (use core model) +
  compare attestation/byzantine/economics layering. e2e-to-add (multi-validator): multi-validator-attestation-finality,
  security-level-escalation, validator-rotation, byzantine-isolation, checkpoint-long-range, BLS-finality-aggregation.
  Index: **Part 2 PoU consensus** (headline: attestation→finality→security-levels→slashing→validator management).

**◐ `aevor-network` (75 tests, 14 modules) — WIRING AUDITED: `gossip` partially wired (real TCP); the
node uses its OWN `NodeServer` TCP for the e2e; the full networking stack (RDMA/routing/discovery/erasure-
coding/geographic) is TO-BE-WIRED. Resolves the DDoS overlap + one scope flag.** lib.rs: "Privacy-Preserving
Global Coordination" — throughput scales unboundedly with hardware; designed for the Dual-DAG's throughput
(90–95% bandwidth via topology-aware routing, RDMA-style zero-copy). node 7 refs.

*WIRED / partially wired:*
- `gossip` (3) — broadcast_reaches_peers_not_self, drain_is_idempotent, **tcp_transport_delivers_across_real_sockets**.
  **Gossip broadcast with REAL TCP delivery** (node uses it, 2 files). ✅ the peer propagation layer.
- (the e2e's RPC transport is the node's OWN `node::server::NodeServer` = `std::net::TcpListener` — NOT
  `aevor_network::transport`; distinct role: client-server RPC vs peer gossip.)

*TO-BE-WIRED — the full networking stack (rich capabilities; node uses its own simple TCP + gossip today):*
- `transport` (7) — make_connection, secure_channel_starts_unestablished, secure_channel_establish_marks_it_live,
  secure_channel_default_is_unestablished, connection_pool_starts_empty, connection_pool_add_respects_max_size,
  transport_reports_protocol. **Full transport: TLS + QUIC + SecureChannel + ConnectionPool** — vs the node's
  simple `TcpListener`. **Decision: make the transport PLUGGABLE and keep the light TCP as one option** — plain TCP
  for loopback/local/dev/fallback (no TLS handshake = faster there), TLS/QUIC for production peer links (security),
  RDMA where hardware supports it (fastest bulk). Choose per context; **benchmark which wins per path** (don't drop
  the light TCP — it's the fast local/fallback path). Keep TLS/QUIC/pooling capabilities.
- `routing` (9) — routing_table_add_and_get, routing_table_get_missing_returns_none, **routing_table_entry_count_is_unbounded**,
  topology_aware_router_add_and_route, topology_aware_router_missing_dest_returns_none, router_add_and_retrieve_route,
  router_route_missing_returns_none, geographic_route_stores_regions_and_path (+path). **Topology-aware routing**
  (the 90–95% bandwidth utilization).
- `availability` (7) — **encode_produces_data_plus_parity_shards, systematic_data_shards_match_original,
  roundtrip_with_all_shards, recovers_from_losing_up_to_parity_shards, fails_when_too_many_shards_lost**,
  data_availability_roundtrip_via_wrapper, gf256_field_axioms. **Erasure-coded DATA AVAILABILITY (Reed-Solomon
  over GF(256)) — recover from shard loss.** A notable robustness/scaling capability (data availability sampling).
- `rdma` (5) — rdma_config_default_nonzero_mtu_and_buffers, rdma_config_custom_values, scatter_gather_entry_stores_offset_and_length,
  rdma_stats_default_zero, rdma_stats_accumulate. **RDMA-style zero-copy transport** (high-throughput block propagation) — scaling.
- `discovery` (6) — bootstrap_config_default_no_peers, peer_discovery_bootstrap_count, privacy_preserving_discovery_dht_is_anonymous,
  privacy_preserving_discovery_no_dht_not_anonymous, discovery_protocol_variants_distinct, peer_advertisement_stores_node_and_endpoints.
  Peer discovery (bootstrap + anonymous DHT).
- `geographic` (5) ⚠ **SCOPE/DESIGN FLAG — do we even need it? (claimed location is untrustworthy)** — latency_matrix_lookup,
  geo_router_finds_fastest_region, geo_router_no_routes_returns_none, geographic_distribution_region_count, region_config_stores_constraints.
  Routes by region. **Problem: a node can claim ANY location** → routing on *claimed* location is gameable. **Key asymmetry:
  measured RTT is a trustworthy LOWER BOUND** (a node can appear *slower* by delaying, but CANNOT appear *closer* than
  physics allows) — and RTT is **essentially free** (passively sampled from traffic already exchanged — "recycling", no active
  probing). **Recommendation:** replace claimed-location geographic with **passive-RTT peer scoring + DIVERSITY constraints**
  (keep a mix across latency buckets/subnets/medium-ranges, NOT closest-only — closest-only WORSENS eclipse / "nodes popping
  up to steal first connections"; ties to aevor-security eclipse prevention), and **MEASURE whether it moves throughput/finality
  at all before keeping it** — if negligible, **drop `geographic`** and use random + diversity + reputation selection. Do NOT
  commit on faith. (Build-phase decision + benchmark.)
- `bandwidth` (5) — rate_limiter_config_default_nonzero, bandwidth_utilization_default_zero, **bandwidth_utilization_high_above_90_percent**,
  bandwidth_utilization_not_high_at_90_percent, traffic_shaper_per_peer_can_differ_from_global. **Bandwidth mgmt + rate limiting**
  (the 90–95% utilization). ⚠ **overlaps aevor-security::network_security** — RESOLVED: aevor-network::bandwidth = the
  rate-limiting/shaping PRIMITIVE; aevor-security::network_security = the DDoS/sybil/eclipse DETECTION → wire together
  (security detects, network enforces). Keep both.
- `topology` (5) — peer_score_total_subtracts_latency, peer_score_saturates_at_zero, topology_manager_counts_connected_peers,
  topology_manager_default_is_empty (+make_peer). Peer scoring + topology management.
- `propagation` (6) — propagation_policy_default_fanout_and_ttl, block_propagator_announces_block, transaction_propagator_announces_tx,
  broadcast_result_tracks_reached_and_failed (+bh,th). Block/tx propagation (fanout/TTL).
- `privacy` (5) ⚠ **SCOPE FLAG** — network_privacy_enabled_flag, traffic_obfuscation_pad_flag, metadata_shield_hide_sender,
  topology_privacy_hide_peer_list, timing_obfuscation_jitter_ms. **Network-metadata privacy** (traffic obfuscation, timing
  jitter, hide-sender/peer-list). Verify SCOPE: validator anti-targeting vs performance cost (timing jitter adds latency) —
  is this needed, or over-scope like the removed aevor-client onion routing? Decide at build (distinct from object privacy).
- `metrics` (3) — network_metrics_default_zero, total_bytes_sums_sent_and_recv, total_bytes_saturates_on_overflow. ⚠ overlaps
  aevor-metrics::network (emit→collect).
- `protocol` (0 tests, HAS code) ⚠ — protocol types; untested.
- `lib` (14) — top-level.

*Findings (aevor-network):*
- ◐ **`gossip` partially wired (real TCP); the full stack TO-BE-WIRED** (node uses its own `NodeServer` TCP + gossip).
  Wire the full transport (TLS/QUIC/pooling), routing (topology/geographic), RDMA (zero-copy), discovery, propagation,
  bandwidth, data availability into the node network layer.
- ⚠ **DDoS/sybil/eclipse overlap RESOLVED** — aevor-network::bandwidth (rate-limit primitive) + aevor-security::network_security
  (attack detection) → wire together (keep both).
- ⚠ **`transport` compare** — node's simple `TcpListener` (wired) vs aevor-network's full TLS/QUIC/pooling (unwired) → grow
  the node transport to keep TLS/QUIC/pooling.
- ⚠ **`privacy` SCOPE FLAG** — network-metadata privacy (traffic obfuscation, timing jitter) — verify need vs performance;
  distinct from object privacy; possibly over-scope like onion routing.
- ⭐ **Notable: erasure-coded data availability** (`availability`, Reed-Solomon/GF256) — data-availability recovery.
- ⚠ `metrics` overlaps aevor-metrics::network; `protocol` untested.
- **Scaling alignment (strong — the network scaling layer):** RDMA zero-copy + topology-aware routing (90–95% bandwidth) +
  geographic latency-routing + propagation fanout = the network throughput scaling for the Dual-DAG (network keeps up with
  parallel execution); erasure-coded availability = robustness at scale; "throughput scales unboundedly with hardware."
- **Captured (§6):** wire the full network stack into the node; resolve the DDoS overlap (network+security); compare/grow
  transport (keep TLS/QUIC/RDMA/pooling); decide network-privacy scope; dedupe metrics vs aevor-metrics. e2e-to-add:
  gossip-propagation (partial exists), rdma-zero-copy, topology/geographic-routing, erasure-coded-availability-recovery,
  peer-discovery. Index: **Part 8 networking** (transport/RDMA/routing/gossip/discovery/data-availability/bandwidth/privacy).

**◐ `aevor-tee` (144 tests, ~20 modules — the LARGEST crate) — WIRING AUDITED: the real, comprehensive
5-platform TEE engine + TEE-as-a-Service, built and thoroughly tested, but the BIGGEST WIRING GAP —
consensus 0 refs, execution 0 refs. ⚠⚠ THE PoU CONSENSUS DOES NOT USE THE REAL TEE ATTESTATION.**
lib.rs: "Multi-Platform TEE-as-a-Service" — SGX/SEV/TrustZone/Keystone/Nitro with behavioral consistency
+ anti-snooping. **node 6 refs (registry + evidence only); consensus 0; execution 0. 14 crates depend on it.**

*⚠⚠ CRITICAL FINDING:* "Proof of **Uncorruption** via TEE attestation" is the core claim, yet
`aevor-consensus` has **0 `aevor_tee` refs** — `aevor-consensus::attestation` uses its OWN attestation
types, NOT aevor-tee's real 5-platform verification. So the security foundation of PoU is **not actually
wired to the real TEE attestation**. Whitepaper-vs-implementation gap (like Move / bridge-TEE). Highest-
priority wiring: **wire aevor-consensus (and aevor-execution multi-TEE) to aevor-tee.**

*✅ TEE-as-a-Service EXISTS here (corrects the earlier "absent" flag):*
- `service` (24) — allocator_returns_handle_when_provider_matches/error_with_no_providers, all_six_service_types_can_be_requested,
  service_quality_score_prefers_high_availability, measured_throughput_rps_is_measurement_not_ceiling, service_health_starts_healthy/
  degrades_after_failures/recovers_on_success, qos_policy_satisfied_when_quality_meets_thresholds/permissive_always_satisfied,
  mesh_coordinator_available_count/failover_excludes_unreachable/find_healthy_with_policy, cross_network_coordinator_permitted/
  not_permitted, secure_deployment_verified/rejected, data_integrity_proof_nonempty/empty, **federated_analytics_session_starts_active,
  enterprise_integration_with_audit, enterprise_integration_with_data_residency** (+make_request,make_quality). **The TEE-aaS
  layer: allocation strategy, QoS, health/failover, service mesh, cross-network, enterprise (audit/data-residency), federated
  analytics.** Built (24 tests), UNWIRED → wire as TEE-aaS. (This is the "TEE-as-a-Service SERVICE modules" I wrongly flagged absent.)

*TO-BE-WIRED — the real 5-platform TEE engine (built + comprehensively tested; wire to consensus/execution/node):*
- `attestation` (15) — all_five_platforms_verify_with_nonempty_report, all_five_platforms_reject_empty_report,
  cross_platform_verification_consistent_measurements, cross_platform_verification_rejects_inconsistent_measurements,
  cross_platform_verification_rejects_empty_secondary_report, simulation_mode_report_is_structurally_valid,
  remote_attestation_fresh_with_nonzero_nonce, remote_attestation_stale_with_zero_nonce, attestation_mode_variants_are_distinct,
  tampering_with_measurement_after_sealing_is_rejected, tampering_with_nonce_after_sealing_is_rejected, garbage_quote_is_rejected,
  zero_measurement_is_rejected_even_if_sealed (+sealed_report,report). **THE canonical 5-platform attestation** (sealing,
  freshness, cross-platform consistency, tamper-detection) → **wire to aevor-consensus (replaces its own attestation types).**
- `multi_tee` (12) — distributed_execution_threshold_check, distributed_execution_not_meeting_threshold, fault_tolerant_tee_health_check,
  fault_tolerant_tee_unhealthy_when_below_minimum, coordinator_platform_diversity, coordinator_supports_all_five_platforms,
  tee_instance_is_ready_only_when_active_and_attested, **consistency_verifier_majority_with_same_measurement**,
  consistency_verifier_fails_when_minority_agree, ready_count_only_includes_active_and_attested (+make_instance,make_attested).
  **Multi-TEE coordination + consistency** → **aevor-execution::multi_tee should USE this** (compare-consolidate: execution has its
  own multi_tee — keep the union, one canonical).
- `runtime` (9) — default_standards_all_met, all_four_standards_independently_required, runtime_environment_is_compliant_by_default,
  runtime_environment_noncompliant_when_standards_missing, cross_platform_runtime_supports_check, cross_platform_runtime_can_include_all_five_platforms,
  tee_runtime_preserves_platform_and_measurement, **deterministic_execution_stores_seed_and_flag,
  deterministic_execution_different_seeds_are_different**. **TEE runtime (deterministic enclave execution)** — the actual TEE
  execution PoU relies on.
- `isolation` (9) — isolation_level_hardware_check, isolation_level_ordering, isolation_level_with_anti_snooping_is_strongest,
  memory_protection_full_is_protected, memory_protection_none_is_not_protected, isolation_boundary_establishes_active,
  secure_channel_establish, secure_channel_same_platform_detection, hardware_isolation_can_be_established_on_all_platforms.
  TEE isolation (memory protection, secure channels) — for Confidential objects.
- **Per-platform attestation gen + REAL verification (all 5):** `sgx/mod`(7)+`sgx/verify`(4: truncated/unsigned quotes rejected,
  **PCK chain requires pinned root**); `sev/mod`(7)+`sev/verify`(4: offsets, unsigned never verifies, oversized sig rejected);
  `nitro/mod`(7)+`nitro/verify`(6: **root_fingerprint is the published AWS value**, PCR registry, PCR8, user_data+freshness binding);
  `trustzone/mod`(6)+`trustzone/verify`(2: malformed tokens rejected, genuine token yields measurements);
  `keystone/mod`(6)+`keystone/verify`(5: **real_signature_chain_verifies**, wrong device key rejected). **Genuine per-platform
  cryptographic attestation verification** — a real capability to preserve + wire.
- `evidence` (5) — platform_tag_matches_the_variant, malformed_evidence_is_rejected_on_every_platform,
  platforms_needing_a_trust_root_refuse_without_one, evidence_round_trips_through_serde, produce_is_none_without_hardware.
  Attestation evidence (partially wired, 1 file).
- `anti_snooping` (5) — maximum_config_all_features_enabled, none_config_no_features, traffic_obfuscation_pads_short_messages,
  traffic_obfuscation_leaves_large_messages, side_channel_protection_levels. Anti-snooping (side-channel/traffic) — for Confidential.
- `registry` (5) — registry_is_platform_scoped, registry_allows_pinning_a_prefix_but_fails_closed_when_empty,
  policy_enforces_binding_freshness_and_registry, platforms_without_timestamps_skip_the_staleness_check (+enclave). **Trusted-measurement
  registry (fails closed)** — partially wired (1 file).
- `acceleration` (4) — detect_does_not_panic_on_any_platform, keystone_has_no_assumed_acceleration, preferred_cipher_without_aes_is_chacha,
  preferred_cipher_with_aes_is_aes_gcm. TEE crypto acceleration (⚠ overlaps aevor-crypto::acceleration — compare).
- `platform` (3) — supported_platforms_detect_does_not_panic, platform_detection_fails_gracefully_on_ci, generate_report_works_for_all_platforms.
  Platform abstraction.
- `lib` (7) — memory_limit_default_is_reasonable, attestation_constants_are_correct,
  **default_tee_instances_per_node_is_configurable_not_a_ceiling**, nitro_attestation_max_size_is_security_limit_not_throughput_ceiling,
  tee_error_variants_cover_all_failure_modes, platform_unavailable_error_names_the_platform, attestation_freshness_window_is_nonzero.

*Findings (aevor-tee):*
- ⚠⚠ **THE BIGGEST WIRING GAP: aevor-tee is a near-total ISLAND — ONLY `node` refs it (6: registry+evidence);
  ALL other crates have 0 `aevor_tee` refs** (consensus/execution/vm/move/zk/bridge/security/config/metrics/crypto
  all 0), despite ~12 crates having TEE functionality. **⭐ FULL INTERCONNECTION MAP to wire (verify each captured):**
  1. **`aevor-execution` → `aevor-tee::runtime` (CRITICAL, currently a hard gap):** the VM bytecode must execute
     INSIDE the enclave (deterministic `runtime`) and **produce an execution attestation** — today ComposedExecutor
     runs `AevorVm` OUTSIDE any TEE (0 refs), so no attestation is produced. **This is the core PoU flow: in-enclave
     execution → attestation.** Without it, "Proof of Uncorruption" has nothing to attest.
  2. **`aevor-tee::attestation` → `aevor-consensus`:** the execution attestation + 5-platform verification feeds the
     consensus/finality — replaces aevor-consensus's own attestation types.
  3. **`aevor-tee::multi_tee` ↔ `aevor-execution::multi_tee`:** consolidate to one multi-TEE coordinator (aevor-tee canonical).
  4. **`node` ← `aevor-tee`:** runtime, isolation (Confidential objects), anti_snooping, registry, evidence (expand the 6 refs).
  5. **`aevor-config::tee` → `aevor-tee`:** TeeConfig / PlatformPreference / TeeIsolationConfig / TeeServiceConfig configure it.
  6. **`aevor-security::{tee_integrity, cross_platform}` ↔ `aevor-tee`:** measurement-consistency + 5-platform consistency
     monitoring uses aevor-tee attestation (not its own).
  7. **`aevor-vm::tee_integration` → REMOVE into `aevor-tee`** (duplicate).
  8. **TEE access is a BYTECODE-level primitive (per §6.4m), NOT a Move-specific path:** the canonical bytecode ISA
     exposes TEE host-functions/opcodes (execute-in-enclave, request TEE service) that the EXECUTION layer routes to
     aevor-tee (this is interconnection #1). `aevor-move::tee_extensions` is just the **Move frontend's surface syntax
     that LOWERS to those bytecode TEE primitives** — every frontend (Move, Rust eDSL, WASM) exposes the same
     capability by compiling to the shared IR→bytecode; none calls aevor-tee directly. **⚠ IMPORTANT distinction (do
     NOT conflate): object-level PRIVACY (the 5 PrivacyLevels incl. the native SecretShared 5th level) is a CORE/RUST
     property of objects (`aevor-core::privacy`, the object data model) — NOT a bytecode primitive. The execution/TEE
     layer ENFORCES it (Confidential → run in TEE; SecretShared → secret-share across parties), but the privacy
     property lives in Rust. Only the TEE-execute + dApp-level-MPC invocations are bytecode/host primitives.**
  9. **MPC — TWO modes (§6.4g/h), at DIFFERENT levels:** (A) **dApp-level MPC** (`aevor-zk::mpc`, arbitrary
     computation) is invoked **via the VM/bytecode** (a bytecode/host primitive, exposed to all frontends) — and
     `TeeEnhancedMpc` runs that in aevor-tee. (B) **native object-level MPC = the SecretShared 5th PrivacyLevel** is
     **CORE/RUST** (`aevor-core::privacy` — object state secret-shared, part of the codebase's object model, NOT the
     VM); execution/TEE enforce it. Keep both modes distinct.
  10. **`aevor-bridge` → `aevor-tee`:** TEE-secured cross-chain (from §6.4l).
  11. **`aevor-crypto::attestation` ↔ `aevor-tee`:** crypto signing layered under aevor-tee (consolidate attestation; keep crypto Nitro/attestation superset).
  12. **`aevor-metrics::tee` → `aevor-tee`:** TEE metrics (attestation latency, execution overhead) collected from aevor-tee.
  13. **`aevor-tee::service` (TEE-aaS) → node/`aevor-api`:** expose TEE compute services (allocation/QoS/health) via the API.
  14. `aevor-core::tee` → aevor-tee (correct direction: aevor-tee builds on core primitives; core doesn't ref tee — fine).
- ✅ **TEE-as-a-Service EXISTS** (`service`, 24 tests: allocation/QoS/health/mesh/cross-network/enterprise/federated) — corrects
  my earlier "absent" flag. Unwired → wire it.
- ✅ **Genuine per-platform attestation verification** (SGX PCK+pinned-root, Nitro AWS-root+PCR-registry, Keystone signature-chain,
  SEV, TrustZone) — real capability, not stubs.
- ⚠ **Attestation consolidation (compare-superset):** aevor-tee::attestation = canonical (real 5-platform verify) → wire consensus to
  it; aevor-consensus::attestation = collection/policy (keep); aevor-crypto::attestation = crypto signing (layer); aevor-core::tee =
  primitives. **multi_tee:** aevor-execution should use aevor-tee::multi_tee (consolidate the two). **acceleration:** overlaps aevor-crypto.
- **Scaling alignment:** 5-platform behavioral consistency = multi-TEE correctness (the "identical results across platforms"); TEE-aaS
  = TEE compute capability; runtime = deterministic enclave execution; `tee_instances_per_node` "configurable not a ceiling" +
  `throughput_rps` "measurement not ceiling" = scaling (more TEE instances = more parallel confidential execution). This is the PoU foundation.
- **Captured (§6):** ⭐ **wire aevor-tee → aevor-consensus (real attestation) + aevor-execution (multi_tee) + node (runtime/isolation)** —
  the PoU-foundation wiring; wire TEE-aaS (service); consolidate attestation (tee canonical) + multi_tee (tee canonical) + acceleration
  (vs crypto). e2e-to-add (CRITICAL): consensus-verifies-real-tee-attestation-per-platform (all 5), multi-tee-consistency-majority,
  tee-service-allocation-QoS-failover, tee-runtime-deterministic-execution, anti-snooping, registry-fails-closed. Index: **Part 3/9 TEE**
  (5 platforms, attestation, TEE-aaS, isolation, anti-snooping, runtime) — headline (PoU foundation).

**☑ `aevor-wallet` (12 tests, 1 file) — WIRING AUDITED: the clean user-facing wallet (Wallet + Keystore);
WIRED to aevor-crypto (the 3 schemes); used by aevor-cli. No orphans/dups. This is Subject 1.** lib.rs:
"key custody, address derivation, transaction construction" — the bottom of the user-facing stack.
**Correction to earlier framing: the e2e does NOT use aevor-wallet** (0 refs — the e2e signs via
`aevor-crypto` directly); aevor-wallet is the CLI/user-facing wallet (cli 1 ref). Two types: `Wallet`
(in-memory keypair + address + nonce; from_seed/from_secret_bytes/sign_transaction/sign_prepared) +
`Keystore` (encrypted, passphrase-protected key storage).

*All 12 tests 1×1:*
- address_is_deterministic_from_the_seed, generated_wallets_are_distinct — address derivation.
- signing_advances_the_nonce_and_commits_to_the_sender, nonce_can_be_resynchronised_with_the_chain — nonce mgmt.
- debug_never_reveals_the_seed, keystore_never_stores_the_seed_in_plaintext — secret protection.
- every_scheme_signs_verifiably_and_is_distinct, schemes_produce_distinct_addresses, scheme_names_round_trip —
  **the 3 schemes (Ed25519 / ML-DSA-65 / Hybrid), via aevor_crypto::agility::Signer.** ✅ matches the e2e wallet schemes.
- post_quantum_and_hybrid_identities_survive_a_keystore_round_trip, keystore_round_trips_and_rejects_a_wrong_passphrase,
  tampering_with_the_keystore_is_detected — **encrypted keystore** (passphrase-protected, tamper-detected, wrong-passphrase rejected).

*Findings (aevor-wallet):*
- ☑ **Clean, focused, well-tested** — Wallet (keypair/address/nonce/sign, 3 schemes) + Keystore (encrypted). No orphans, no dups.
- ✅ **WIRED to aevor-crypto** (agility/ml_dsa/hybrid/ed25519 — the 3 schemes); **used by aevor-cli** (1 ref).
- **This is Subject 1** (a canonical doc exists: 32_SUBJECT_1_WALLET.md). The **submission path (wallet → sign → aevor-api →
  node) is Subject 2** — the wallet constructs+signs; wiring it to the API/node submission is the Subject-2 work.
- **Scaling alignment:** N/A (a user-facing wallet primitive, not a scaling mechanism); it's the base of the user stack.
- **Captured (§6):** wire the wallet into the CLI→api→node submission path (Subject 2); e2e-to-add: wallet-sign-submit-via-api
  (the wallet itself is well unit-tested; the e2e currently signs via crypto directly). Index: Part 3 (SDK/wallet + keystore).

**◐ `aevor-cli` (28 tests, 13 modules) — WIRING AUDITED: an admin CLI shell; `keys` wired to aevor-wallet;
the node-interaction commands are command SCAFFOLD without RPC (aevor-client 0, aevor-api 0 refs). Confirms
the Subject-2 gap.** lib.rs: "Infrastructure Administration" — node ops, validator mgmt, network config,
governance (an ADMIN CLI for operators, not a user-tx CLI). Has RPC endpoint config (http://localhost:8731,
testnet/devnet URLs) but **does not use aevor-client/aevor-api** → the RPC path is unwired.

*WIRED:*
- `keys` (2) — key_info_carries_the_public_identity_only, passphrase_is_required_from_the_environment. **Uses
  `aevor_wallet::{Keystore, Scheme, Wallet}`** (generate by scheme, info shows public identity only, passphrase
  from env). ✅ genuinely wired to the wallet (Subject 1).

*SHELL / command scaffold (parse args + define output; NOT connected to a node — Subject 2):*
- `node` (3) — start_args_default_mode_full, stop_args_force_flag, upgrade_args_optional_version. Node-op command args (no RPC).
- `validator` (3) — validator_monitor_default_not_jailed, validator_monitor_jailed_flag, validator_monitor_attestation_count.
  Validator-monitor display (no live data).
- `status` (1) — status_command_variants_exist. Status command scaffold (needs RPC).
- `governance` (1) — governance_status_stores_counts. Governance command scaffold.
- `tee` (1) — tee_status_display_fields. TEE status display scaffold.
- `network` (1) — network_admin_config_stores_max_peers. Network-admin config command.
- `context` (3) — network_context_stores_network_and_endpoint, cli_context_no_confirm_flag, auth_context_optional_api_key.
  Network/CLI/auth context (endpoint + api-key config).
- `config` (2) — cli_config_set_variant, cli_config_export_variant. CLI config set/export.
- `output` (4) — output_format_from_str, output_format_default_is_human, output_writer_quiet_suppresses_output,
  output_writer_not_quiet. Output formatting (human/json, quiet). `main` (5) / `args` — entry + argument parsing. `lib` (2).

*Findings (aevor-cli):*
- ◐ **`keys` wired to aevor-wallet; the rest is a command shell without RPC** (aevor-client 0, aevor-api 0) — the
  commands parse args + define output structure but don't reach a node.
- ⚠ **CONFIRMS the Subject-2 gap** — the interface layer (CLI → aevor-api / aevor-client → node) is unwired end-to-end:
  aevor-api (surface shell), aevor-client (unwired RPC client), aevor-cli (admin shell) all await the RPC wiring. **This
  is the same Subject-2 gap seen from the api/client side.**
- ✅ **Well-structured scaffold** — clean command tree (node/validator/keys/governance/tee/status/network), config/context/
  output infra, wallet-backed keys. No orphans/dups; it's genuinely-needed tooling awaiting connection.
- **Scaling alignment:** N/A (operator tooling, not a scaling mechanism).
- **Captured (§6):** **Subject 2 — wire aevor-cli → aevor-api/aevor-client → node** (status/validator/governance/tee/node
  commands reach a running node; keys already wired). e2e-to-add: cli-keys-generate (wallet-wired), cli-query-status-via-rpc,
  cli-submit-via-rpc (when Subject 2 lands; no CLI e2e today). Index: Part 3 (tooling/CLI — admin commands + operator ops).

**◐ `node` (74 unit tests + 42 e2e, 21 modules) — WIRING AUDITED (LAST CRATE): the final integration
point; the `engine` IS the wired core (confirms the whole review); owns NodeServer, selective MerkleBackend,
PARALLEL_CONFLICT_THRESHOLD. Confirms the TEE + network gaps at the integration level. `sharding` = a further
horizontal-scaling capability.** lib.rs: "Complete System Orchestration" — assembles all crates into a
production node.

*⭐ THE WIRED CORE (the `engine` — 0 unit tests, exercised by the 42 e2e — confirms exactly the crates the review found wired):*
- `engine` imports: **aevor_consensus** (ConsensusEngine, AttestationCollection, SlashingEvidence), **aevor_core**
  (block, SecurityLevel, **economics intrinsic_gas/FeePolicy/DEFAULT_GAS_PER_BYTE/DEFAULT_INTRINSIC_TX_GAS**, primitives,
  PrivacyLevel, storage Merkle types), **aevor_crypto** (agility verify_transaction, Blake3, **bls aggregate/BlsAggregator**,
  Ed25519/Bls keys), **aevor_dag** (dependency ReadWriteSet, macro_dag BlockOrdering/LaneAssignment), **aevor_execution**
  (ComposedExecutor), **aevor_storage** (LogBackend, MerkleProver). ⚠ **NOT imported: `aevor_tee` (confirms the PoU
  attestation gap) and `aevor_network` (the node uses its OWN NodeServer/transport).** **`MerkleBackend {Sorted, Sparse}`
  (engine:122) + `PARALLEL_CONFLICT_THRESHOLD` live here** — the selective Merkle + the benchmark-tunable threshold.
- `server` (0 unit) — **`NodeServer` = real `std::net::TcpListener` RPC** — the e2e's real TCP transport.

*WIRED node modules (unit-tested):*
- `subnet` (11) — mainnet_prices_gas_at_the_canonical_fee_config, feeless_charges_nothing, fee_public_pins_the_price,
  with_fee_config_shares_mainnet_or_brings_its_own_or_none, flat_fee_pins_price_and_disables_adjustment,
  per_tx_fee_is_capped_by_the_transactions_max_gas_price, permissioned_admits_only_permitted, privacy_baseline_is_a_minimum,
  from_config_maps_feeless_permissioned_and_privacy, from_config_enables_mainnet_fee_model_when_fees_on,
  from_config_rejects_unknown_privacy_level. **Multi-subnet deployment: fee models (mainnet/feeless/flat/public),
  permissioned membership, privacy-baseline** — deployment flexibility.
- `validator` (6) — validator_starts_in_initializing_state, activate_from_initializing_succeeds, activate_from_active_fails,
  orchestrator_without_consensus_is_inactive, orchestrator_with_active_consensus_is_active, orchestrator_with_inactive_consensus_is_not_active.
  Validator lifecycle (initializing→active) tied to consensus.
- `sharding` (8) ⭐ — monolithic_owns_everything, assignment_is_deterministic_and_bounded, shards_partition_the_space_disjointly,
  exactly_one_shard_is_responsible_for_any_transaction, coordinator_is_the_shard_of_the_lowest_written_object,
  cross_shard_classification (+obj,acct). **Horizontal state/execution SHARDING** (deterministic object→shard, disjoint
  partitions, cross-shard coordinator = shard of lowest-written-object) — currently **monolithic mode**; a FURTHER scaling
  dimension on top of intra-block parallelism.
- `compute` (5) — detects_at_least_one_thread, cpu_backend_counts_passes_in_parallel, profile_selects_cpu_by_default,
  no_accelerator_detected_by_default, accelerator_backend_is_functional_via_fallback. **Compute-resource abstraction**
  (CPU/accelerator, **parallelism_degree**) — ties to the parallel execution.
- `pipeline` (4) — finality_trails_application_by_depth, drain_finalizes_remaining_in_order,
  depth_one_finalizes_each_round_immediately_behind (+outcome). Application→finality depth pipeline.
- `orchestrator` (7) — orchestrator_new_rejects_empty_network/accepts_valid_config, orchestrator_start_returns_handle,
  orchestrator_config_from_node_config, node_handle_shutdown_succeeds, node_mode_display (+config). Node coordinator.
- `health` (6) — health_checker_all_healthy/one_degraded/any_unhealthy_is_unhealthy, readiness_probe_fails_if_any_unhealthy/
  passes_with_degraded (+sub). Health + readiness probes.
- `shutdown` (5) — shutdown_reason_display, shutdown_sequence_order_is_reversed, shutdown_sequence_count,
  execute_returns_state_preservation, graceful_shutdown_all_reasons_succeed. Graceful shutdown (reversed order, state preserved).
- `config` (4) — node_config_default_network_is_mainnet, validator_config_default_no_key_file, archive_config_default_zero_storage,
  light_node_config_default_no_checkpoint. Node config.
- `init` (3) — run_all_empty_returns_zero_steps, run_all_counts_added_steps, default_initializer_has_no_steps. Init steps.
- `archive` (3) — archive_node_starts_not_running/start_sets_running/double_start_fails. Archive (history) node.
- `light_node` (2) — light_node_with_checkpoint, light_node_without_checkpoint_syncs_from_genesis. **Light client** (checkpoint sync).
- `full_node` (2) — full_node_starts_not_running/start_sets_running. Full node.
- `transport` (2) — broadcast_reaches_every_peer_but_not_the_sender, sample_lane. Node broadcast + lanes.
- `process` (1) — signal_receiver_type_exists. `network` (1) — lane_wire_round_trip. `main` (7) — entry. `lib` (3).

*Findings (node):*
- ⭐ **The `engine` IS the wired core — confirms the entire review's wired/unwired split.** It wires consensus + core
  (economics/privacy) + crypto (verify/hash/BLS) + dag (ReadWriteSet + macro_dag lanes) + execution (ComposedExecutor) +
  storage (LogBackend + MerkleProver), exercised by the 42 e2e. This is the canonical scaling path.
- ⚠⚠ **Confirms the two biggest gaps at the integration level:** the engine imports **NO `aevor_tee`** (the PoU
  attestation gap — the integration point itself doesn't wire TEE) and **NO `aevor_network`** (uses its own NodeServer/
  transport, not the full network stack). These are exactly §6.4(z) + §6.4(y).
- ✅ **Selective `MerkleBackend` (Sorted/Sparse) + `PARALLEL_CONFLICT_THRESHOLD` confirmed in the engine** — the scaling params.
- ⭐ **`sharding` = a further horizontal-scaling capability** (deterministic object→shard, disjoint partitions, cross-shard
  coordination) — currently monolithic; wire sharded mode as scaling BEYOND intra-block parallelism.
- ✅ **Production-ready node**: subnet (fee/permission/privacy models), validator lifecycle, node modes (full/light/archive),
  compute (parallelism), orchestrator/health/shutdown/init — genuine node operations. No orphans/dups.
- **Scaling alignment (the node is where scaling converges):** the engine = the wired parallel core; `sharding` = horizontal
  scaling (further enhancement); selective Merkle + tunable threshold = tuned scaling; `compute` parallelism_degree =
  compute-resource scaling; `light_node` = light-client scaling; `subnet` = multi-subnet deployment.
- **Captured (§6):** wire aevor_tee (engine's missing PoU attestation) + aevor_network (full stack vs own transport);
  wire sharded mode (horizontal scaling); the threshold benchmark (§6.4x). e2e-to-add: sharded-mode-cross-shard,
  light-node-checkpoint-sync, subnet-fee-models, multi-node-consensus (multi-validator), consensus-uses-real-tee-attestation.
  Index: **Part 10/11 node operations** (30_NODE_OPERATIONS_GUIDE.md exists — expand with engine wiring map + sharding + subnets).

