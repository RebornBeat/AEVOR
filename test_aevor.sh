#!/usr/bin/env bash
# =============================================================================
# AEVOR — Verification Suite
#
# The canonical pre-release gate: run before tagging a devnet/testnet build or
# promoting to beta-mainnet. Verifies the finalized workspace the way CI should.
#
#   bash test_aevor.sh            # full suite
#   bash test_aevor.sh --quick    # skip clippy
#   bash test_aevor.sh --bench    # include throughput benchmarks
#
# Exit code is non-zero if any gate fails.
# =============================================================================
set -uo pipefail

AEVOR_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$AEVOR_DIR" || exit 1
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

QUICK=0; BENCH=0
for arg in "$@"; do
  case "$arg" in
    --quick) QUICK=1 ;;
    --bench) BENCH=1 ;;
    *) echo "unknown option: $arg"; exit 2 ;;
  esac
done

PASS=0; FAIL=0
RED='\033[0;31m'; GREEN='\033[0;32m'; YEL='\033[1;33m'; BLU='\033[0;34m'; NC='\033[0m'
banner() { echo -e "\n${BLU}[$1] $2${NC}"; printf '%.0s-' {1..64}; echo; }
ok()   { echo -e "  ${GREEN}PASS${NC}  $1"; PASS=$((PASS+1)); }
bad()  { echo -e "  ${RED}FAIL${NC}  $1"; FAIL=$((FAIL+1)); }
note() { echo -e "  ${YEL}note${NC}  $1"; }

# The workspace is verified on stable.
CARGO="cargo +stable"

echo "============================================================"
echo "  AEVOR Verification Suite — $(date -u '+%Y-%m-%d %H:%M:%SZ')"
echo "============================================================"

banner 1 "Environment"
if $CARGO --version >/dev/null 2>&1; then ok "$($CARGO --version)"; else bad "cargo +stable unavailable"; exit 1; fi
DISK=$(df -BG --output=avail / 2>/dev/null | tail -1 | tr -dc '0-9')
if [ "${DISK:-0}" -ge 3 ]; then ok "disk headroom ${DISK}G"; else note "low disk (${DISK}G) — run 'cargo clean' if builds fail"; fi

banner 2 "Build"
if $CARGO build -p node >/dev/null 2>&1; then ok "node builds"; else bad "node build"; $CARGO build -p node 2>&1 | grep -E '^error' | head -5; fi

# Per crate, not whole-workspace: a workspace run is slow and hides which crate broke.
#
# ALL 23 CRATES + node. The gate previously ran only 11 crates, which hid ~700 tests
# across the 12 "ungated" crates (aevor-vm, aevor-client, aevor-zk, aevor-config,
# aevor-security, aevor-ns, aevor-governance, aevor-bridge, aevor-move, aevor-faucet,
# aevor-metrics, aevor-api). Every crate is gated now so no regression can land unseen
# in a crate that is built-but-not-yet-wired. (Index ADD-9 / the review's gate-gap finding.)
banner 3 "Library tests"
TOTAL_TESTS=0
for crate in \
  aevor-core aevor-crypto aevor-storage aevor-dag aevor-execution aevor-consensus \
  aevor-network aevor-tee aevor-wallet aevor-cli \
  aevor-vm aevor-client aevor-zk aevor-config aevor-security aevor-ns \
  aevor-governance aevor-bridge aevor-move aevor-faucet aevor-metrics aevor-api \
  node; do
  OUT=$($CARGO test -p "$crate" --lib 2>&1)
  if echo "$OUT" | grep -q "test result: ok"; then
    N=$(echo "$OUT" | grep -oE '[0-9]+ passed' | head -1 | grep -oE '[0-9]+')
    TOTAL_TESTS=$((TOTAL_TESTS + ${N:-0}))
    ok "$crate — ${N:-0} tests"
  else
    bad "$crate library tests"
    echo "$OUT" | grep -E "^(error|FAILED|failures)" | head -5
  fi
done
ok "library tests total: $TOTAL_TESTS"

# The consensus contract: settlement, multi-lane rounds, double-spend defenses,
# attestation binding, sharding, and the live network round.
banner 4 "End-to-end (consensus contract)"
OUT=$($CARGO test -p node --test end_to_end 2>&1)
if echo "$OUT" | grep -q "test result: ok"; then
  N=$(echo "$OUT" | grep -oE '[0-9]+ passed' | head -1 | grep -oE '[0-9]+')
  ok "end-to-end — ${N:-0} tests"
else
  bad "end-to-end suite"; echo "$OUT" | grep -E "FAILED|panicked" | head -10
fi

# Named explicitly so a regression in any of them is unmistakable in the log.
banner 5 "Security invariants"
for t in \
  cross_lane_object_double_spend_is_rejected \
  cross_lane_same_account_settlement_is_rejected \
  duplicate_transaction_set_across_lanes_is_rejected \
  lane_not_forking_from_round_base_is_rejected \
  tampered_lane_balance_delta_is_rejected \
  lane_cannot_be_attributed_to_a_victim_validator \
  corruption_detection_produces_slashing_evidence
do
  if $CARGO test -p node --test end_to_end "$t" 2>&1 | grep -q "test result: ok"; then
    ok "$t"
  else
    bad "$t — SECURITY REGRESSION"
  fi
done

banner "5b" "Attestation soundness (Proof of Uncorruption)"
# The PoU chain: execution runs INSIDE an enclave and emits an attestation bound to
# its outcome; only a verified, fresh, outcome-bound attestation may add finality
# weight. Each of these is named so a regression is unmistakable — a failure here
# means Proof of Uncorruption can be bypassed.
for t in \
  enclave::tests::a_different_flow_for_the_same_outcome_changes_the_digest \
  enclave::tests::an_attestation_does_not_verify_against_a_substituted_flow \
  enclave::tests::a_supplied_flow_is_bound_into_the_attested_digest \
  enclave::tests::in_enclave_execution_produces_an_attestation \
  enclave::tests::every_platform_can_produce_a_verifiable_execution_attestation \
  enclave::tests::an_attestation_cannot_be_replayed_against_a_different_outcome \
  enclave::tests::tampering_with_the_bound_digest_is_rejected \
  enclave::tests::tampering_with_the_measurement_after_sealing_is_rejected \
  enclave::tests::a_zero_measurement_is_rejected_even_if_sealed \
  enclave::tests::a_zero_nonce_attestation_is_never_produced \
  enclave::tests::conflict_rejection_still_applies_inside_the_enclave
do
  if $CARGO test -p aevor-execution --lib "$t" 2>&1 | grep -q "test result: ok"; then
    ok "$t"
  else
    bad "$t — POU SOUNDNESS REGRESSION"
  fi
done
for t in \
  pou::tests::a_verified_outcome_bound_attestation_is_counted \
  pou::tests::all_five_platforms_can_contribute_weight \
  pou::tests::an_attestation_for_a_different_outcome_adds_no_weight \
  pou::tests::a_forged_report_adds_no_weight \
  pou::tests::a_stale_report_adds_no_weight \
  pou::tests::a_degenerate_measurement_adds_no_weight_even_if_sealed \
  pou::tests::a_validator_cannot_inflate_weight_by_resubmitting \
  pou::tests::a_round_of_only_unverifiable_attestations_never_finalizes \
  pou::tests::an_enclave_below_the_configured_min_svn_adds_no_weight
do
  if $CARGO test -p aevor-consensus --lib "$t" 2>&1 | grep -q "test result: ok"; then
    ok "$t"
  else
    bad "$t — POU SOUNDNESS REGRESSION"
  fi
done

for t in \
  multi_tee::tests::consistency_verifier_majority_with_same_measurement \
  multi_tee::tests::consistency_verifier_fails_when_minority_agree \
  multi_tee::tests::all_agree_is_unanimity_not_majority \
  multi_tee::tests::a_divergent_multi_tee_result_has_no_agreed_hash \
  runtime::tests::deterministic_execution_stores_seed_and_flag \
  registry::tests::registry_allows_pinning_a_prefix_but_fails_closed_when_empty \
  registry::tests::policy_enforces_binding_freshness_and_registry \
  anti_snooping::tests::traffic_obfuscation_pads_short_messages \
  attestation::tests::tampering_with_measurement_after_sealing_is_rejected \
  attestation::tests::zero_measurement_is_rejected_even_if_sealed \
  nitro::verify::tests::the_nitro_root_pin_has_exactly_one_definition \
  nitro::verify::tests::the_nitro_root_pin_matches_the_aws_published_value \
  service::tests::mesh_coordinator_failover_excludes_unreachable \
  service::tests::qos_policy_satisfied_when_quality_meets_thresholds
do
  if $CARGO test -p aevor-tee --lib "$t" 2>&1 | grep -q "test result: ok"; then
    ok "$t"
  else
    bad "$t — POU SOUNDNESS REGRESSION"
  fi
done

banner 6 "TEE attestation (all platforms)"
OUT=$($CARGO test -p aevor-tee 2>&1)
if echo "$OUT" | grep -q "test result: ok"; then
  N=$(echo "$OUT" | grep -oE '[0-9]+ passed' | head -1 | grep -oE '[0-9]+')
  ok "aevor-tee — ${N:-0} tests (Nitro / SGX / SEV-SNP / TrustZone / Keystone)"
else
  bad "aevor-tee"; echo "$OUT" | grep -E "FAILED|panicked" | head -5
fi

banner 6b "Wallet and key-management end-to-end"
BIN="target/release/aevor"
if [ ! -x "$BIN" ]; then $CARGO build -p aevor-cli --release >/dev/null 2>&1; fi
if [ -x "$BIN" ]; then
  TMPKS=$(mktemp -d)
  export AEVOR_KEYSTORE_PASSPHRASE="verification-suite-passphrase"
  if $BIN keys generate --keystore-out "$TMPKS/k.json" >/dev/null 2>&1 && [ -f "$TMPKS/k.json" ]; then
    ok "keys generate writes a keystore"
  else
    bad "keys generate"
  fi
  if grep -q argon2id "$TMPKS/k.json" 2>/dev/null; then ok "keystore is encrypted (argon2id)"; else bad "keystore encryption"; fi
  A1=$($BIN keys export --keystore "$TMPKS/k.json" 2>/dev/null)
  if [ -n "$A1" ]; then ok "keys export recovers the identity"; else bad "keys export"; fi
  # Every scheme the transaction layer accepts must be usable for custody —
  # classical, post-quantum, and hybrid.
  for SCHEME in ed25519 ml-dsa-65 hybrid; do
    if $BIN keys generate --algorithm "$SCHEME" --keystore-out "$TMPKS/$SCHEME.json" >/dev/null 2>&1; then
      GOT=$($BIN keys export --keystore "$TMPKS/$SCHEME.json" 2>/dev/null | grep -c address)
      if [ "${GOT:-0}" -ge 1 ]; then ok "$SCHEME: generate + recover"; else bad "$SCHEME: recovery"; fi
    else
      bad "$SCHEME: generate"
    fi
  done
  if $BIN keys generate --algorithm rsa --keystore-out "$TMPKS/x.json" >/dev/null 2>&1; then
    bad "an unknown scheme was ACCEPTED"
  else
    ok "unknown scheme rejected"
  fi
  if AEVOR_KEYSTORE_PASSPHRASE=wrong-passphrase $BIN keys export --keystore "$TMPKS/k.json" >/dev/null 2>&1; then
    bad "wrong passphrase was ACCEPTED — security regression"
  else
    ok "wrong passphrase rejected"
  fi
  rm -rf "$TMPKS"
else
  bad "aevor binary unavailable"
fi

if [ "$QUICK" -eq 0 ]; then
  banner 7 "Clippy (lib + tests must be zero-warning)"
  for pkg in node aevor-tee; do
    OUT=$($CARGO clippy -p "$pkg" --lib --tests 2>&1 | grep -E "^(warning|error)" | grep -v "generated .* warning")
    if [ -z "$OUT" ]; then ok "$pkg — clippy clean"; else bad "$pkg — clippy"; echo "$OUT" | head -5; fi
  done
else
  note "clippy skipped (--quick)"
fi

if [ "$BENCH" -eq 1 ]; then
  banner 8 "Throughput"
  note "wall-clock varies on shared cores; economics are deterministic and must not move"
  $CARGO test -p node --test benchmarks bench_full_pipeline -- --ignored --nocapture 2>&1 \
    | grep -E "PRODUCE|VERIFY|base fee|fee/tx" | sed 's/^/  /'
  $CARGO test -p node --test benchmarks bench_state_sharding_scaling -- --ignored --nocapture 2>&1 \
    | grep -E "^[[:space:]]+[0-9]+ \|" | sed 's/^/  /'
else
  note "benchmarks skipped (use --bench)"
fi

echo
echo "============================================================"
if [ "$FAIL" -eq 0 ]; then
  echo -e "  ${GREEN}ALL GATES PASSED${NC}  ($PASS checks)"
  echo "  Build is eligible for devnet/testnet promotion."
else
  echo -e "  ${RED}$FAIL GATE(S) FAILED${NC}  ($PASS passed)"
  echo "  Do NOT promote this build."
fi
echo "============================================================"
exit $((FAIL > 0))
