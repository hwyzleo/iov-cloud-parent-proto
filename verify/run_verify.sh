#!/usr/bin/env bash
# =============================================================================
# run_verify.sh — PAR-PROTO-DSN-CR-002..014 verification harness
#
# Reproduces the release gates runnable here:
#   1. Maven reactor build (Java generation)            — gate 5 (Java)
#   2. buf lint on all modules                          — gate 1
#   3. Donor parity (common: schema-equal; fota: CR-005 touched files extend
#      the donor, untouched files byte-identical)       — acceptance #1 (CR-002)
#   4. Provenance SHA-256 vs committed sources/descriptors — gate 9 (CR-002/003/005)
#   5. Descriptor determinism (regenerate + compare)     — gate 3 (incl. ota)
#   6. PayloadType registry ↔ descriptor full-name        — gate 8
#   7. Java golden producer (reference bytes)             — cross-language contract
#   8. VAGW contract check + golden producer (CR-003/CR-013) — gates 2/3,
#      acc. #1/#2/#3; field-1 absent vs explicit empty presence vectors
#   9. CR-005 fota contract (old fields intact + additions + tri-state + compat)
#   10. canonicalization-v2 test vectors (bundle + invariants)  — §10.3
#   11. swinv deprecated + VAGW dep tree + raw Envelope bytes unchanged — §10.1.5/§10.4
#   12. CR-005 golden producer (MULTI_TARGET fota bytes)
#   13. CR-006 keyprov contract check (descriptor + generated class + §4.3/§4.4
#       gates + §5 sensitivity scan)                     — gates 2/3/4/8
#   14. CR-006 keyprov golden producer (6 payloads + Envelope wrapping) — acc. #1/#2
#   15. CR-007 keyprov ECDH-ES v1 contract check + golden producer (deterministic
#       parameters, envelopeDigest/AAD/KCV/proofInput, envelope v1 payloads)
#                                                        — CR-007 §4/§5/§7/§9 1-3
#   16. CR-007 keyprov integration check (relay byte-for-byte + additive downgrade
#       + capability negotiation + replay)               — CR-007 §8/§9 5-7
#   17. CR-008 keyprov import attestation golden producer (proofInputV1 vectors +
#       CR-008 ack with fields 10/11 + P1363 low-S placeholder) — CR-008 §3/§4/§5
#   18. CR-008 keyprov integration check (relay + additive downgrade + fail-closed
#       unknown/legacy algorithm + P1363 format/range + proofInputV1 binding)
#   19. CR-009 authoritative vector bundle producer (verify/keyprov-ecdh-es-p256-v1:
#        9-field wireDigestInput/wireEnvelopeDigest + 10-segment canonical AAD +
#        proofInputV1 + boundary/negative vectors + manifest)
#                                                        - CR-009 §2/§4, REQ-009-4
#   20. CR-009 vector check (bundle integrity + boundary vectors + negatives +
#        CR-007/008 golden regression)                   - CR-009 §2/§4, REQ-009 acc.
#                                                        — CR-008 §3/§4/§5/§9
#   21. CR-010 lifecycle bundle integrity (keyprov-lifecycle-kl1-v1: SHA256SUMS + 57
#        sub-cases + JSON hash 5226b927... + LC01..LC24 groups)  - CR-010 §8.6.3/§8.6.5
#   22. CR-010 Java reference model (pure decision functions 57/57 + CI report
#        {case_id, input_hash, expected_hash, actual_action, counters, pass})
#                                                        - CR-010 §8.6.4
#   23. CR-011 download-progress golden producer + manifest/provenance hash
#        (STARTED/PROGRESS/COMPLETED/RESET_OFFSET/unknown enum/unknown field/uint64
#         high bit + CURRENT/LATE_OBSERVATION/DUPLICATE/CONFLICT/REJECTED, source
#         aggregate, DescriptorSet, old golden bytes zero-change) - CR-011 §7/§8, §11
#   24. CR-011 download acceptance semantics reference model (legality, idempotency,
#        second unique key, current/late, byte monotonicity, scoped/expiring grants,
#        object boundary, completion boundary, sampling, time, unknown enum, and the
#        machine-readable 20-reason deny registry)       - CR-011 §6/§11
#  25. CR-012 RVO contract (package/Java options/field numbers/types/presence/enums,
#        common Envelope boundary, RVO PayloadType+direction registry, reason_code
#        registry)                                       - CR-012 §4/§6/§7.2, §15.4
#  26. CR-012 RVO golden producer + manifest hash (five payloads, wire compatibility,
#        optional tri-state, Envelope empty device_id + VAGW rewrite pair) and
#        pre-CR-012 golden byte zero-change                - CR-012 §7.1, §15.4
#  27. CR-012 RVO integration reference model (TSP->VAGW->TBOX downlink, device_id
#        single-field rewrite, uplink byte-for-byte relay, payload fail-closed subset,
#        out-of-registry reason_code preservation)         - CR-012 §5/§7.1, §15.2
#  28. CR-013/CR-014 VAGW delivery profile registry (two explicit transport profiles, exact
#        stage vocabulary, conditional original_message_id presence, single JSON
#        extension, FOTA/RVO reference validators, EX-01 tolerance; CR-014 also
#        asserts the FOTA Topic is exactly vagw.fota.delivery and never the retired value)
#                                                          - CR-013 §4.3/§4.4, §16
#                                                          - CR-014 §4/§7
#  29. CR-013 RVO JSON fixtures (6 positive / 14 negative incl. missing/empty id,
#        FOTA-only stage, prefix variant, forbidden non-Proto keys; SHA256SUMS
#        pinned)                                             - CR-013 §4.4/§7, §16.3
#   (buf breaking runs in CI against the previous release tag — first release
#    establishes an empty baseline and is documented in provenance.)
#
# Requires: mvn, java 17, shasum.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
PB_JAR="${HOME}/.m2/repository/com/google/protobuf/protobuf-java/3.25.5/protobuf-java-3.25.5.jar"
FAILURES=0

step()  { echo; echo "━━━ [$1/29] $2 ━━━"; }
fail()  { echo "  ✗ $1"; FAILURES=$((FAILURES+1)); }
pass()  { echo "  ✓ $1"; }

# ---- 1. Maven reactor build (Java generation) ------------------------------
step 1 "Maven reactor build (Java generation)"
if mvn -q clean install -DskipTests >/dev/null 2>&1; then
  pass "mvn clean install (proto-vmd, common, fota, vagw, keyprov, rvo)"
else
  fail "mvn clean install"
fi

# ---- 2. buf lint (all active modules) -------------------------------------
# NOTE: iov-cloud-proto-vmd (deprecated legacy swinv) is intentionally NOT linted:
# CR-005 §8 freezes its enums/fields (no rename / no reuse), so its pre-existing
# ENUM_VALUE_PREFIX violations are tolerated until the separate compat-cleanup CR.
step 2 "buf lint (STANDARD) on active modules"
if command -v buf >/dev/null 2>&1; then
  if buf lint iov-cloud-proto-vehicle-common/src/main/proto >/dev/null 2>&1 \
     && buf lint iov-cloud-proto-fota/src/main/proto >/dev/null 2>&1 \
     && buf lint iov-cloud-proto-vagw/src/main/proto >/dev/null 2>&1 \
     && buf lint iov-cloud-proto-keyprov/src/main/proto >/dev/null 2>&1 \
     && buf lint iov-cloud-proto-rvo/src/main/proto >/dev/null 2>&1; then
    pass "buf lint common + fota + vagw + keyprov + rvo"
  else
    fail "buf lint common + fota + vagw + keyprov + rvo"
  fi
else
  echo "  (buf not installed — gate enforced in CI)"
fi

# ---- 3. Donor parity -------------------------------------------------------
# common/envelope.proto is compared by SCHEMA (descriptor without SourceCodeInfo).
# FOTA: CR-005 extends types/task/execution (canonical PAR-PROTO extensions); the
# other five files remain byte-identical to the donor snapshot.
step 3 "Donor parity (common: schema-equal; fota: CR-005 touched extend, others identical)"
DONOR_COMMON="${DONOR_COMMON:-/Users/hwyz_leo/Projects/open-iov/vehicle/cgw/iov-vehicle-cgw-fota/proto/vehicle/common/v1/envelope.proto}"
DONOR_FOTA="${DONOR_FOTA:-/Users/hwyz_leo/Projects/open-iov/vehicle/cgw/iov-vehicle-cgw-fota/proto/vehicle/fota/v1}"
PROTOC="${PROTOC:-$ROOT/iov-cloud-proto-fota/target/protoc-plugins/protoc-3.25.5-osx-aarch_64.exe}"
if [ -f "$DONOR_COMMON" ]; then
  if [ -x "$PROTOC" ]; then
    DONOR_PROTO_ROOT="${DONOR_COMMON%/vehicle/common/v1/envelope.proto}"
    "$PROTOC" -I "$DONOR_PROTO_ROOT" \
      --descriptor_set_out=/tmp/donor-common.pb vehicle/common/v1/envelope.proto
    "$PROTOC" -I iov-cloud-proto-vehicle-common/src/main/proto \
      --descriptor_set_out=/tmp/committed-common.pb vehicle/common/v1/envelope.proto
    if cmp -s /tmp/donor-common.pb /tmp/committed-common.pb; then
      pass "common/envelope.proto schema-equal to donor (CR-004 comment-only ok)"
    else
      fail "common/envelope.proto schema differs from donor"
    fi
  else
    echo "  (protoc not cached — schema-parity gate enforced in CI)"
  fi
  for f in "$DONOR_FOTA"/*.proto; do
    b=$(basename "$f")
    case "$b" in
      types.proto|task.proto|execution.proto)
        if diff -q "$f" "iov-cloud-proto-fota/src/main/proto/vehicle/fota/v1/$b" >/dev/null; then
          fail "fota/$b unexpectedly identical to donor (CR-005 must extend it)"
        else
          pass "fota/$b extends donor per CR-005 (canonical PAR-PROTO, one-way to VEH-PROTO)"
        fi
        ;;
      *)
        if diff -q "$f" "iov-cloud-proto-fota/src/main/proto/vehicle/fota/v1/$b" >/dev/null; then
          pass "fota/$b identical to donor"
        else
          fail "fota/$b differs from donor"
        fi
        ;;
    esac
  done
else
  echo "  (donor path not present — skipped; see provenance/vehicle-proto-baseline.yaml)"
fi

# ---- 4. Provenance SHA-256 verification ------------------------------------
step 4 "Provenance SHA-256 vs committed sources/descriptors"
shasum -a 256 \
  iov-cloud-proto-vehicle-common/src/main/proto/vehicle/common/v1/envelope.proto \
  descriptors/vehicle-common-v1.pb descriptors/vehicle-fota-v1.pb \
  > /tmp/cr002_checksums.txt
grep -q "5b6dbb6b981a95a98e06394f21f3b13a5ee52f1214b61c6cb02f56fd37932e6d" /tmp/cr002_checksums.txt && pass "common source sha256 matches manifest" || fail "common source sha256 mismatch"
grep -q "4ba4c1470270b16a44f30ce3bfff2062a703c0c88ac56bf89925a810651bc200" /tmp/cr002_checksums.txt && pass "common descriptor sha256 matches manifest" || fail "common descriptor sha256 mismatch"
# CR-005: fota descriptor hash updated (field append); donor bootstrap hash stays historical.
# CR-011: the current canonical FOTA DescriptorSet further adds download.proto, so the
# authoritative hash is cr011_extension.fota_descriptor_sha256 (8eb241c9… in
# cr005_extension stays as the historical pre-CR-011 value — never rewritten).
grep -q "e45b65166c16b9f8a67b92ffc14374388f647a1101f758d68c3eeabd73dabdc2" /tmp/cr002_checksums.txt && pass "fota descriptor sha256 matches cr011_extension" || fail "fota descriptor sha256 mismatch"
# CR-011: download.proto source hash (pure additive contract file)
shasum -a 256 iov-cloud-proto-fota/src/main/proto/vehicle/fota/v1/download.proto \
  > /tmp/cr011_checksums.txt
grep -q "2a15fa8f63f9d96a3444028d108f2eaab7cf2b3290631f963a83975629bf9612" /tmp/cr011_checksums.txt && pass "download.proto sha256 matches cr011_extension" || fail "download.proto sha256 mismatch"
# CR-011: golden manifest self hash (records source aggregate + descriptor + every golden)
shasum -a 256 verify/golden/manifest-cr011.json >> /tmp/cr011_checksums.txt
grep -q "e59777fba3e7b61bc1f9eda44eba369914388f7cee433ab741412a27a409477d" /tmp/cr011_checksums.txt && pass "golden manifest-cr011.json sha256 matches cr011_extension" || fail "golden manifest-cr011.json sha256 mismatch"
# CR-011: stable deny_reason registry (20 entries; Java/C++ constant-generation input)
shasum -a 256 verify/download-deny-reasons.json >> /tmp/cr011_checksums.txt
grep -q "b5146258243bfd820ba2c1355b9bfe2c323ed83f044eb49643284f48800c125e" /tmp/cr011_checksums.txt && pass "download-deny-reasons.json sha256 matches cr011_extension" || fail "download-deny-reasons.json sha256 mismatch"
# CR-012: RVO source + descriptor + golden manifest + reason-code registry.
shasum -a 256 \
  iov-cloud-proto-rvo/src/main/proto/vehicle/rvo/v1/rvo.proto \
  descriptors/vehicle-rvo-v1.pb \
  verify/golden/manifest-cr012.json \
  verify/rvo-reason-codes.json \
  > /tmp/cr012_checksums.txt
grep -q "b8ad8dea5af77824ba41dd99057336ac55e9dfce5ad11122aed9e8a08da0c8f0" /tmp/cr012_checksums.txt && pass "rvo.proto sha256 matches rvo_artifact" || fail "rvo.proto sha256 mismatch"
grep -q "caad7f04b0235502f4b435d163664492339544d3d1428a4979919a55e602f350" /tmp/cr012_checksums.txt && pass "vehicle-rvo-v1.pb sha256 matches rvo_artifact" || fail "vehicle-rvo-v1.pb sha256 mismatch"
grep -q "3bdd9a1e009d92cf16093d0c3297bf9603304098bf86f328e0d3e78abe7cf754" /tmp/cr012_checksums.txt && pass "manifest-cr012.json sha256 matches cr012_extension" || fail "manifest-cr012.json sha256 mismatch"
grep -q "314d8c7ca685d0f318899a0fa029eaec81fd7e818e385aa560c5908f821eb27f" /tmp/cr012_checksums.txt && pass "rvo-reason-codes.json sha256 matches cr012_extension" || fail "rvo-reason-codes.json sha256 mismatch"
# ---- CR-003/CR-013/CR-014: vagw source + descriptor (cloud_artifacts section)
# CR-013 makes field 1 proto3_optional and adds the delivery profile registry:
# source/descriptor hashes move (presence metadata), pre-CR-013 golden bytes do not.
# CR-014 corrects the FOTA Topic + delivery.proto header comment only: the source
# hash moves again, the descriptor bytes and every golden byte stay identical.
shasum -a 256 \
  iov-cloud-proto-vagw/src/main/proto/vagw/v1/delivery.proto \
  descriptors/vagw-delivery-v1.pb \
  verify/vagw-delivery-profiles.json \
  verify/golden/manifest-cr013.json \
  > /tmp/cr003_checksums.txt
grep -q "06625f9b85ca056efe29a30ef076bc5b61d641808d5d97283727f3d3fa84e161" /tmp/cr003_checksums.txt && pass "vagw source sha256 matches cr014_extension" || fail "vagw source sha256 mismatch"
grep -q "e480c19407b5a95b405a16e34533b1c270bf4a374bb82e876f3dcac2d406af0d" /tmp/cr003_checksums.txt && pass "vagw descriptor sha256 matches cr013/cr014 (unchanged by CR-014 comment-only)" || fail "vagw descriptor sha256 mismatch"
grep -q "aa8900336ed4313a6172af000a3b0e43008f005bd2efb947a2be86639a3f6c1d" /tmp/cr003_checksums.txt && pass "vagw-delivery-profiles.json sha256 matches cr014_extension" || fail "vagw-delivery-profiles.json sha256 mismatch"
grep -q "ae2c4d9efbbd3bcb5689d308e74b56de13681c1e62a8c56772eb7f10d2e521de" /tmp/cr003_checksums.txt && pass "manifest-cr013.json sha256 matches cr014_extension" || fail "manifest-cr013.json sha256 mismatch"
# ---- CR-005: canonical-v2 vector bundle ----------------------------------
shasum -a 256 verify/inventory-canonical-v2/vectors.yaml \
  > /tmp/cr005_checksums.txt
grep -q "897a8abb811441a944c9eea2a2c61ccee4f2fec88c0d7ab00206cd0ea055b89b" /tmp/cr005_checksums.txt && pass "canonical-v2 vector bundle sha256 matches manifest" || fail "canonical-v2 vector bundle sha256 mismatch"
# ---- CR-006/007/008: keyprov source + descriptor (security_artifact) -------
# CR-007 appended fields/messages/enum (additive); CR-008 appended
# ImportProofAlgorithm + KeyImportItemResult fields 10/11 and deprecated field 6.
# Hashes track the current canonical source. CR-006/007 payload bytes stay
# byte-identical (steps 14/15/17).
shasum -a 256 \
  iov-cloud-proto-keyprov/src/main/proto/security/keyprov/v1/key_provisioning.proto \
  descriptors/security-keyprov-v1.pb \
  > /tmp/cr006_checksums.txt
grep -q "d2c073def5a51e9027aa8d2d1215ba266fad8fd314acb93e0fd8bef58ac70cea" /tmp/cr006_checksums.txt && pass "keyprov source sha256 matches manifest (CR-009 comment-only)" || fail "keyprov source sha256 mismatch"
grep -q "cd610406aad05d5215a953c140a28b547fa3b2eb537ac7b27023e2911c3f5230" /tmp/cr006_checksums.txt && pass "keyprov descriptor sha256 matches manifest (CR-008, unchanged by CR-009 comment-only)" || fail "keyprov descriptor sha256 mismatch"

# ---- 5. Descriptor determinism ---------------------------------------------
step 5 "DescriptorSet determinism (regenerate + compare)"
PROTOC="${PROTOC:-$ROOT/iov-cloud-proto-fota/target/protoc-plugins/protoc-3.25.5-osx-aarch_64.exe}"
if [ -x "$PROTOC" ]; then
  "$PROTOC" -I iov-cloud-proto-vehicle-common/src/main/proto \
    --descriptor_set_out=/tmp/common-regenerated.pb --include_imports \
    vehicle/common/v1/envelope.proto
  "$PROTOC" -I iov-cloud-proto-fota/src/main/proto \
    --descriptor_set_out=/tmp/fota-regenerated.pb --include_imports \
    vehicle/fota/v1/types.proto vehicle/fota/v1/task.proto vehicle/fota/v1/consent.proto \
    vehicle/fota/v1/package.proto vehicle/fota/v1/execution.proto vehicle/fota/v1/log.proto \
    vehicle/fota/v1/reconcile.proto vehicle/fota/v1/policy.proto vehicle/fota/v1/download.proto
  "$PROTOC" -I iov-cloud-proto-vagw/src/main/proto \
    --descriptor_set_out=/tmp/vagw-regenerated.pb --include_imports \
    vagw/v1/delivery.proto
  "$PROTOC" -I iov-cloud-proto-keyprov/src/main/proto \
    --descriptor_set_out=/tmp/keyprov-regenerated.pb --include_imports \
    security/keyprov/v1/key_provisioning.proto
  "$PROTOC" -I iov-cloud-proto-rvo/src/main/proto \
    --descriptor_set_out=/tmp/rvo-regenerated.pb --include_imports \
    vehicle/rvo/v1/rvo.proto
  if cmp -s /tmp/common-regenerated.pb descriptors/vehicle-common-v1.pb; then
    pass "common descriptor deterministic"
  else
    fail "common descriptor non-deterministic"
  fi
  if cmp -s /tmp/fota-regenerated.pb descriptors/vehicle-fota-v1.pb; then
    pass "fota descriptor deterministic"
  else
    fail "fota descriptor non-deterministic"
  fi
  if cmp -s /tmp/vagw-regenerated.pb descriptors/vagw-delivery-v1.pb; then
    pass "vagw descriptor deterministic"
  else
    fail "vagw descriptor non-deterministic"
  fi
  if cmp -s /tmp/keyprov-regenerated.pb descriptors/security-keyprov-v1.pb; then
    pass "keyprov descriptor deterministic"
  else
    fail "keyprov descriptor non-deterministic"
  fi
  if cmp -s /tmp/rvo-regenerated.pb descriptors/vehicle-rvo-v1.pb; then
    pass "rvo descriptor deterministic"
  else
    fail "rvo descriptor non-deterministic"
  fi
else
  echo "  (pinned protoc 3.25.5 not cached — run 'mvn compile' first)"
fi

# ---- 6. PayloadType registry ↔ descriptor full-name ------------------------
step 6 "PayloadType registry ↔ descriptor message full-name (gate 8)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR" -d verify/out verify/PayloadTypeCheck.java
  java -cp "$PB_JAR:verify/out" PayloadTypeCheck provenance/vehicle-proto-baseline.yaml \
    descriptors/vehicle-common-v1.pb descriptors/vehicle-fota-v1.pb \
    descriptors/security-keyprov-v1.pb descriptors/vehicle-rvo-v1.pb
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 7. Java golden producer (reference bytes) ---------------------------
step 7 "Java golden producer (reference bytes for vehicle-side C++ validation)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/golden/expected verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-fota/target/classes" \
    -d verify/out verify/GoldenProducer.java
  java -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-fota/target/classes:verify/out" \
    GoldenProducer
  pass "Java golden reference bytes produced (envelope_taskcheck / unknown_field / unknown_enum)"
  shasum -a 256 verify/golden/expected/*.bin
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 8. VAGW contract check + golden producer (CR-003/CR-013) -------------
step 8 "VAGW contract + golden (gate 2/3, acceptance #1/#2/#3; CR-013 presence)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-vagw/target/classes" -d verify/out verify/VagwContractCheck.java
  java -cp "$PB_JAR:iov-cloud-proto-vagw/target/classes:verify/out" VagwContractCheck descriptors/vagw-delivery-v1.pb

  mkdir -p verify/golden/expected verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-vagw/target/classes" -d verify/out verify/VagwGoldenProducer.java
  java -cp "$PB_JAR:iov-cloud-proto-vagw/target/classes:verify/out" VagwGoldenProducer
  pass "vagw golden reference bytes produced (accepted / rejected / unknown / unknown_field / unknown_enum / absent_id / empty_id)"
  shasum -a 256 verify/golden/expected/vagw_delivery_*.bin
  # CR-013: the five pre-CR-013 FOTA vectors MUST stay byte/hash identical.
  shasum -a 256 \
    verify/golden/expected/vagw_delivery_accepted.bin \
    verify/golden/expected/vagw_delivery_rejected.bin \
    verify/golden/expected/vagw_delivery_unknown.bin \
    verify/golden/expected/vagw_delivery_unknown_field.bin \
    verify/golden/expected/vagw_delivery_unknown_enum.bin \
    > /tmp/cr013_oldgold.txt
  if grep -q "5b9ef11433994784b57ec5a8bd363d9504bf024ea8677d83e686b607030e826d" /tmp/cr013_oldgold.txt \
    && grep -q "f849e265cf9544e8a22ba3f03ddde1e3c9efedea7ef9cd4c97fe375efb265ebf" /tmp/cr013_oldgold.txt \
    && grep -q "60a26ffaf9cd593eab5bfaa87b9f8b4414c1208eb4900971fe7df53a1c966ab0" /tmp/cr013_oldgold.txt \
    && grep -q "43019706519566e127e2e87bc1dca00aad6ebab5d148ee3b15bdd5ac404a3ea9" /tmp/cr013_oldgold.txt \
    && grep -q "15180d9051806bb8f7cf3977cd61e7ff1fe274c970780b0ea864ba8f6c9bb08b" /tmp/cr013_oldgold.txt; then
    pass "pre-CR-013 FOTA golden bytes unchanged (field 1 set -> optional is wire-stable)"
  else
    fail "pre-CR-013 FOTA golden bytes changed"
  fi
  # CR-013: absent vs explicit empty are different wire values.
  shasum -a 256 \
    verify/golden/expected/vagw_delivery_absent_id.bin \
    verify/golden/expected/vagw_delivery_empty_id.bin \
    > /tmp/cr013_presence.txt
  if grep -q "e1a6ade0033292374f34919bd1d834b39b0af2b2fe957ddb2adb69e19dc310c4" /tmp/cr013_presence.txt \
    && grep -q "942757427a6392c2238d7c9e6f5d77fe5248ef40d90915299abed65dd44f2f12" /tmp/cr013_presence.txt; then
    pass "field 1 presence vectors stable (absent != explicit empty)"
  else
    fail "field 1 presence vectors diverged"
  fi
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 9. CR-005 fota contract (CI gates 2/3/4/5/7/8) ------------------------
step 9 "CR-005 fota contract (old fields intact + additions + tri-state + compat)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-fota/target/classes" \
    -d verify/out verify/CanonicalV2.java verify/FotaContractCheck.java \
    verify/EcuVersionComboCheck.java verify/ConsistencyCheck.java
  java -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-fota/target/classes:verify/out" \
    FotaContractCheck descriptors/vehicle-fota-v1.pb
  java -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-fota/target/classes:verify/out" \
    EcuVersionComboCheck
  java -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-fota/target/classes:verify/out" \
    ConsistencyCheck
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 10. canonicalization-v2 test vectors (design §5.3 / gate 6) -----------
step 10 "canonicalization-v2 test vectors (bundle + invariants)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-fota/target/classes" \
    -d verify/out verify/CanonicalV2.java verify/CanonicalV2Check.java
  java -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-fota/target/classes:verify/out" \
    CanonicalV2Check
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 11. swinv deprecated + VAGW dep tree + raw Envelope bytes ------------
step 11 "swinv deprecated + VAGW dependency tree + raw Envelope bytes (§10.1.5/§10.4)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-vmd/target/classes" \
    -d verify/out verify/SwinvContractCheck.java
  java -cp "$PB_JAR:iov-cloud-proto-vmd/target/classes:verify/out" \
    SwinvContractCheck
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi
# VAGW dependency tree: proto-vagw must NOT depend on proto-fota / proto-vmd
# (design §2/§10.1.5: VAGW 对 FOTA 只解析 common Envelope metadata 并原样转发
# payload bytes，不得引入 proto-fota 或解析 EcuVersion/SoftwareUnitVersion)
if grep -qE "proto-(fota|vmd|rvo)" iov-cloud-proto-vagw/pom.xml 2>/dev/null; then
  fail "VAGW pom must not depend on proto-fota/proto-vmd/proto-rvo"
else
  pass "VAGW dependency tree clean (no proto-fota/proto-vmd/proto-rvo)"
fi
# raw Envelope bytes unchanged (design §10.1.5): golden hashes match manifest
shasum -a 256 verify/golden/expected/envelope_taskcheck.bin \
  verify/golden/expected/envelope_unknown_field.bin \
  verify/golden/expected/envelope_unknown_enum.bin \
  > /tmp/envelope_checksums.txt
grep -q "7f260cefd97ef972f64e8b5ece85fb79286eec9b67c87a74ae993b33d257b2c0" /tmp/envelope_checksums.txt \
  && grep -q "75a5e30b9f67e340edca41eacf585b954f501340364b1ee23eb691bfe59b5a11" /tmp/envelope_checksums.txt \
  && grep -q "b5a73b164b176d92086e4f4976822a9c44bdb4ecaf0e9d110111147a75d23b6f" /tmp/envelope_checksums.txt \
  && pass "raw Envelope bytes unchanged (golden hashes match manifest)" \
  || fail "raw Envelope bytes changed vs manifest"

# ---- 12. CR-005 golden producer (design §10.1/§10.3) ----------------------
step 12 "CR-005 golden producer (MULTI_TARGET fota bytes)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/golden/expected verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-fota/target/classes" \
    -d verify/out verify/Cr005GoldenProducer.java
  java -cp "$PB_JAR:iov-cloud-proto-fota/target/classes:verify/out" \
    Cr005GoldenProducer
  pass "CR-005 golden reference bytes produced (fota_ecu_version_multitarget / fota_taskcheck_canonical_v2)"
  shasum -a 256 verify/golden/expected/fota_ecu_version_multitarget.bin \
    verify/golden/expected/fota_taskcheck_canonical_v2.bin
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 13. CR-006/007 keyprov contract check (gates 2/3/4/8) ----------------
step 13 "CR-006/007 keyprov contract (descriptor + generated class + §4.3/§4.4/§5/§6/§7)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes" \
    -d verify/out verify/KeyprovCanonicalV1.java verify/KeyprovContractCheck.java
  java -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:verify/out" \
    KeyprovContractCheck descriptors/security-keyprov-v1.pb
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 14. CR-006 keyprov golden producer (§3/§7, acceptance #1/#2) ----------
step 14 "CR-006 keyprov golden producer (6 payloads + Envelope wrapping)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/golden/expected verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes" \
    -d verify/out verify/KeyprovGoldenProducer.java
  java -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes:verify/out" \
    KeyprovGoldenProducer
  pass "keyprov golden reference bytes produced (request/response/ack/ack_result/status + Envelope)"
  shasum -a 256 verify/golden/expected/keyprov_*.bin verify/golden/expected/envelope_keyprov_*.bin
  # CR-007 §8 additive compatibility: the CR-006 payload bytes must be unchanged.
  shasum -a 256 \
    verify/golden/expected/keyprov_request.bin \
    verify/golden/expected/keyprov_response_success.bin \
    verify/golden/expected/keyprov_ack.bin \
    > /tmp/cr006_golden_checksums.txt
  grep -q "964184dd8bd6914dc2f97888baec83335bfeaeb5669c2400b14ec52eac32b055" /tmp/cr006_golden_checksums.txt \
    && grep -q "4b80c0d8250ad45ff8bf991332c63d863910bad90771bb434f037f18bafa8fbb" /tmp/cr006_golden_checksums.txt \
    && grep -q "0e241a3aac817d9cb8c25bae9de30a744c900360512cdceef97c1190731eb789" /tmp/cr006_golden_checksums.txt \
    && pass "CR-006 keyprov payload bytes unchanged by CR-007 (additive wire compatible)" \
    || fail "CR-006 keyprov payload bytes changed — CR-007 is not additive"
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 15. CR-007 keyprov ECDH-ES v1 golden producer (§4/§5/§9 items 1-3) ----
step 15 "CR-007 keyprov ECDH-ES v1 golden producer (parameters/digests/KCV/proofInput)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/golden/expected verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes" \
    -d verify/out verify/KeyprovCanonicalV1.java verify/KeyprovCr007GoldenProducer.java
  java -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes:verify/out" \
    KeyprovCr007GoldenProducer
  pass "CR-007 golden reference bytes produced (deterministic parameters + envelopeDigest/AAD/KCV/proofInput)"
  shasum -a 256 verify/golden/expected/keyprov_ecdh_v1_*.bin \
    verify/golden/expected/envelope_keyprov_ecdh_v1_*.bin > /tmp/cr007_golden_checksums.txt
  grep -q "86c5059c217aaea74dc0dba488ebab88d4e2fc409e4fb694b044c476652a990c" /tmp/cr007_golden_checksums.txt \
    && grep -q "03cef07f69c3b33af26409720d47577d92f6b442721a72d9f88b68ce2435f63e" /tmp/cr007_golden_checksums.txt \
    && grep -q "011e5f381fb949dcb5d8e3bf31f560594682c1cedf34c3a165209365d2571b89" /tmp/cr007_golden_checksums.txt \
    && pass "CR-007 golden hashes match manifest (parameters/envelopeDigest/proofInput)" \
    || fail "CR-007 golden hashes differ from manifest"
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 16. CR-007 keyprov integration check (§8/§9 items 5-7) ---------------
step 16 "CR-007 keyprov integration (relay byte-for-byte + additive downgrade + negotiation)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes" \
    -d verify/out verify/KeyprovCanonicalV1.java verify/KeyprovCr007IntegrationCheck.java
  java -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes:verify/out" \
    KeyprovCr007IntegrationCheck
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 17. CR-008 keyprov import attestation golden producer (§3/§4/§5/§9) --
step 17 "CR-008 keyprov import attestation golden producer (proofInputV1 + ack + P1363)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/golden/expected verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes" \
    -d verify/out verify/KeyprovCanonicalV1.java verify/KeyprovCr008GoldenProducer.java
  java -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes:verify/out" \
    KeyprovCr008GoldenProducer
  pass "CR-008 golden reference bytes produced (proofInputV1 vectors + CR-008 ack + Envelope)"
  shasum -a 256 verify/golden/expected/keyprov_cr008_*.bin \
    verify/golden/expected/envelope_keyprov_cr008_*.bin > /tmp/cr008_golden_checksums.txt
  grep -q "f998b4800f01850a8768d90164912657293ee59cefc45f1f9ea6fb1312c17110" /tmp/cr008_golden_checksums.txt \
    && grep -q "2a7685c06d37cac2498d8318bfbc7d1d96dd59b74f115638d104263d304787d3" /tmp/cr008_golden_checksums.txt \
    && grep -q "c67957e7f9fa588dad6f1e60737185b5af92a874cd66bbd09d4ff5fc24cbd383" /tmp/cr008_golden_checksums.txt \
    && pass "CR-008 golden hashes match manifest (proofInputV1 up/down + ack)" \
    || fail "CR-008 golden hashes differ from manifest"
  # CR-007 legacy proofInput golden must remain byte-identical (additive wire).
  shasum -a 256 verify/golden/expected/keyprov_ecdh_v1_proof_input_up.bin \
    > /tmp/cr008_legacy_check.txt
  grep -q "011e5f381fb949dcb5d8e3bf31f560594682c1cedf34c3a165209365d2571b89" /tmp/cr008_legacy_check.txt \
    && pass "CR-007 proofInput golden bytes unchanged by CR-008 (legacy regression only)" \
    || fail "CR-007 proofInput golden bytes changed by CR-008"
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 18. CR-008 keyprov integration check (§3/§4/§5/§9 items 2-8) ----------
step 18 "CR-008 keyprov integration (relay + additive downgrade + fail-closed + P1363)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes" \
    -d verify/out verify/KeyprovCanonicalV1.java verify/KeyprovCr008IntegrationCheck.java
  java -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes:verify/out" \
    KeyprovCr008IntegrationCheck
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 19. CR-009 authoritative vector bundle producer (§2/§4, REQ-009-4) -----
step 19 "CR-009 keyprov wire canonical vector bundle (keyprov-ecdh-es-p256-v1)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes" \
    -d verify/out verify/KeyprovCanonicalV1.java verify/KeyprovCr009VectorProducer.java
  java -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes:verify/out" \
    KeyprovCr009VectorProducer
  pass "CR-009 authoritative vector bundle produced (official files + negative/)"
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 20. CR-009 vector check (§2/§4, REQ-CR-009 acceptance) ----------------
step 20 "CR-009 vector check (manifest + wire digest + AAD registry + boundaries + negatives)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes" \
    -d verify/out verify/KeyprovCanonicalV1.java verify/KeyprovCr009VectorCheck.java
  java -cp "$PB_JAR:iov-cloud-proto-keyprov/target/classes:iov-cloud-proto-vehicle-common/target/classes:verify/out" \
    KeyprovCr009VectorCheck
  # vector bundle hashes must match the provenance manifest (cr009_extension)
  shasum -a 256 verify/keyprov-ecdh-es-p256-v1/manifest.json \
    verify/keyprov-ecdh-es-p256-v1/vector.json > /tmp/cr009_bundle_checksums.txt
  grep -q "22f5de6557d995f37752e8ff969ad88cf66099f1b7b9854b0ff2ea625ba36230" /tmp/cr009_bundle_checksums.txt \
    && grep -q "357499a0a409e2abe6d6ca3274dd33ae1ee8ac36326c0e9498057892268491ee" /tmp/cr009_bundle_checksums.txt \
    && pass "CR-009 vector bundle hashes match provenance manifest" \
    || fail "CR-009 vector bundle hashes differ from provenance manifest"
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 21. CR-010 lifecycle bundle integrity (shell-only, no PB_JAR) -------
step 21 "CR-010 lifecycle bundle integrity (keyprov-lifecycle-kl1-v1)"
KL1_BUNDLE=verify/keyprov-lifecycle-kl1-v1
if [ -d "$KL1_BUNDLE" ] && [ -f "$KL1_BUNDLE/SHA256SUMS" ]; then
  ( cd "$KL1_BUNDLE" && shasum -a 256 -c SHA256SUMS >/dev/null 2>&1 ) \
    && pass "keyprov-lifecycle-kl1-v1 SHA256SUMS self-consistent (bundle frozen byte-identical)" \
    || fail "keyprov-lifecycle-kl1-v1 SHA256SUMS mismatch (bundle must stay byte-identical)"
  if [ "$(shasum -a 256 "$KL1_BUNDLE/lifecycle-vectors.json" | cut -d' ' -f1)" = \
       "5226b92733a93634d9bdd11ec7090b1ba655979e3beca0399784e9db7de855e3" ]; then
    pass "lifecycle-vectors.json sha256 == 5226b927... (CR-010 frozen JSON)"
  else
    fail "lifecycle-vectors.json sha256 differs from 5226b927... (frozen JSON mutated)"
  fi
  if grep -q '"passed": 57' "$KL1_BUNDLE/reference-report.json" \
     && grep -q '"total": 57' "$KL1_BUNDLE/reference-report.json" \
     && grep -q 'REFERENCE_ORACLE_ONLY_NOT_PRODUCTION_CI' "$KL1_BUNDLE/reference-report.json"; then
    pass "reference-report.json is 57/57 REFERENCE_ORACLE_ONLY (not production CI)"
  else
    fail "reference-report.json inconsistent or mis-scoped"
  fi
else
  fail "CR-010 lifecycle bundle missing ($KL1_BUNDLE)"
fi

# ---- 22. CR-010 Java reference model + CI reconciliation report ------------
step 22 "CR-010 lifecycle Java reference model (57/57 + CI report)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR" -d verify/out \
    verify/KeyprovLifecycleJson.java verify/KeyprovLifecycleDecide.java verify/KeyprovLifecycleVectorCheck.java
  if java -cp "$PB_JAR:verify/out" KeyprovLifecycleVectorCheck; then
    pass "CR-010 Java reference model 57/57 + bundle/params/hash/CI report verified"
    if [ -s verify/out/keyprov-lifecycle-ci-report.json ]; then
      pass "CI reconciliation report written (verify/out/keyprov-lifecycle-ci-report.json)"
      shasum -a 256 verify/out/keyprov-lifecycle-ci-report.json
    else
      fail "CI reconciliation report missing/empty"
    fi
  else
    fail "CR-010 lifecycle vector check failed (reference model diverged or bundle tampered)"
  fi
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 23. CR-011 download progress golden producer (§7/§8, §11) ------------
step 23 "CR-011 download progress golden producer (report states + disposition matrix)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/golden/expected verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-fota/target/classes" \
    -d verify/out verify/Cr011GoldenProducer.java
  java -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-fota/target/classes:verify/out" \
    Cr011GoldenProducer
  pass "CR-011 golden bytes + verify/golden/manifest-cr011.json produced"
  # manifest is deterministic; its hash pins source aggregate + descriptor + goldens
  if [ "$(shasum -a 256 verify/golden/manifest-cr011.json | cut -d' ' -f1)" = \
       "e59777fba3e7b61bc1f9eda44eba369914388f7cee433ab741412a27a409477d" ]; then
    pass "manifest-cr011.json sha256 == e59777fb… (source aggregate + descriptor + goldens frozen)"
  else
    fail "manifest-cr011.json sha256 differs (source/descriptor/golden drift)"
  fi
  grep -q '"fota_source_aggregate_sha256": "707eb598c698b5ceae73c54832ddb5f932b7d3322be966d8220d4a6454603a95"' \
    verify/golden/manifest-cr011.json \
    && pass "fota source aggregate sha256 == 707eb598… (9 FOTA protos, sorted relative paths)" \
    || fail "fota source aggregate sha256 differs from cr011_extension"
  grep -q '"sha256": "e45b65166c16b9f8a67b92ffc14374388f647a1101f758d68c3eeabd73dabdc2"' \
    verify/golden/manifest-cr011.json \
    && pass "manifest descriptor sha256 == committed descriptors/vehicle-fota-v1.pb" \
    || fail "manifest descriptor sha256 differs from committed DescriptorSet"
  shasum -a 256 verify/golden/expected/fota_download_*.bin > /tmp/cr011_golden_checksums.txt
  grep -q "0ac10a0810d2612f196026a65cacea8d922dea919b96f0809ebf3aaf4d8f6677" /tmp/cr011_golden_checksums.txt \
    && grep -q "67e582235f61d57103a9def7172cf8ccc2665aa3f59c08c16fd2918f2448cb66" /tmp/cr011_golden_checksums.txt \
    && grep -q "75948932612ed9b94d7fe19ea352fb019538e3ebc18781f7fc22c8be1b36f9e7" /tmp/cr011_golden_checksums.txt \
    && grep -q "052db0b0353c00b8f284583fb3e05ea2f607b7f3fd1fe6bbb58af4bab74b2c1d" /tmp/cr011_golden_checksums.txt \
    && grep -q "fa2c8d56b4a60aedc57f18516a614f00282387e309516b6530ab3d135bd0e97b" /tmp/cr011_golden_checksums.txt \
    && grep -q "fef3e51b895436d3d9a13401a1a995e4a8356f2a03a17c2eabb846a07388bd22" /tmp/cr011_golden_checksums.txt \
    && grep -q "49383aa6ffcf90a4bae0b2e3a6df67a77e2eda30ae1bfec010fd58c531883aa7" /tmp/cr011_golden_checksums.txt \
    && grep -q "2593c6add33e7e22828aee27579cf3ec3fbd3ff98217a175caea6b846e52f59e" /tmp/cr011_golden_checksums.txt \
    && grep -q "c1ed7edf3b0429e3ca9a096e1204ca0ec9f8abcb0c4c2a81c9b25a02295ec475" /tmp/cr011_golden_checksums.txt \
    && grep -q "17ece7b62b1fa6e42bc0ba26f7c5666223dd520a4b30bd1d22b87f279df74719" /tmp/cr011_golden_checksums.txt \
    && grep -q "fc18beebf73d68d82ff3a31eda62ef9e4d8bc7383a9dda3b8a0a465e934471a0" /tmp/cr011_golden_checksums.txt \
    && grep -q "d3cee60c8e294ef329b31cf0ad5ce0c5a0445ee97789fbe386139f8b56729eb2" /tmp/cr011_golden_checksums.txt \
    && pass "CR-011 golden hashes match cr011_extension (reports + uint64 high bit + response matrix)" \
    || fail "CR-011 golden hashes differ from cr011_extension"
  # additive-only regression: pre-CR-011 golden bytes must stay byte-identical
  shasum -a 256 verify/golden/expected/fota_ecu_version_multitarget.bin \
    verify/golden/expected/fota_taskcheck_canonical_v2.bin \
    verify/golden/expected/envelope_taskcheck.bin > /tmp/cr011_oldgold.txt
  grep -q "6ef920ac0b326e4fa151b45a609542341acde6092d61e00db59f07c78f424d00" /tmp/cr011_oldgold.txt \
    && grep -q "679262822450fe98bf1b8e542bbf37656cecbe2e9222c61bc0c139e284a7d0b0" /tmp/cr011_oldgold.txt \
    && grep -q "7f260cefd97ef972f64e8b5ece85fb79286eec9b67c87a74ae993b33d257b2c0" /tmp/cr011_oldgold.txt \
    && pass "pre-CR-011 golden bytes unchanged (additive-only)" \
    || fail "pre-CR-011 golden bytes changed — CR-011 is not additive"
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 24. CR-011 download acceptance semantics (§6/§11) --------------------
step 24 "CR-011 download acceptance semantics reference model"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-fota/target/classes" \
    -d verify/out verify/Cr011DenyReasons.java verify/Cr011SemanticsCheck.java
  if java -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-fota/target/classes:verify/out" \
      Cr011SemanticsCheck; then
    pass "CR-011 acceptance model verified (high-bit legality/grant/second-key/20-reason registry)"
  else
    fail "CR-011 acceptance reference model diverged"
  fi
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 25. CR-012 RVO contract (descriptor + registry + reason codes) ------
step 25 "CR-012 RVO contract (package/options/fields/enums/registry/reason codes)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR" -d verify/out verify/RvoReasonCodes.java verify/RvoContractCheck.java
  if java -cp "$PB_JAR:verify/out" RvoContractCheck \
      descriptors/vehicle-rvo-v1.pb descriptors/vehicle-common-v1.pb; then
    pass "RVO descriptor/source/registry contract verified"
  else
    fail "RVO contract check failed (schema/registry/reason-code drift)"
  fi
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 26. CR-012 RVO golden producer + manifest hash (§7.1/§15.4) --------
step 26 "CR-012 RVO golden producer (five payloads + wire compat + Envelope rewrite)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/golden/expected verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-rvo/target/classes" \
    -d verify/out verify/RvoReasonCodes.java verify/RvoGoldenProducer.java
  java -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-rvo/target/classes:verify/out" \
    RvoGoldenProducer
  pass "CR-012 RVO golden bytes + verify/golden/manifest-cr012.json produced"
  if [ "$(shasum -a 256 verify/golden/manifest-cr012.json | cut -d' ' -f1)" = \
       "3bdd9a1e009d92cf16093d0c3297bf9603304098bf86f328e0d3e78abe7cf754" ]; then
    pass "manifest-cr012.json sha256 == 3bdd9a1e… (source/descriptor/goldens frozen)"
  else
    fail "manifest-cr012.json sha256 differs (source/descriptor/golden drift)"
  fi
  grep -q '"sha256": "caad7f04b0235502f4b435d163664492339544d3d1428a4979919a55e602f350"' \
    verify/golden/manifest-cr012.json \
    && pass "manifest descriptor sha256 == committed descriptors/vehicle-rvo-v1.pb" \
    || fail "manifest descriptor sha256 differs from committed DescriptorSet"
  grep -q '"sha256": "314d8c7ca685d0f318899a0fa029eaec81fd7e818e385aa560c5908f821eb27f"' \
    verify/golden/manifest-cr012.json \
    && pass "manifest reason-code registry sha256 == verify/rvo-reason-codes.json" \
    || fail "manifest reason-code registry sha256 differs"
  shasum -a 256 verify/golden/expected/rvo_*.bin \
    verify/golden/expected/envelope_rvo_*.bin > /tmp/cr012_golden_checksums.txt
  grep -q "dbac948844909aec892b57c9cbb8446ddb54bf913854fe558e81cc7f1575d185" /tmp/cr012_golden_checksums.txt \
    && grep -q "bd5582e069bcb4cd43051e0b383bbdb5b52e7378a8664116c810df5898995cef" /tmp/cr012_golden_checksums.txt \
    && grep -q "1aaf5b3a51f81a4d57e3de891afb271f1ac069c1c1953b4803d25062f42801b3" /tmp/cr012_golden_checksums.txt \
    && grep -q "180b859aefae75069ae4a1b17595e250d7f9ccfc84ac7c4e69b62244d7c40d6b" /tmp/cr012_golden_checksums.txt \
    && pass "CR-012 golden hashes match cr012_extension (request/rewrite/unknown-field)" \
    || fail "CR-012 golden hashes differ from cr012_extension"
  # additive-only regression: pre-CR-012 golden bytes must stay byte-identical.
  shasum -a 256 verify/golden/expected/fota_taskcheck_canonical_v2.bin \
    verify/golden/expected/envelope_taskcheck.bin \
    verify/golden/expected/keyprov_request.bin > /tmp/cr012_oldgold.txt
  grep -q "679262822450fe98bf1b8e542bbf37656cecbe2e9222c61bc0c139e284a7d0b0" /tmp/cr012_oldgold.txt \
    && grep -q "7f260cefd97ef972f64e8b5ece85fb79286eec9b67c87a74ae993b33d257b2c0" /tmp/cr012_oldgold.txt \
    && grep -q "964184dd8bd6914dc2f97888baec83335bfeaeb5669c2400b14ec52eac32b055" /tmp/cr012_oldgold.txt \
    && pass "pre-CR-012 golden bytes unchanged (additive-only)" \
    || fail "pre-CR-012 golden bytes changed — CR-012 is not additive"
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 27. CR-012 RVO integration reference model (§5/§7.1/§15.2) ---------
step 27 "CR-012 RVO integration (VAGW rewrite + uplink relay + fail-closed subset)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-rvo/target/classes" \
    -d verify/out verify/RvoReasonCodes.java verify/RvoIntegrationCheck.java
  if java -cp "$PB_JAR:iov-cloud-proto-vehicle-common/target/classes:iov-cloud-proto-rvo/target/classes:verify/out" \
      RvoIntegrationCheck; then
    pass "RVO integration reference model verified (device_id single-field rewrite, byte relay, fail-closed, reason_code)"
  else
    fail "RVO integration reference model diverged"
  fi
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 28. CR-013/CR-014 VAGW delivery profile registry (§4.3/§4.4/§16, CR-014 §7) ----
step 28 "CR-013/CR-014 VAGW delivery profiles (registry + descriptor cross-check + FOTA/RVO validator)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-vagw/target/classes" -d verify/out \
    verify/Json.java verify/VagwDeliveryProfile.java verify/VagwDeliveryProfileCheck.java
  if java -cp "$PB_JAR:iov-cloud-proto-vagw/target/classes:verify/out" \
      VagwDeliveryProfileCheck verify/vagw-delivery-profiles.json descriptors/vagw-delivery-v1.pb; then
    pass "delivery profile registry verified (fota topic vagw.fota.delivery, stages, conditional presence, EX-01)"
  else
    fail "delivery profile registry diverged"
  fi
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

# ---- 29. CR-013 RVO JSON fixtures (§4.4/§7/§16.3) ----------------------
step 29 "CR-013 RVO JSON fixtures (6 positive / 14 negative, SHA256SUMS pinned)"
if [ -f "$PB_JAR" ]; then
  mkdir -p verify/out
  javac -cp "$PB_JAR:iov-cloud-proto-vagw/target/classes" -d verify/out \
    verify/Json.java verify/VagwDeliveryProfile.java verify/VagwDeliveryJsonCheck.java
  if java -cp "$PB_JAR:iov-cloud-proto-vagw/target/classes:verify/out" \
      VagwDeliveryJsonCheck verify/vagw-delivery-json; then
    pass "RVO JSON fixtures verified (stage / presence / EX-01 / forbidden keys)"
  else
    fail "RVO JSON fixtures diverged"
  fi
  shasum -a 256 verify/vagw-delivery-json/SHA256SUMS > /tmp/cr013_fixtures.txt
  grep -q "951e7a0edb1405f8d73bc069a2b93907fdc9fdaeb8483dc57a03af5f18153f57" /tmp/cr013_fixtures.txt \
    && pass "RVO JSON fixture SHA256SUMS matches cr013_extension" \
    || fail "RVO JSON fixture SHA256SUMS mismatch"
else
  echo "  (protobuf-java not in ~/.m2 — run 'mvn install' first)"
fi

echo
if [ "$FAILURES" -eq 0 ]; then
  echo "✅ ALL VERIFY GATES PASSED"
  exit 0
else
  echo "❌ ${FAILURES} gate(s) FAILED"
  exit 1
fi
