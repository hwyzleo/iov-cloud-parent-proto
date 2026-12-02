import com.google.protobuf.ByteString;
import com.google.protobuf.Message;
import com.google.protobuf.Parser;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

import vehicle.common.v1.Envelope;
import vehicle.rvo.v1.RemoteOperationAck;
import vehicle.rvo.v1.RemoteOperationAckStatus;
import vehicle.rvo.v1.RemoteOperationOutcome;
import vehicle.rvo.v1.RemoteOperationProgress;
import vehicle.rvo.v1.RemoteOperationProgressPhase;
import vehicle.rvo.v1.RemoteOperationRequest;
import vehicle.rvo.v1.RemoteOperationResult;
import vehicle.rvo.v1.VehicleFieldQuality;
import vehicle.rvo.v1.VehicleStateField;
import vehicle.rvo.v1.VehicleStateReport;

/**
 * CR-012 RVO integration + fail-closed reference model
 * (PAR-PROTO-DSN-CR-012 §5/§7.1, SPEC 设计 §15.2/§15.4).
 *
 * <p>Covers what a single-repo harness can prove without a real broker or
 * vehicle: TSP->VAGW->TBOX downlink with empty device_id, the single-field
 * device_id rewrite (everything else, including payload bytes and unknown
 * fields, unchanged), TBOX->VAGW->TSP uplink byte-for-byte relay, payload_type
 * dispatch, the unfrozen-enum fail-closed subset and out-of-registry reason_code
 * preservation. Real Kafka/EMQX topics, TBOX-RVO C++, VEH-PROTO C++ parity,
 * IOV-TSP and a real vehicle are NOT executed here and are reported as untested.
 */
public class RvoIntegrationCheck {
  private static final String SERVICE = "vehicle.rvo";
  private static final String PROTOCOL_VERSION = "rvo-v1";
  private static final String VIN = "LVIN0000000000001";
  private static final String DEVICE_ID = "dev-tbox-0001";
  private static final long T0 = 1800000000000L;
  private static final long DECISION_TIME_MS = T0 + 1000;

  private static final Set<String> RVO_PAYLOAD_TYPES = new LinkedHashSet<>(Arrays.asList(
      "vehicle.rvo.v1.RemoteOperationRequest",
      "vehicle.rvo.v1.RemoteOperationAck",
      "vehicle.rvo.v1.RemoteOperationProgress",
      "vehicle.rvo.v1.RemoteOperationResult",
      "vehicle.rvo.v1.VehicleStateReport"));

  private static final Path GOLDEN = Paths.get("verify/golden/expected");
  private static int checks = 0;
  private static int failures = 0;

  public static void main(String[] args) throws Exception {
    RvoReasonCodes reasonCodes = RvoReasonCodes.load();

    System.out.println("[1] downlink TSP -> VAGW -> TBOX (empty device_id, Key=VIN)");
    byte[] downlink = golden("envelope_rvo_request_empty_device_id.bin");
    Envelope.VehicleMessageEnvelope tspEnvelope = Envelope.VehicleMessageEnvelope.parseFrom(downlink);
    expectEq(SERVICE, tspEnvelope.getService(), "downlink service=vehicle.rvo");
    expectEq(PROTOCOL_VERSION, tspEnvelope.getProtocolVersion(),
        "downlink protocol_version=rvo-v1 (exact allowlist)");
    expectEq("vehicle.rvo.v1.RemoteOperationRequest", tspEnvelope.getPayloadType(),
        "downlink payload_type=RemoteOperationRequest");
    expectEq(Envelope.MessageKind.MESSAGE_KIND_REQUEST, tspEnvelope.getMessageKind(),
        "downlink message_kind=REQUEST");
    expectEq("", tspEnvelope.getDeviceId(), "TSP downlink device_id is empty");
    expectEq(VIN, tspEnvelope.getVin(), "Kafka Key = Envelope.vin");
    expect(tspEnvelope.hasExpireAtMs() && tspEnvelope.getExpireAtMs() > DECISION_TIME_MS,
        "downlink expire_at_ms present and not expired at decision time");
    expect(!tspEnvelope.getRequestId().isEmpty()
        && tspEnvelope.getRequestId().equals("op-0001"),
        "downlink request_id carries the operation id");
    expect(!tspEnvelope.getCorrelationId().isEmpty() == false,
        "downlink has no correlation_id (no RESPONSE semantics in rvo-v1)");

    VagwDecision accepted = vagwDownlink(downlink, VIN, DEVICE_ID);
    expect(accepted.accepted, "VAGW accepts a well-formed downlink envelope");
    expectEq(sha256(golden("envelope_rvo_request_vagw_rewrite.bin")), sha256(accepted.outbound),
        "VAGW rewrite is byte-identical to the frozen rewrite golden");
    Envelope.VehicleMessageEnvelope rewritten = Envelope.VehicleMessageEnvelope.parseFrom(accepted.outbound);
    expectEq(DEVICE_ID, rewritten.getDeviceId(), "VAGW fills device_id from trusted session");
    expectEq(tspEnvelope.toBuilder().setDeviceId(DEVICE_ID).build(), rewritten,
        "VAGW changes ONLY device_id (all other fields equal)");
    expectEq(tspEnvelope.getPayload(), rewritten.getPayload(),
        "downlink payload bytes unchanged by VAGW");
    expectEq(tspEnvelope.getUnknownFields(), rewritten.getUnknownFields(),
        "downlink unknown fields unchanged by VAGW");

    Message downlinkPayload = parsePayload(rewritten.getPayloadType(),
        rewritten.getPayload().toByteArray());
    expectEq(parseRequest(golden("rvo_request_find_vehicle.bin")), downlinkPayload,
        "TBOX parses the same RemoteOperationRequest the TSP produced");
    expectEq("rvo-cap-1", ((RemoteOperationRequest) downlinkPayload).getCapabilityVersion(),
        "TBOX sees capability_version (required field)");

    // unknown field must survive the single-field rewrite.
    byte[] unknownEnvelopeBytes = golden("envelope_rvo_request_unknown_field.bin");
    VagwDecision unknownAccepted = vagwDownlink(unknownEnvelopeBytes, VIN, DEVICE_ID);
    expect(unknownAccepted.accepted, "VAGW accepts an envelope carrying unknown field 1000");
    expectEq(sha256(golden("envelope_rvo_request_unknown_field_rewrite.bin")),
        sha256(unknownAccepted.outbound),
        "unknown-field rewrite is byte-identical to the frozen rewrite golden");
    Envelope.VehicleMessageEnvelope unknownRewritten = Envelope.VehicleMessageEnvelope.parseFrom(
        unknownAccepted.outbound);
    expect(unknownRewritten.getUnknownFields().hasField(1000)
            && unknownRewritten.getUnknownFields().getField(1000).getVarintList().get(0) == 7L,
        "unknown field 1000=7 preserved verbatim through VAGW");
    expectEq(Envelope.VehicleMessageEnvelope.parseFrom(unknownEnvelopeBytes).getPayload(),
        unknownRewritten.getPayload(), "unknown-field downlink payload bytes unchanged");

    System.out.println("[2] downlink fail-closed metadata checks (VAGW boundary)");
    expectRejected("service mismatch",
        tspEnvelope.toBuilder().setService("vehicle.fota").build().toByteArray());
    expectRejected("protocol_version not in allowlist",
        tspEnvelope.toBuilder().setProtocolVersion("rvo-v2").build().toByteArray());
    expectRejected("protocol_version prefix/parse attempt",
        tspEnvelope.toBuilder().setProtocolVersion("rvo-v1.0").build().toByteArray());
    expectRejected("payload_type short name",
        tspEnvelope.toBuilder().setPayloadType("RemoteOperationRequest").build().toByteArray());
    expectRejected("payload_type not in registry",
        tspEnvelope.toBuilder().setPayloadType("vehicle.rvo.v1.Unknown").build().toByteArray());
    expectRejected("vin != Kafka Key",
        tspEnvelope.toBuilder().setVin("LVIN0000000000002").build().toByteArray());
    expectRejected("missing expire_at_ms",
        tspEnvelope.toBuilder().clearExpireAtMs().build().toByteArray());
    expectRejected("downlink message_kind EVENT",
        tspEnvelope.toBuilder().setMessageKind(Envelope.MessageKind.MESSAGE_KIND_EVENT).build()
            .toByteArray());
    expectRejected("empty payload",
        tspEnvelope.toBuilder().setPayload(ByteString.EMPTY).build().toByteArray());

    System.out.println("[3] uplink TBOX -> VAGW -> TSP (same bytes, no rewrite)");
    checkUplink(golden("envelope_rvo_ack.bin"), "vehicle.rvo.v1.RemoteOperationAck");
    checkUplink(golden("envelope_rvo_state_report.bin"), "vehicle.rvo.v1.VehicleStateReport");

    byte[] progressEnvelope = eventEnvelope("msg-up-0003",
        "vehicle.rvo.v1.RemoteOperationProgress", golden("rvo_progress_executing.bin"));
    checkUplink(progressEnvelope, "vehicle.rvo.v1.RemoteOperationProgress");
    byte[] resultEnvelope = eventEnvelope("msg-up-0004",
        "vehicle.rvo.v1.RemoteOperationResult", golden("rvo_result_partial.bin"));
    checkUplink(resultEnvelope, "vehicle.rvo.v1.RemoteOperationResult");

    System.out.println("[4] payload fail-closed reference model (contract-derived subset)");
    expectEq(null, requestViolation(parseRequest(golden("rvo_request_state_refresh.bin"))),
        "STATE_REFRESH request accepted");
    expectEq(null, requestViolation(parseRequest(golden("rvo_request_climate_on.bin"))),
        "CLIMATE_ON request accepted (decicelsius + zone)");
    expect(requestViolation(parseRequest(golden("rvo_request_unspecified.bin"))) != null,
        "UNSPECIFIED operation_type rejected (not defaulted to a real operation)");
    expect(requestViolation(parseRequest(golden("rvo_request_unknown_enum.bin"))) != null,
        "unknown operation_type 99 rejected (proto3 open enum value)");
    expect(requestViolation(RemoteOperationRequest.newBuilder()
            .setOperationType(vehicle.rvo.v1.RemoteOperationType.REMOTE_OPERATION_TYPE_LOCK)
            .build()) != null,
        "missing capability_version rejected");

    expectEq(null, ackViolation(parseAck(golden("rvo_ack_accepted.bin"))), "ACCEPTED ack accepted");
    expect(ackViolation(parseAck(golden("rvo_ack_accepted.bin")).toBuilder()
            .setAckStatusValue(0).build()) != null,
        "UNSPECIFIED ack_status rejected");
    RemoteOperationAck acceptedAck = parseAck(golden("rvo_ack_accepted.bin"));
    RemoteOperationAck unspecifiedTargetAck = acceptedAck.toBuilder()
        .setTargets(0, acceptedAck.getTargets(0).toBuilder().setAckStatusValue(0).build())
        .build();
    expect(ackViolation(unspecifiedTargetAck) != null,
        "UNSPECIFIED per-target ack_status rejected");

    expectEq(null, progressViolation(parseProgress(golden("rvo_progress_executing.bin"))),
        "EXECUTING progress accepted");
    expect(progressViolation(parseProgress(golden("rvo_progress_executing.bin")).toBuilder()
            .setPhaseValue(0).build()) != null,
        "UNSPECIFIED progress phase rejected");
    expect(progressViolation(parseProgress(golden("rvo_progress_executing.bin")).toBuilder()
            .setProgressSeq(0).build()) != null,
        "progress_seq 0 rejected (must start at 1)");

    expectEq(null, resultViolation(parseResult(golden("rvo_result_succeeded.bin"))),
        "SUCCEEDED result accepted");
    expect(resultViolation(parseResult(golden("rvo_result_succeeded.bin")).toBuilder()
            .setOutcomeValue(0).build()) != null,
        "UNSPECIFIED outcome rejected");
    expect(resultViolation(parseResult(golden("rvo_result_succeeded.bin")).toBuilder()
            .setResultSeq(0).build()) != null,
        "result_seq 0 rejected (first terminal result is 1)");

    VehicleStateField validField = parseStateField(golden("rvo_vsf_value_zero.bin"));
    expectEq(null, fieldViolation(validField), "VALID field with value=0 present accepted");
    expectEq(null, fieldViolation(parseStateField(golden("rvo_vsf_value_absent.bin"))),
        "non-VALID field with value absent accepted");
    expect(fieldViolation(validField.toBuilder()
            .setQuality(VehicleFieldQuality.VEHICLE_FIELD_QUALITY_UNSUPPORTED).build()) != null,
        "UNSUPPORTED field carrying a value rejected (must be absent)");
    expect(fieldViolation(validField.toBuilder().setQualityValue(0).build()) != null,
        "UNSPECIFIED field quality rejected (not defaulted to VALID)");
    expectEq(null, reportViolation(parseReport(golden("rvo_state_report_valid.bin"))),
        "VehicleStateReport VALID accepted");
    expectEq(null, reportViolation(parseReport(golden("rvo_state_report_unsupported_absent.bin"))),
        "VehicleStateReport UNSUPPORTED+absent accepted");
    expect(reportViolation(parseReport(golden("rvo_state_report_unknown.bin"))) == null,
        "VehicleStateReport UNKNOWN is a reported quality, not a protocol failure");

    System.out.println("[5] reason_code registry + out-of-registry preservation");
    expect(reasonCodes.isRegistered(5002) && "EXEC_FAILED".equals(reasonCodes.symbolFor(5002)),
        "5002 -> EXEC_FAILED from the machine-readable registry");
    expect(reasonCodes.isRegistered(2002) && "OPERATION_EXPIRED".equals(reasonCodes.symbolFor(2002)),
        "2002 -> OPERATION_EXPIRED from the machine-readable registry");
    RemoteOperationResult unregistered = parseResult(golden("rvo_result_partial.bin")).toBuilder()
        .setReasonCode(12345).build();
    RemoteOperationResult unregisteredRelayed = (RemoteOperationResult) parsePayload(
        "vehicle.rvo.v1.RemoteOperationResult", unregistered.toByteArray());
    expectEq(12345, unregisteredRelayed.getReasonCode(),
        "out-of-registry reason_code 12345 preserved verbatim (not normalized to 0)");
    expectEq(null, reasonCodes.symbolFor(unregisteredRelayed.getReasonCode()),
        "no symbol is invented for an out-of-registry reason_code");

    System.out.println();
    System.out.println("  NOT_TESTED: real Kafka/EMQX topics (tsp.rvo.downlink, vagw.rvo.uplink),");
    System.out.println("              real TBOX-RVO C++ codec, VEH-PROTO C++ golden parity,");
    System.out.println("              real IOV-TSP service, real vehicle end-to-end.");
    System.out.println();
    if (failures == 0) {
      System.out.println("  RVO integration/reference check: OK (" + checks + " assertions)");
    } else {
      System.out.println("  RVO integration/reference check: " + failures + " FAILED of " + checks);
      System.exit(1);
    }
  }

  // ---- VAGW boundary -----------------------------------------------------
  static final class VagwDecision {
    final boolean accepted;
    final String denyReason;
    final byte[] outbound;

    VagwDecision(boolean accepted, String denyReason, byte[] outbound) {
      this.accepted = accepted;
      this.denyReason = denyReason;
      this.outbound = outbound;
    }
  }

  /** Downlink: metadata validation + the single permitted write (device_id). */
  static VagwDecision vagwDownlink(byte[] envelopeBytes, String kafkaKey,
      String sessionDeviceId) throws Exception {
    Envelope.VehicleMessageEnvelope envelope = Envelope.VehicleMessageEnvelope.parseFrom(envelopeBytes);
    if (!SERVICE.equals(envelope.getService())) {
      return reject("SERVICE_MISMATCH");
    }
    if (!PROTOCOL_VERSION.equals(envelope.getProtocolVersion())) {
      return reject("PROTOCOL_VERSION_UNSUPPORTED");
    }
    if (!RVO_PAYLOAD_TYPES.contains(envelope.getPayloadType())) {
      return reject("PAYLOAD_TYPE_NOT_REGISTERED");
    }
    if (envelope.getMessageKind() != Envelope.MessageKind.MESSAGE_KIND_REQUEST) {
      return reject("MESSAGE_KIND_NOT_REQUEST");
    }
    if (envelope.getVin().isEmpty() || !envelope.getVin().equals(kafkaKey)) {
      return reject("VIN_KEY_MISMATCH");
    }
    if (!envelope.hasExpireAtMs() || envelope.getExpireAtMs() <= DECISION_TIME_MS) {
      return reject("EXPIRE_AT_MISSING_OR_EXPIRED");
    }
    if (envelope.getPayload().isEmpty()) {
      return reject("PAYLOAD_MISSING");
    }
    byte[] rewritten = envelope.toBuilder().setDeviceId(sessionDeviceId).build().toByteArray();
    return new VagwDecision(true, null, rewritten);
  }

  /** Uplink: metadata checks only; the bytes are relayed unchanged. */
  static byte[] vagwUplink(byte[] envelopeBytes) throws Exception {
    Envelope.VehicleMessageEnvelope envelope = Envelope.VehicleMessageEnvelope.parseFrom(envelopeBytes);
    if (!SERVICE.equals(envelope.getService())
        || !PROTOCOL_VERSION.equals(envelope.getProtocolVersion())
        || !RVO_PAYLOAD_TYPES.contains(envelope.getPayloadType())
        || envelope.getMessageKind() != Envelope.MessageKind.MESSAGE_KIND_EVENT
        || envelope.getVin().isEmpty()
        || envelope.getPayload().isEmpty()) {
      throw new IllegalStateException("VAGW uplink metadata rejected");
    }
    return envelopeBytes; // same bytes, no rewrite
  }

  private static VagwDecision reject(String reason) {
    return new VagwDecision(false, reason, null);
  }

  private static void expectRejected(String what, byte[] envelopeBytes) throws Exception {
    VagwDecision decision = vagwDownlink(envelopeBytes, VIN, DEVICE_ID);
    expect(!decision.accepted, "VAGW rejects " + what
        + (decision.denyReason == null ? "" : " (" + decision.denyReason + ")"));
    expect(decision.outbound == null, "rejected downlink produces no outbound bytes (" + what + ")");
  }

  // ---- uplink flow -------------------------------------------------------
  private static void checkUplink(byte[] envelopeBytes, String expectedPayloadType)
      throws Exception {
    byte[] relayed = vagwUplink(envelopeBytes);
    expect(Arrays.equals(envelopeBytes, relayed),
        "VAGW uplink relays " + expectedPayloadType + " byte-for-byte");
    Envelope.VehicleMessageEnvelope envelope = Envelope.VehicleMessageEnvelope.parseFrom(relayed);
    expectEq(expectedPayloadType, envelope.getPayloadType(),
        "TSP dispatches by payload_type " + expectedPayloadType);
    expectEq(Envelope.MessageKind.MESSAGE_KIND_EVENT, envelope.getMessageKind(),
        "uplink message_kind=EVENT for " + expectedPayloadType);
    expect(!envelope.getDeviceId().isEmpty(), "uplink device_id is provided by the vehicle");
    Message payload = parsePayload(envelope.getPayloadType(), envelope.getPayload().toByteArray());
    Message original = parsePayload(envelope.getPayloadType(),
        Envelope.VehicleMessageEnvelope.parseFrom(envelopeBytes).getPayload().toByteArray());
    expectEq(original, payload, "TSP parseFrom reproduces the vehicle payload " + expectedPayloadType);
  }

  private static byte[] eventEnvelope(String messageId, String payloadType, byte[] payload) {
    return Envelope.VehicleMessageEnvelope.newBuilder()
        .setRequestId("op-0001")
        .setTimestampMs(T0)
        .setProtocolVersion(PROTOCOL_VERSION)
        .setDeviceId(DEVICE_ID)
        .setVin(VIN)
        .setIdempotencyKey("op-0001/attempt-1")
        .setPayloadType(payloadType)
        .setPayload(ByteString.copyFrom(payload))
        .setMessageId(messageId)
        .setMessageKind(Envelope.MessageKind.MESSAGE_KIND_EVENT)
        .setService(SERVICE)
        .setExpireAtMs(T0 + 60000)
        .build()
        .toByteArray();
  }

  // ---- fail-closed reference model (only rules stated in the contract) ----
  private static String requestViolation(RemoteOperationRequest request) {
    int operationTypeValue = request.getOperationTypeValue();
    if (operationTypeValue == 0) {
      return "OPERATION_TYPE_UNSPECIFIED";
    }
    if (vehicle.rvo.v1.RemoteOperationType.forNumber(operationTypeValue) == null) {
      return "OPERATION_TYPE_UNKNOWN";
    }
    if (request.getCapabilityVersion().isEmpty()) {
      return "CAPABILITY_VERSION_MISSING";
    }
    if (!request.getRequestedFieldsList().isEmpty()
        && request.getOperationType() != vehicle.rvo.v1.RemoteOperationType
            .REMOTE_OPERATION_TYPE_STATE_REFRESH) {
      return "REQUESTED_FIELDS_NOT_ALLOWED";
    }
    if (request.getOperationType() == vehicle.rvo.v1.RemoteOperationType
        .REMOTE_OPERATION_TYPE_FIND_VEHICLE
        && (!request.hasParameters() || !request.getParameters().hasMode())) {
      return "FIND_VEHICLE_MODE_MISSING";
    }
    if (request.getOperationType() == vehicle.rvo.v1.RemoteOperationType
        .REMOTE_OPERATION_TYPE_CLIMATE_ON
        && (!request.hasParameters() || !request.getParameters().hasZone())) {
      return "CLIMATE_ZONE_MISSING";
    }
    return null;
  }

  private static String ackViolation(RemoteOperationAck ack) {
    if (ack.getAckStatusValue() == 0) {
      return "ACK_STATUS_UNSPECIFIED";
    }
    if (RemoteOperationAckStatus.forNumber(ack.getAckStatusValue()) == null) {
      return "ACK_STATUS_UNKNOWN";
    }
    for (vehicle.rvo.v1.RemoteOperationTargetAck target : ack.getTargetsList()) {
      if (target.getAckStatusValue() == 0) {
        return "TARGET_ACK_STATUS_UNSPECIFIED";
      }
      if (RemoteOperationAckStatus.forNumber(target.getAckStatusValue()) == null) {
        return "TARGET_ACK_STATUS_UNKNOWN";
      }
    }
    return null;
  }

  private static String progressViolation(RemoteOperationProgress progress) {
    if (progress.getPhaseValue() == 0) {
      return "PHASE_UNSPECIFIED";
    }
    if (RemoteOperationProgressPhase.forNumber(progress.getPhaseValue()) == null) {
      return "PHASE_UNKNOWN";
    }
    return progress.getProgressSeq() >= 1 ? null : "PROGRESS_SEQ_INVALID";
  }

  private static String resultViolation(RemoteOperationResult result) {
    if (result.getOutcomeValue() == 0) {
      return "OUTCOME_UNSPECIFIED";
    }
    if (RemoteOperationOutcome.forNumber(result.getOutcomeValue()) == null) {
      return "OUTCOME_UNKNOWN";
    }
    return result.getResultSeq() >= 1 ? null : "RESULT_SEQ_INVALID";
  }

  private static String reportViolation(VehicleStateReport report) {
    if (report.getReportedAtMs() <= 0) {
      return "REPORTED_AT_INVALID";
    }
    for (VehicleStateField field : report.getFieldsList()) {
      String violation = fieldViolation(field);
      if (violation != null) {
        return violation;
      }
    }
    return null;
  }

  private static String fieldViolation(VehicleStateField field) {
    if (field.getQualityValue() == 0) {
      return "QUALITY_UNSPECIFIED";
    }
    if (VehicleFieldQuality.forNumber(field.getQualityValue()) == null) {
      return "QUALITY_UNKNOWN";
    }
    if (field.getCollectedAtMs() <= 0) {
      return "COLLECTED_AT_INVALID";
    }
    if (field.getQuality() != VehicleFieldQuality.VEHICLE_FIELD_QUALITY_VALID
        && field.hasValue()) {
      return "VALUE_PRESENT_WITHOUT_VALID_QUALITY";
    }
    return null;
  }

  // ---- parsing / io ------------------------------------------------------
  private static Message parsePayload(String payloadType, byte[] payload) throws Exception {
    switch (payloadType) {
      case "vehicle.rvo.v1.RemoteOperationRequest":
        return RemoteOperationRequest.parseFrom(payload);
      case "vehicle.rvo.v1.RemoteOperationAck":
        return RemoteOperationAck.parseFrom(payload);
      case "vehicle.rvo.v1.RemoteOperationProgress":
        return RemoteOperationProgress.parseFrom(payload);
      case "vehicle.rvo.v1.RemoteOperationResult":
        return RemoteOperationResult.parseFrom(payload);
      case "vehicle.rvo.v1.VehicleStateReport":
        return VehicleStateReport.parseFrom(payload);
      default:
        throw new IllegalArgumentException("Unregistered payload_type: " + payloadType);
    }
  }

  private static RemoteOperationRequest parseRequest(byte[] bytes) throws Exception {
    return RemoteOperationRequest.parseFrom(bytes);
  }

  private static RemoteOperationAck parseAck(byte[] bytes) throws Exception {
    return RemoteOperationAck.parseFrom(bytes);
  }

  private static RemoteOperationProgress parseProgress(byte[] bytes) throws Exception {
    return RemoteOperationProgress.parseFrom(bytes);
  }

  private static RemoteOperationResult parseResult(byte[] bytes) throws Exception {
    return RemoteOperationResult.parseFrom(bytes);
  }

  private static VehicleStateReport parseReport(byte[] bytes) throws Exception {
    return VehicleStateReport.parseFrom(bytes);
  }

  private static VehicleStateField parseStateField(byte[] bytes) throws Exception {
    return VehicleStateField.parseFrom(bytes);
  }

  private static byte[] golden(String file) throws Exception {
    return Files.readAllBytes(GOLDEN.resolve(file));
  }

  private static String sha256(byte[] data) throws Exception {
    java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
    StringBuilder hex = new StringBuilder();
    for (byte b : digest.digest(data)) {
      hex.append(String.format("%02x", b));
    }
    return hex.toString();
  }

  // ---- reporting ---------------------------------------------------------
  private static void expect(boolean condition, String what) {
    checks++;
    if (condition) {
      System.out.println("  ✓ " + what);
    } else {
      failures++;
      System.out.println("  ✗ " + what);
    }
  }

  private static void expectEq(Object expected, Object actual, String what) {
    checks++;
    if (Objects.equals(expected, actual)) {
      System.out.println("  ✓ " + what);
    } else {
      failures++;
      System.out.println("  ✗ " + what + " (expected=" + expected + ", actual=" + actual + ")");
    }
  }
}
