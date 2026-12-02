import com.google.protobuf.ByteString;
import com.google.protobuf.UnknownFieldSet;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import vehicle.common.v1.Envelope;
import vehicle.rvo.v1.ClimateZone;
import vehicle.rvo.v1.FindVehicleMode;
import vehicle.rvo.v1.RemoteOperationAck;
import vehicle.rvo.v1.RemoteOperationAckStatus;
import vehicle.rvo.v1.RemoteOperationOutcome;
import vehicle.rvo.v1.RemoteOperationParameters;
import vehicle.rvo.v1.RemoteOperationProgress;
import vehicle.rvo.v1.RemoteOperationProgressPhase;
import vehicle.rvo.v1.RemoteOperationRequest;
import vehicle.rvo.v1.RemoteOperationResult;
import vehicle.rvo.v1.RemoteOperationTarget;
import vehicle.rvo.v1.RemoteOperationTargetAck;
import vehicle.rvo.v1.RemoteOperationTargetResult;
import vehicle.rvo.v1.RemoteOperationType;
import vehicle.rvo.v1.RemoteTargetAction;
import vehicle.rvo.v1.VehicleFieldQuality;
import vehicle.rvo.v1.VehicleStateField;
import vehicle.rvo.v1.VehicleStateReport;

/**
 * CR-012 RVO golden producer (PAR-PROTO-DSN-CR-012 §7.1, SPEC 设计 §15.4).
 *
 * <p>Emits the canonical Java reference serialization bytes for the five RVO
 * payloads plus the wire-compatibility, optional-presence and Envelope bridge
 * vectors. VEH-PROTO/TBOX generate C++ from the same source/DescriptorSet and
 * MUST round-trip byte-identically against these bytes. Nothing here is a
 * business acceptance decision: fail-closed reference semantics live in
 * verify/RvoIntegrationCheck.java.
 *
 * <p>verify/golden/manifest-cr012.json records the contract release, source and
 * DescriptorSet SHA-256, the reason-code registry hash, toolchain, and every
 * golden file name, byte length and SHA-256. Its own SHA-256 is recorded in
 * provenance/vehicle-proto-baseline.yaml (cr012_extension) and re-checked by
 * verify/run_verify.sh.
 */
public class RvoGoldenProducer {
  private static final Path OUT = Paths.get("verify/golden/expected");
  private static final long T0 = 1800000000000L;
  private static final String VIN = "LVIN0000000000001";
  private static final String SERVICE = "vehicle.rvo";
  private static final String PROTOCOL_VERSION = "rvo-v1";
  private static final String CAPABILITY_VERSION = "rvo-cap-1";
  private static final String DEVICE_ID = "dev-tbox-0001";
  private static final String PAYLOAD_REQUEST = "vehicle.rvo.v1.RemoteOperationRequest";
  private static final String PAYLOAD_ACK = "vehicle.rvo.v1.RemoteOperationAck";
  private static final String PAYLOAD_PROGRESS = "vehicle.rvo.v1.RemoteOperationProgress";
  private static final String PAYLOAD_RESULT = "vehicle.rvo.v1.RemoteOperationResult";
  private static final String PAYLOAD_STATE = "vehicle.rvo.v1.VehicleStateReport";

  /** Golden file set in deterministic creation order (manifest + checks use it). */
  private static final List<String> GOLDENS = new ArrayList<>();
  private static final List<String> DIRECTIONS = new ArrayList<>();

  public static void main(String[] args) throws Exception {
    Files.createDirectories(OUT);

    // ---- Request vectors (§7.1: STATE_REFRESH / FIND_VEHICLE / presence / flat targets)
    RemoteOperationRequest stateRefresh = RemoteOperationRequest.newBuilder()
        .setOperationType(RemoteOperationType.REMOTE_OPERATION_TYPE_STATE_REFRESH)
        .addRequestedFields("lock_state")
        .addRequestedFields("climate_state")
        .setCapabilityVersion(CAPABILITY_VERSION)
        .build();
    // parameters present, optional duration/zone/temp/duration_minutes absent.
    RemoteOperationRequest findVehicle = RemoteOperationRequest.newBuilder()
        .setOperationType(RemoteOperationType.REMOTE_OPERATION_TYPE_FIND_VEHICLE)
        .setParameters(RemoteOperationParameters.newBuilder()
            .setMode(FindVehicleMode.FIND_VEHICLE_MODE_LIGHT_AND_HORN)
            .setDurationSeconds(10))
        .setCapabilityVersion(CAPABILITY_VERSION)
        .build();
    // LOCK/UNLOCK use flat targets without an independent action (optional absent).
    RemoteOperationRequest lockFlat = RemoteOperationRequest.newBuilder()
        .setOperationType(RemoteOperationType.REMOTE_OPERATION_TYPE_LOCK)
        .addTargets(RemoteOperationTarget.newBuilder().setTargetKey("door.front.left"))
        .addTargets(RemoteOperationTarget.newBuilder().setTargetKey("door.front.right"))
        .setCapabilityVersion(CAPABILITY_VERSION)
        .build();
    RemoteOperationRequest windowOpen = RemoteOperationRequest.newBuilder()
        .setOperationType(RemoteOperationType.REMOTE_OPERATION_TYPE_WINDOW_OPEN)
        .addTargets(RemoteOperationTarget.newBuilder()
            .setTargetKey("window.front.left")
            .setAction(RemoteTargetAction.REMOTE_TARGET_ACTION_OPEN)
            .setPositionPercent(50))
        .setCapabilityVersion(CAPABILITY_VERSION)
        .build();
    RemoteOperationRequest climateOn = RemoteOperationRequest.newBuilder()
        .setOperationType(RemoteOperationType.REMOTE_OPERATION_TYPE_CLIMATE_ON)
        .setParameters(RemoteOperationParameters.newBuilder()
            .setTargetTempDecicelsius(225)
            .setZone(ClimateZone.CLIMATE_ZONE_ALL)
            .setDurationMinutes(15))
        .setCapabilityVersion(CAPABILITY_VERSION)
        .build();
    // UNSPECIFIED is wire-legal but business fail-closed (reference vector).
    RemoteOperationRequest unspecified = RemoteOperationRequest.newBuilder()
        .setOperationTypeValue(0)
        .setCapabilityVersion(CAPABILITY_VERSION)
        .build();
    RemoteOperationRequest unknownEnum = RemoteOperationRequest.newBuilder()
        .setOperationTypeValue(99)
        .setCapabilityVersion(CAPABILITY_VERSION)
        .build();
    RemoteOperationRequest unknownField = findVehicle.toBuilder()
        .setUnknownFields(UnknownFieldSet.newBuilder()
            .addField(999, UnknownFieldSet.Field.newBuilder().addVarint(4242L).build())
            .build())
        .build();

    // ---- Ack vectors (§7.1: ACCEPTED / REJECTED-2002 / DUPLICATE / per-target)
    RemoteOperationAck ackAccepted = RemoteOperationAck.newBuilder()
        .setAckStatus(RemoteOperationAckStatus.REMOTE_OPERATION_ACK_STATUS_ACCEPTED)
        .setReasonCode(0)
        .setOccurredAtMs(T0 + 1000)
        .addTargets(targetAck("door.front.left",
            RemoteOperationAckStatus.REMOTE_OPERATION_ACK_STATUS_ACCEPTED, 0))
        .build();
    RemoteOperationAck ackRejected = RemoteOperationAck.newBuilder()
        .setAckStatus(RemoteOperationAckStatus.REMOTE_OPERATION_ACK_STATUS_REJECTED)
        .setReasonCode(2002)
        .setOccurredAtMs(T0 + 1000)
        .addTargets(targetAck("door.front.left",
            RemoteOperationAckStatus.REMOTE_OPERATION_ACK_STATUS_REJECTED, 2002))
        .build();
    RemoteOperationAck ackDuplicate = RemoteOperationAck.newBuilder()
        .setAckStatus(RemoteOperationAckStatus.REMOTE_OPERATION_ACK_STATUS_DUPLICATE)
        .setReasonCode(0)
        .setOccurredAtMs(T0 + 1000)
        .addTargets(targetAck("door.front.left",
            RemoteOperationAckStatus.REMOTE_OPERATION_ACK_STATUS_DUPLICATE, 0))
        .build();
    RemoteOperationAck ackPerTarget = RemoteOperationAck.newBuilder()
        .setAckStatus(RemoteOperationAckStatus.REMOTE_OPERATION_ACK_STATUS_ACCEPTED)
        .setReasonCode(0)
        .setOccurredAtMs(T0 + 1000)
        .addTargets(targetAck("door.front.left",
            RemoteOperationAckStatus.REMOTE_OPERATION_ACK_STATUS_ACCEPTED, 0))
        .addTargets(targetAck("window.front.left",
            RemoteOperationAckStatus.REMOTE_OPERATION_ACK_STATUS_REJECTED, 3002))
        .build();

    // ---- Progress vectors (§7.1: three phases + progress_seq + targets) ------
    RemoteOperationProgress progressValidating = progress(
        RemoteOperationProgressPhase.REMOTE_OPERATION_PROGRESS_PHASE_VALIDATING, 1);
    RemoteOperationProgress progressDispatching = progress(
        RemoteOperationProgressPhase.REMOTE_OPERATION_PROGRESS_PHASE_DISPATCHING, 2);
    RemoteOperationProgress progressExecuting = progress(
        RemoteOperationProgressPhase.REMOTE_OPERATION_PROGRESS_PHASE_EXECUTING, 3);

    // ---- Result vectors (§7.1: SUCCEEDED/PARTIAL/FAILED/UNKNOWN-9002) --------
    RemoteOperationResult resultSucceeded = RemoteOperationResult.newBuilder()
        .setOutcome(RemoteOperationOutcome.REMOTE_OPERATION_OUTCOME_SUCCEEDED)
        .setReasonCode(0)
        .setResultSeq(1)
        .setOccurredAtMs(T0 + 3000)
        .addTargets(targetResult("door.front.left",
            RemoteOperationOutcome.REMOTE_OPERATION_OUTCOME_SUCCEEDED, 0, T0 + 2900))
        .addFields(lockStateField(1L, VehicleFieldQuality.VEHICLE_FIELD_QUALITY_VALID, 42))
        .build();
    RemoteOperationResult resultPartial = RemoteOperationResult.newBuilder()
        .setOutcome(RemoteOperationOutcome.REMOTE_OPERATION_OUTCOME_PARTIAL)
        .setReasonCode(5002)
        .setResultSeq(1)
        .setOccurredAtMs(T0 + 3000)
        .addTargets(targetResult("door.front.left",
            RemoteOperationOutcome.REMOTE_OPERATION_OUTCOME_SUCCEEDED, 0, null))
        .addTargets(targetResult("door.front.right",
            RemoteOperationOutcome.REMOTE_OPERATION_OUTCOME_FAILED, 5002, null))
        .build();
    RemoteOperationResult resultFailed = RemoteOperationResult.newBuilder()
        .setOutcome(RemoteOperationOutcome.REMOTE_OPERATION_OUTCOME_FAILED)
        .setReasonCode(5002)
        .setResultSeq(1)
        .setOccurredAtMs(T0 + 3000)
        .addTargets(targetResult("door.front.left",
            RemoteOperationOutcome.REMOTE_OPERATION_OUTCOME_FAILED, 5002, null))
        .build();
    RemoteOperationResult resultUnknown = RemoteOperationResult.newBuilder()
        .setOutcome(RemoteOperationOutcome.REMOTE_OPERATION_OUTCOME_UNKNOWN)
        .setReasonCode(9002)
        .setResultSeq(1)
        .setOccurredAtMs(T0 + 3000)
        .addTargets(targetResult("door.front.left",
            RemoteOperationOutcome.REMOTE_OPERATION_OUTCOME_UNKNOWN, 9002, null))
        .build();

    // ---- VehicleStateReport vectors (§7.1) ----------------------------------
    VehicleStateReport reportValid = VehicleStateReport.newBuilder()
        .setReportedAtMs(T0 + 4000)
        .addFields(lockStateField(1L, VehicleFieldQuality.VEHICLE_FIELD_QUALITY_VALID, 42))
        .build();
    // quality non-VALID / no valid value => value absent (never 0).
    VehicleStateReport reportUnsupported = VehicleStateReport.newBuilder()
        .setReportedAtMs(T0 + 4000)
        .addFields(VehicleStateField.newBuilder()
            .setFieldCode("seat_heating_state")
            .setQuality(VehicleFieldQuality.VEHICLE_FIELD_QUALITY_UNSUPPORTED)
            .setCollectedAtMs(T0 + 3900))
        .build();
    VehicleStateReport reportUnknown = VehicleStateReport.newBuilder()
        .setReportedAtMs(T0 + 4000)
        .addFields(VehicleStateField.newBuilder()
            .setFieldCode("climate_state")
            .setQuality(VehicleFieldQuality.VEHICLE_FIELD_QUALITY_UNKNOWN)
            .setCollectedAtMs(T0 + 3900))
        .build();
    VehicleStateReport reportWithSourceVersion = VehicleStateReport.newBuilder()
        .setReportedAtMs(T0 + 4000)
        .addFields(VehicleStateField.newBuilder()
            .setFieldCode("climate_state")
            .setValue(225L)
            .setQuality(VehicleFieldQuality.VEHICLE_FIELD_QUALITY_VALID)
            .setCollectedAtMs(T0 + 3900)
            .setSourceVersion(7L))
        .build();

    // ---- optional tri-state (value present 0 vs absent) ---------------------
    VehicleStateField valueZero = VehicleStateField.newBuilder()
        .setFieldCode("lock_state")
        .setValue(0L)
        .setQuality(VehicleFieldQuality.VEHICLE_FIELD_QUALITY_VALID)
        .setCollectedAtMs(T0 + 3900)
        .build();
    VehicleStateField valueAbsent = VehicleStateField.newBuilder()
        .setFieldCode("lock_state")
        .setQuality(VehicleFieldQuality.VEHICLE_FIELD_QUALITY_INVALID)
        .setCollectedAtMs(T0 + 3900)
        .build();

    // ---- Envelope vectors (§7.1: empty device_id, Key=VIN=Envelope.vin, rewrite)
    byte[] requestEnvelope = requestEnvelope("msg-dn-0001", "", findVehicle.toByteArray(),
        "op-0001", "op-0001/attempt-1", T0 + 60000);
    Envelope.VehicleMessageEnvelope requestEnvelopeMessage = Envelope.VehicleMessageEnvelope.parseFrom(
        requestEnvelope);
    byte[] requestEnvelopeRewritten = requestEnvelopeMessage.toBuilder()
        .setDeviceId(DEVICE_ID).build().toByteArray();

    // VAGW must preserve unknown fields while filling only device_id.
    byte[] unknownFieldEnvelope = Envelope.VehicleMessageEnvelope.parseFrom(requestEnvelope)
        .toBuilder()
        .setUnknownFields(UnknownFieldSet.newBuilder()
            .addField(1000, UnknownFieldSet.Field.newBuilder().addVarint(7L).build())
            .build())
        .build().toByteArray();
    byte[] unknownFieldEnvelopeRewritten = Envelope.VehicleMessageEnvelope.parseFrom(unknownFieldEnvelope)
        .toBuilder()
        .setDeviceId(DEVICE_ID)
        .build().toByteArray();

    byte[] ackEnvelope = eventEnvelope("msg-up-0001", PAYLOAD_ACK, ackAccepted.toByteArray(),
        T0 + 1000);
    byte[] stateEnvelope = eventEnvelope("msg-up-0002", PAYLOAD_STATE,
        reportValid.toByteArray(), T0 + 4000);

    // ---- write goldens -----------------------------------------------------
    write("rvo_request_state_refresh.bin", stateRefresh);
    write("rvo_request_find_vehicle.bin", findVehicle);
    write("rvo_request_lock_flat_targets.bin", lockFlat);
    write("rvo_request_window_open_position.bin", windowOpen);
    write("rvo_request_climate_on.bin", climateOn);
    write("rvo_request_unspecified.bin", unspecified);
    write("rvo_request_unknown_enum.bin", unknownEnum);
    write("rvo_request_unknown_field.bin", unknownField);
    write("rvo_ack_accepted.bin", ackAccepted);
    write("rvo_ack_rejected_2002.bin", ackRejected);
    write("rvo_ack_duplicate.bin", ackDuplicate);
    write("rvo_ack_per_target.bin", ackPerTarget);
    write("rvo_progress_validating.bin", progressValidating);
    write("rvo_progress_dispatching.bin", progressDispatching);
    write("rvo_progress_executing.bin", progressExecuting);
    write("rvo_result_succeeded.bin", resultSucceeded);
    write("rvo_result_partial.bin", resultPartial);
    write("rvo_result_failed.bin", resultFailed);
    write("rvo_result_unknown_9002.bin", resultUnknown);
    write("rvo_state_report_valid.bin", reportValid);
    write("rvo_state_report_unsupported_absent.bin", reportUnsupported);
    write("rvo_state_report_unknown.bin", reportUnknown);
    write("rvo_state_report_source_version.bin", reportWithSourceVersion);
    write("rvo_vsf_value_zero.bin", valueZero);
    write("rvo_vsf_value_absent.bin", valueAbsent);
    writeBytes("envelope_rvo_request_empty_device_id.bin", requestEnvelope);
    writeBytes("envelope_rvo_request_vagw_rewrite.bin", requestEnvelopeRewritten);
    writeBytes("envelope_rvo_request_unknown_field.bin", unknownFieldEnvelope);
    writeBytes("envelope_rvo_request_unknown_field_rewrite.bin", unknownFieldEnvelopeRewritten);
    writeBytes("envelope_rvo_ack.bin", ackEnvelope);
    writeBytes("envelope_rvo_state_report.bin", stateEnvelope);

    // ---- deterministic manifest -------------------------------------------
    Path manifest = Paths.get("verify/golden/manifest-cr012.json");
    Files.write(manifest, manifestJson().getBytes(StandardCharsets.UTF_8));

    System.out.println("[java] CR-012 RVO golden files written:");
    for (String file : GOLDENS) {
      Path path = OUT.resolve(file);
      System.out.println("  " + file + ": " + Files.size(path) + " bytes  sha256="
          + sha256(Files.readAllBytes(path)));
    }
    System.out.println("  manifest-cr012.json: " + Files.size(manifest) + " bytes  sha256="
        + sha256(Files.readAllBytes(manifest)));
  }

  // ---- builders ----------------------------------------------------------
  private static RemoteOperationTargetAck targetAck(String targetKey,
      RemoteOperationAckStatus status, int reasonCode) {
    return RemoteOperationTargetAck.newBuilder()
        .setTargetKey(targetKey)
        .setAckStatus(status)
        .setReasonCode(reasonCode)
        .build();
  }

  private static RemoteOperationTargetResult targetResult(String targetKey,
      RemoteOperationOutcome outcome, int reasonCode, Long detailTimeMs) {
    RemoteOperationTargetResult.Builder builder = RemoteOperationTargetResult.newBuilder()
        .setTargetKey(targetKey)
        .setOutcome(outcome)
        .setReasonCode(reasonCode);
    if (detailTimeMs != null) {
      builder.setDetailTimeMs(detailTimeMs);
    }
    return builder.build();
  }

  private static RemoteOperationProgress progress(RemoteOperationProgressPhase phase, long seq) {
    // Progress targets carry no terminal outcome yet; the phase is the fact.
    return RemoteOperationProgress.newBuilder()
        .setPhase(phase)
        .setProgressSeq(seq)
        .setOccurredAtMs(T0 + 2000 + seq * 100)
        .addTargets(targetResult("door.front.left",
            RemoteOperationOutcome.REMOTE_OPERATION_OUTCOME_UNSPECIFIED, 0, null))
        .build();
  }

  private static VehicleStateField lockStateField(long value, VehicleFieldQuality quality,
      long sourceVersion) {
    return VehicleStateField.newBuilder()
        .setFieldCode("lock_state")
        .setValue(value)
        .setQuality(quality)
        .setCollectedAtMs(T0 + 3900)
        .setSourceVersion(sourceVersion)
        .build();
  }

  private static byte[] requestEnvelope(String messageId, String deviceId, byte[] payload,
      String requestId, String idempotencyKey, long expireAtMs) {
    return Envelope.VehicleMessageEnvelope.newBuilder()
        .setRequestId(requestId)
        .setTimestampMs(T0)
        .setProtocolVersion(PROTOCOL_VERSION)
        .setDeviceId(deviceId)
        .setVin(VIN)
        .setIdempotencyKey(idempotencyKey)
        .setPayloadType(PAYLOAD_REQUEST)
        .setPayload(ByteString.copyFrom(payload))
        .setMessageId(messageId)
        .setMessageKind(Envelope.MessageKind.MESSAGE_KIND_REQUEST)
        .setService(SERVICE)
        .setExpireAtMs(expireAtMs)
        .build()
        .toByteArray();
  }

  private static byte[] eventEnvelope(String messageId, String payloadType, byte[] payload,
      long expireAtMs) {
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
        .setExpireAtMs(expireAtMs)
        .build()
        .toByteArray();
  }

  // ---- io / hashing ------------------------------------------------------
  private static void write(String file, com.google.protobuf.MessageLite message)
      throws Exception {
    writeBytes(file, message.toByteArray());
  }

  private static void writeBytes(String file, byte[] bytes) throws Exception {
    Files.write(OUT.resolve(file), bytes);
    GOLDENS.add(file);
  }

  private static String manifestJson() throws Exception {
    StringBuilder sb = new StringBuilder();
    sb.append("{\n");
    sb.append("  \"cr\": \"PAR-PROTO-DSN-CR-012\",\n");
    sb.append("  \"contract\": \"vehicle/rvo/v1/rvo.proto\",\n");
    sb.append("  \"package\": \"vehicle.rvo.v1\",\n");
    sb.append("  \"protocol_version\": \"").append(PROTOCOL_VERSION).append("\",\n");
    sb.append("  \"service\": \"").append(SERVICE).append("\",\n");
    sb.append("  \"envelope\": \"vehicle.common.v1.Envelope.VehicleMessageEnvelope\",\n");
    sb.append("  \"release_set\": [\"PAR-PROTO\", \"VEH-PROTO/TBOX\", \"VAGW\", \"IOV-TSP\"],\n");
    sb.append("  \"directions\": [\n");
    sb.append("    {\"payload_type\": \"vehicle.rvo.v1.RemoteOperationRequest\", ")
        .append("\"direction\": \"DOWNLINK\", \"message_kind\": \"REQUEST\"},\n");
    sb.append("    {\"payload_type\": \"vehicle.rvo.v1.RemoteOperationAck\", ")
        .append("\"direction\": \"UPLINK\", \"message_kind\": \"EVENT\"},\n");
    sb.append("    {\"payload_type\": \"vehicle.rvo.v1.RemoteOperationProgress\", ")
        .append("\"direction\": \"UPLINK\", \"message_kind\": \"EVENT\"},\n");
    sb.append("    {\"payload_type\": \"vehicle.rvo.v1.RemoteOperationResult\", ")
        .append("\"direction\": \"UPLINK\", \"message_kind\": \"EVENT\"},\n");
    sb.append("    {\"payload_type\": \"vehicle.rvo.v1.VehicleStateReport\", ")
        .append("\"direction\": \"UPLINK\", \"message_kind\": \"EVENT\"}\n");
    sb.append("  ],\n");
    Path proto = Paths.get("iov-cloud-proto-rvo/src/main/proto/vehicle/rvo/v1/rvo.proto");
    sb.append("  \"source\": {\n");
    sb.append("    \"root\": \"iov-cloud-proto-rvo/src/main/proto\",\n");
    sb.append("    \"files\": {\"vehicle/rvo/v1/rvo.proto\": \"")
        .append(sha256(Files.readAllBytes(proto))).append("\"}\n");
    sb.append("  },\n");
    Path descriptor = Paths.get("descriptors/vehicle-rvo-v1.pb");
    sb.append("  \"descriptor\": {\n");
    sb.append("    \"path\": \"descriptors/vehicle-rvo-v1.pb\",\n");
    sb.append("    \"sha256\": \"").append(sha256(Files.readAllBytes(descriptor)))
        .append("\"\n");
    sb.append("  },\n");
    Path reasonCodes = Paths.get("verify/rvo-reason-codes.json");
    sb.append("  \"reason_codes\": {\n");
    sb.append("    \"registry\": \"verify/rvo-reason-codes.json\",\n");
    sb.append("    \"count\": 18,\n");
    sb.append("    \"sha256\": \"").append(sha256(Files.readAllBytes(reasonCodes)))
        .append("\"\n");
    sb.append("  },\n");
    sb.append("  \"toolchain\": {\"protoc\": \"3.25.5\", \"protobuf_java\": \"3.25.5\", ")
        .append("\"buf\": \"1.72.0\", \"maven\": \"3.9.14\", \"jdk\": \"17\"},\n");
    sb.append("  \"golden\": [\n");
    for (int i = 0; i < GOLDENS.size(); i++) {
      String file = GOLDENS.get(i);
      Path path = OUT.resolve(file);
      sb.append("    {\"file\": \"").append(file)
          .append("\", \"bytes\": ").append(Files.size(path))
          .append(", \"sha256\": \"").append(sha256(Files.readAllBytes(path)))
          .append("\"}");
      sb.append(i == GOLDENS.size() - 1 ? "\n" : ",\n");
    }
    sb.append("  ]\n");
    sb.append("}\n");
    return sb.toString();
  }

  static String sha256(byte[] data) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    byte[] hash = digest.digest(data);
    StringBuilder hex = new StringBuilder();
    for (byte b : hash) {
      hex.append(String.format("%02x", b));
    }
    return hex.toString();
  }
}
