import com.google.protobuf.DescriptorProtos;
import com.google.protobuf.DescriptorProtos.DescriptorProto;
import com.google.protobuf.DescriptorProtos.EnumDescriptorProto;
import com.google.protobuf.DescriptorProtos.EnumValueDescriptorProto;
import com.google.protobuf.DescriptorProtos.FieldDescriptorProto;
import com.google.protobuf.DescriptorProtos.FileDescriptorProto;
import java.io.FileInputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * CR-012 RVO contract check (PAR-PROTO-DSN-CR-012 §7.2 item 4, SPEC 设计 §15.4).
 *
 * <p>Asserts the shipped DescriptorSet, the canonical source options, the frozen
 * field/enum/presence table, the unchanged common Envelope boundary, the RVO
 * PayloadType/direction registry and the machine-readable reason_code registry.
 * This class never invents schema: every expectation is copied from the design
 * table so an accidental source/descriptor drift fails the gate.
 */
public class RvoContractCheck {
  private static final String PROTO_FILE = "vehicle/rvo/v1/rvo.proto";
  private static final String PACKAGE = "vehicle.rvo.v1";
  private static final String SERVICE = "vehicle.rvo";
  private static final String PROTOCOL_VERSION = "rvo-v1";
  private static final String ENVELOPE = "vehicle.common.v1.VehicleMessageEnvelope";

  private static int checks = 0;
  private static int failures = 0;

  private static final Set<String> MESSAGES = setOf(
      "RemoteOperationTarget", "RemoteOperationParameters", "RemoteOperationTargetAck",
      "RemoteOperationTargetResult", "VehicleStateField", "RemoteOperationRequest",
      "RemoteOperationAck", "RemoteOperationProgress", "RemoteOperationResult",
      "VehicleStateReport");

  private static final Map<String, List<String>> ENUMS = new LinkedHashMap<>();
  private static final Map<String, List<FieldSpec>> FIELDS = new LinkedHashMap<>();

  static {
    ENUMS.put("RemoteOperationType", Arrays.asList(
        "0:REMOTE_OPERATION_TYPE_UNSPECIFIED", "1:REMOTE_OPERATION_TYPE_STATE_REFRESH",
        "2:REMOTE_OPERATION_TYPE_FIND_VEHICLE", "3:REMOTE_OPERATION_TYPE_LOCK",
        "4:REMOTE_OPERATION_TYPE_UNLOCK", "5:REMOTE_OPERATION_TYPE_WINDOW_OPEN",
        "6:REMOTE_OPERATION_TYPE_WINDOW_CLOSE", "7:REMOTE_OPERATION_TYPE_CLIMATE_ON",
        "8:REMOTE_OPERATION_TYPE_CLIMATE_OFF"));
    ENUMS.put("RemoteTargetAction", Arrays.asList(
        "0:REMOTE_TARGET_ACTION_UNSPECIFIED", "1:REMOTE_TARGET_ACTION_OPEN",
        "2:REMOTE_TARGET_ACTION_CLOSE"));
    ENUMS.put("FindVehicleMode", Arrays.asList(
        "0:FIND_VEHICLE_MODE_UNSPECIFIED", "1:FIND_VEHICLE_MODE_LIGHT_ONLY",
        "2:FIND_VEHICLE_MODE_HORN_ONLY", "3:FIND_VEHICLE_MODE_LIGHT_AND_HORN"));
    ENUMS.put("ClimateZone", Arrays.asList(
        "0:CLIMATE_ZONE_UNSPECIFIED", "1:CLIMATE_ZONE_DRIVER",
        "2:CLIMATE_ZONE_PASSENGER", "3:CLIMATE_ZONE_ALL"));
    ENUMS.put("RemoteOperationAckStatus", Arrays.asList(
        "0:REMOTE_OPERATION_ACK_STATUS_UNSPECIFIED", "1:REMOTE_OPERATION_ACK_STATUS_ACCEPTED",
        "2:REMOTE_OPERATION_ACK_STATUS_REJECTED", "3:REMOTE_OPERATION_ACK_STATUS_DUPLICATE"));
    ENUMS.put("RemoteOperationProgressPhase", Arrays.asList(
        "0:REMOTE_OPERATION_PROGRESS_PHASE_UNSPECIFIED",
        "1:REMOTE_OPERATION_PROGRESS_PHASE_VALIDATING",
        "2:REMOTE_OPERATION_PROGRESS_PHASE_DISPATCHING",
        "3:REMOTE_OPERATION_PROGRESS_PHASE_EXECUTING"));
    ENUMS.put("RemoteOperationOutcome", Arrays.asList(
        "0:REMOTE_OPERATION_OUTCOME_UNSPECIFIED", "1:REMOTE_OPERATION_OUTCOME_SUCCEEDED",
        "2:REMOTE_OPERATION_OUTCOME_PARTIAL", "3:REMOTE_OPERATION_OUTCOME_FAILED",
        "4:REMOTE_OPERATION_OUTCOME_UNKNOWN"));
    ENUMS.put("VehicleFieldQuality", Arrays.asList(
        "0:VEHICLE_FIELD_QUALITY_UNSPECIFIED", "1:VEHICLE_FIELD_QUALITY_VALID",
        "2:VEHICLE_FIELD_QUALITY_INVALID", "3:VEHICLE_FIELD_QUALITY_UNSUPPORTED",
        "4:VEHICLE_FIELD_QUALITY_UNKNOWN"));

    FIELDS.put("RemoteOperationTarget", Arrays.asList(
        str("target_key", 1), optEnum("action", 2, "RemoteTargetAction"),
        optUint32("position_percent", 3)));
    FIELDS.put("RemoteOperationParameters", Arrays.asList(
        optEnum("mode", 1, "FindVehicleMode"), optUint32("duration_seconds", 2),
        optUint32("target_temp_decicelsius", 3), optEnum("zone", 4, "ClimateZone"),
        optUint32("duration_minutes", 5)));
    FIELDS.put("RemoteOperationTargetAck", Arrays.asList(
        str("target_key", 1), enumF("ack_status", 2, "RemoteOperationAckStatus"),
        uint32("reason_code", 3)));
    FIELDS.put("RemoteOperationTargetResult", Arrays.asList(
        str("target_key", 1), enumF("outcome", 2, "RemoteOperationOutcome"),
        uint32("reason_code", 3), optUint64("detail_time_ms", 4)));
    FIELDS.put("VehicleStateField", Arrays.asList(
        str("field_code", 1), optInt64("value", 2),
        enumF("quality", 3, "VehicleFieldQuality"), int64("collected_at_ms", 4),
        optUint64("source_version", 5)));
    FIELDS.put("RemoteOperationRequest", Arrays.asList(
        enumF("operation_type", 1, "RemoteOperationType"),
        repeatedMsg("targets", 2, "RemoteOperationTarget"),
        msg("parameters", 3, "RemoteOperationParameters"),
        repeatedStr("requested_fields", 4), str("capability_version", 5)));
    FIELDS.put("RemoteOperationAck", Arrays.asList(
        enumF("ack_status", 1, "RemoteOperationAckStatus"), uint32("reason_code", 2),
        int64("occurred_at_ms", 3),
        repeatedMsg("targets", 4, "RemoteOperationTargetAck")));
    FIELDS.put("RemoteOperationProgress", Arrays.asList(
        enumF("phase", 1, "RemoteOperationProgressPhase"), uint64("progress_seq", 2),
        int64("occurred_at_ms", 3),
        repeatedMsg("targets", 4, "RemoteOperationTargetResult")));
    FIELDS.put("RemoteOperationResult", Arrays.asList(
        enumF("outcome", 1, "RemoteOperationOutcome"), uint32("reason_code", 2),
        uint64("result_seq", 3), int64("occurred_at_ms", 4),
        repeatedMsg("targets", 5, "RemoteOperationTargetResult"),
        repeatedMsg("fields", 6, "VehicleStateField")));
    FIELDS.put("VehicleStateReport", Arrays.asList(
        int64("reported_at_ms", 1), repeatedMsg("fields", 2, "VehicleStateField")));
  }

  private static final Map<String, String> EXPECTED_DIRECTIONS = new LinkedHashMap<>();
  static {
    EXPECTED_DIRECTIONS.put("RemoteOperationRequest", "DOWNLINK|REQUEST");
    EXPECTED_DIRECTIONS.put("RemoteOperationAck", "UPLINK|EVENT");
    EXPECTED_DIRECTIONS.put("RemoteOperationProgress", "UPLINK|EVENT");
    EXPECTED_DIRECTIONS.put("RemoteOperationResult", "UPLINK|EVENT");
    EXPECTED_DIRECTIONS.put("VehicleStateReport", "UPLINK|EVENT");
  }

  private static final List<String> EXPECTED_REASON_CODES = Arrays.asList(
      "0:OK", "1004:INVALID_PARAMETER", "2002:OPERATION_EXPIRED", "2003:IDEMPOTENCY_CONFLICT",
      "3001:UNSUPPORTED_OPERATION_TYPE", "3002:UNSUPPORTED_TARGET", "3003:CAPABILITY_MISMATCH",
      "4001:ECU_DENIED_SPEED", "4002:ECU_DENIED_GEAR", "4003:ECU_DENIED_POWER_MODE",
      "4004:ECU_DENIED_CHILD_LOCK", "5001:CONTROLLER_BUSY", "5002:EXEC_FAILED",
      "5003:INCAR_LINK_UNAVAILABLE", "5004:CONTROLLER_SLEEPING", "9001:CONTRACT_VIOLATION",
      "9002:RESULT_UNKNOWN", "9003:INTERNAL_ERROR");

  public static void main(String[] args) throws Exception {
    FileDescriptorProto rvo = loadFile(args[0], PROTO_FILE);
    FileDescriptorProto common = loadFile(args[1], "vehicle/common/v1/envelope.proto");

    checkFileHeader(rvo);
    checkMessageSet(rvo);
    checkEnums(rvo);
    checkFields(rvo);
    checkCommonEnvelope(common);
    checkRegistry();
    checkReasonCodes();

    System.out.println();
    if (failures == 0) {
      System.out.println("  RVO contract check: OK (" + checks + " assertions)");
    } else {
      System.out.println("  RVO contract check: " + failures + " FAILED of " + checks);
      System.exit(1);
    }
  }

  // ---- descriptor + source options ----------------------------------------
  private static void checkFileHeader(FileDescriptorProto rvo) {
    expectEq(PROTO_FILE, rvo.getName(), "descriptor file name");
    expectEq(PACKAGE, rvo.getPackage(), "package");
    expectEq("proto3", rvo.getSyntax(), "syntax");
    expectEq(0, rvo.getDependencyCount(),
        "rvo.proto has no import (no google.protobuf Any/Struct, no copied Envelope)");
    expectEq(0, rvo.getServiceCount(), "rvo.proto declares no service (payload contract only)");
    DescriptorProtos.FileOptions options = rvo.getOptions();
    expect(options.getJavaMultipleFiles(), "java_multiple_files = true");
    expectEq("vehicle.rvo.v1", options.getJavaPackage(), "java_package");
    expectEq("RvoProto", options.getJavaOuterClassname(), "java_outer_classname");
    expect(options.getCcEnableArenas(), "cc_enable_arenas = true");
  }

  private static void checkMessageSet(FileDescriptorProto rvo) {
    Set<String> actual = new LinkedHashSet<>();
    for (DescriptorProto message : rvo.getMessageTypeList()) {
      actual.add(message.getName());
    }
    expectEq(MESSAGES, actual, "exactly the five-payload message set (10 messages)");
  }

  private static void checkEnums(FileDescriptorProto rvo) {
    Set<String> actualNames = new LinkedHashSet<>();
    for (EnumDescriptorProto enumType : rvo.getEnumTypeList()) {
      actualNames.add(enumType.getName());
      List<String> expected = ENUMS.get(enumType.getName());
      if (expected == null) {
        fail("unexpected enum " + enumType.getName());
        continue;
      }
      List<String> actual = new ArrayList<>();
      for (EnumValueDescriptorProto value : enumType.getValueList()) {
        actual.add(value.getNumber() + ":" + value.getName());
      }
      expectEq(expected, actual, "enum " + enumType.getName() + " values");
      expect(actual.get(0).endsWith("_UNSPECIFIED"),
          "enum " + enumType.getName() + " zero value is ..._UNSPECIFIED");
    }
    expectEq(new LinkedHashSet<>(ENUMS.keySet()), actualNames, "exactly the 8 frozen enums");
  }

  private static void checkFields(FileDescriptorProto rvo) {
    for (DescriptorProto message : rvo.getMessageTypeList()) {
      List<FieldSpec> expected = FIELDS.get(message.getName());
      if (expected == null) {
        fail("unexpected message " + message.getName());
        continue;
      }
      expectEq(expected.size(), message.getFieldCount(),
          message.getName() + " field count (append-only, no reserved reuse)");
      Map<Integer, FieldDescriptorProto> byNumber = new LinkedHashMap<>();
      for (FieldDescriptorProto field : message.getFieldList()) {
        byNumber.put(field.getNumber(), field);
      }
      for (FieldSpec spec : expected) {
        FieldDescriptorProto field = byNumber.get(spec.number);
        String label = message.getName() + "." + spec.name;
        if (field == null) {
          fail(label + " (field " + spec.number + ") missing");
          continue;
        }
        expectEq(spec.name, field.getName(), label + " name");
        expectEq(spec.type, field.getType(), label + " type");
        expectEq(spec.repeated, field.getLabel() == FieldDescriptorProto.Label.LABEL_REPEATED,
            label + " repeated=" + spec.repeated);
        expectEq(spec.optional, field.getProto3Optional(), label + " proto3 optional");
        if (spec.typeName != null) {
          expectEq("." + PACKAGE + "." + spec.typeName, field.getTypeName(),
              label + " type_name");
        } else {
          expectEq("", field.getTypeName(), label + " has no type_name");
        }
      }
    }
  }

  /** Common Envelope boundary must stay byte-compatible with §15.2 (common is SSOT). */
  private static void checkCommonEnvelope(FileDescriptorProto common) {
    DescriptorProto envelope = null;
    for (DescriptorProto message : common.getMessageTypeList()) {
      if (message.getName().equals("VehicleMessageEnvelope")) {
        envelope = message;
      }
    }
    if (envelope == null) {
      fail("common VehicleMessageEnvelope missing");
      return;
    }
    expectEq(16, envelope.getFieldCount(), "common Envelope field count unchanged (1..16)");
    Map<Integer, FieldDescriptorProto> byNumber = new LinkedHashMap<>();
    for (FieldDescriptorProto field : envelope.getFieldList()) {
      byNumber.put(field.getNumber(), field);
    }
    expectField(byNumber, 4, "device_id", FieldDescriptorProto.Type.TYPE_STRING, false, false);
    expectField(byNumber, 5, "vin", FieldDescriptorProto.Type.TYPE_STRING, false, false);
    expectField(byNumber, 8, "idempotency_key", FieldDescriptorProto.Type.TYPE_STRING, true, false);
    expectField(byNumber, 9, "payload_type", FieldDescriptorProto.Type.TYPE_STRING, false, false);
    expectField(byNumber, 10, "payload", FieldDescriptorProto.Type.TYPE_BYTES, false, false);
    expectField(byNumber, 11, "message_id", FieldDescriptorProto.Type.TYPE_STRING, false, false);
    expectField(byNumber, 12, "correlation_id", FieldDescriptorProto.Type.TYPE_STRING, true, false);
    expectField(byNumber, 13, "message_kind", FieldDescriptorProto.Type.TYPE_ENUM, false, false);
    expectField(byNumber, 14, "service", FieldDescriptorProto.Type.TYPE_STRING, false, false);
    expectField(byNumber, 15, "expire_at_ms", FieldDescriptorProto.Type.TYPE_INT64, true, false);
  }

  private static void expectField(Map<Integer, FieldDescriptorProto> byNumber, int number,
      String name, FieldDescriptorProto.Type type, boolean optional, boolean repeated) {
    FieldDescriptorProto field = byNumber.get(number);
    if (field == null) {
      fail("common Envelope field " + number + " missing");
      return;
    }
    expectEq(name, field.getName(), "common Envelope." + number + " name");
    expectEq(type, field.getType(), "common Envelope." + number + " type");
    expectEq(optional, field.getProto3Optional(), "common Envelope." + number + " optional");
    expectEq(repeated, field.getLabel() == FieldDescriptorProto.Label.LABEL_REPEATED,
        "common Envelope." + number + " repeated");
  }

  // ---- registry + reason codes -------------------------------------------
  private static void checkRegistry() throws Exception {
    String yaml = Files.readString(Paths.get("provenance/vehicle-proto-baseline.yaml"));

    // payload_type_registry.rvo list — the same five full names PayloadTypeCheck resolves.
    Set<String> declared = parsePayloadTypeRegistryList(yaml, "rvo");
    Set<String> expected = new LinkedHashSet<>();
    for (String message : EXPECTED_DIRECTIONS.keySet()) {
      expected.add(PACKAGE + "." + message);
    }
    expectEq(expected, declared, "payload_type_registry.rvo exact five full names");

    // rvo_payload_registry — direction/kind/service/version per payload.
    Map<String, Map<String, String>> registry = parseRecordList(yaml, "rvo_payload_registry");
    expectEq(expected, new LinkedHashSet<>(registry.keySet()),
        "rvo_payload_registry covers the same five payloads");
    for (Map.Entry<String, String> expectedEntry : EXPECTED_DIRECTIONS.entrySet()) {
      String payloadType = PACKAGE + "." + expectedEntry.getKey();
      Map<String, String> record = registry.get(payloadType);
      if (record == null) {
        fail("registry entry missing: " + payloadType);
        continue;
      }
      String[] directionAndKind = expectedEntry.getValue().split("\\|");
      expectEq(directionAndKind[0], record.get("direction"), payloadType + " direction");
      expectEq(directionAndKind[1], record.get("message_kind"), payloadType + " message_kind");
      expectEq(SERVICE, record.get("service"), payloadType + " service");
      expectEq(PROTOCOL_VERSION, record.get("protocol_version"),
          payloadType + " protocol_version");
    }

    Map<String, String> artifact = parseFlatBlock(yaml, "rvo_artifact");
    expectEq("iov-cloud-proto-rvo", artifact.get("module"), "rvo_artifact.module");
    expect(artifact.get("coordinates") != null
        && artifact.get("coordinates").startsWith("net.hwyz.iov.cloud.proto:proto-rvo:"),
        "rvo_artifact.coordinates = proto-rvo artifact");
    expectEq("vehicle/rvo/v1/rvo.proto", artifact.get("proto_file"), "rvo_artifact.proto_file");
    expectEq("descriptors/vehicle-rvo-v1.pb", artifact.get("descriptor_set"),
        "rvo_artifact.descriptor_set");
    expectEq(SERVICE, artifact.get("service"), "rvo_artifact.service");
    expectEq(PROTOCOL_VERSION, artifact.get("protocol_version"), "rvo_artifact.protocol_version");
    expectEq(ENVELOPE, artifact.get("envelope"), "rvo_artifact.envelope");
    expectEq("proto-vehicle-common",
        artifact.get("depends_on") == null ? null
            : artifact.get("depends_on").replace("[", "").replace("]", "").trim(),
        "rvo_artifact.depends_on = proto-vehicle-common only");
    expect(isSha256(artifact.get("proto_sha256")), "rvo_artifact.proto_sha256 is sha256");
    expect(isSha256(artifact.get("descriptor_sha256")),
        "rvo_artifact.descriptor_sha256 is sha256");

    Map<String, String> extension = parseFlatBlock(yaml, "cr012_extension");
    expectEq(PROTOCOL_VERSION, extension.get("protocol_version"), "cr012_extension.protocol_version");
    expectEq("verify/rvo-reason-codes.json", extension.get("reason_code_registry"),
        "cr012_extension.reason_code_registry");
    expectEq("18", extension.get("reason_code_count"), "cr012_extension.reason_code_count");
    expect(isSha256(extension.get("reason_code_registry_sha256")),
        "cr012_extension.reason_code_registry_sha256 is sha256");
    expectEq("verify/golden/manifest-cr012.json", extension.get("golden_manifest"),
        "cr012_extension.golden_manifest");
    expect(isSha256(extension.get("golden_manifest_sha256")),
        "cr012_extension.golden_manifest_sha256 is sha256");
  }

  private static void checkReasonCodes() throws Exception {
    RvoReasonCodes registry = RvoReasonCodes.load();
    List<String> actual = new ArrayList<>();
    for (Map.Entry<Integer, String> entry : registry.codes().entrySet()) {
      actual.add(entry.getKey() + ":" + entry.getValue());
    }
    expectEq(EXPECTED_REASON_CODES, actual, "reason_code registry exact frozen 18 entries");
    expect(!registry.isRegistered(12345),
        "out-of-registry reason_code is not fabricated (12345 unregistered)");
    expectEq(null, registry.symbolFor(12345), "out-of-registry reason_code symbolFor = null");
    expectEq(18, registry.codes().size(), "reason_code closed set size");
  }

  // ---- tiny parsers (provenance YAML, sha256 shape) ----------------------
  private static Set<String> parsePayloadTypeRegistryList(String yaml, String group) {
    Set<String> names = new LinkedHashSet<>();
    boolean inRegistry = false;
    boolean inGroup = false;
    for (String line : yaml.split("\n")) {
      String trimmed = line.trim();
      if (trimmed.equals("payload_type_registry:")) {
        inRegistry = true;
        inGroup = false;
        continue;
      }
      if (!inRegistry) {
        continue;
      }
      if (trimmed.isEmpty() || trimmed.startsWith("#")) {
        continue;
      }
      int lineIndent = indent(line);
      if (lineIndent == 0) {
        inRegistry = false;
        inGroup = false;
        continue;
      }
      if (lineIndent == 2 && trimmed.endsWith(":")) {
        inGroup = trimmed.equals(group + ":");
        continue;
      }
      if (inGroup && lineIndent == 4 && trimmed.startsWith("- ")) {
        names.add(trimmed.substring(2).trim());
      }
    }
    return names;
  }

  private static Map<String, Map<String, String>> parseRecordList(String yaml, String blockKey) {
    Map<String, Map<String, String>> records = new LinkedHashMap<>();
    boolean inBlock = false;
    Map<String, String> current = null;
    for (String line : yaml.split("\n")) {
      String trimmed = line.trim();
      if (trimmed.equals(blockKey + ":")) {
        inBlock = true;
        continue;
      }
      if (!inBlock) {
        continue;
      }
      if (trimmed.isEmpty() || trimmed.startsWith("#")) {
        continue;
      }
      if (indent(line) < 2) {
        inBlock = false;
        current = null;
        continue;
      }
      if (trimmed.startsWith("- ")) {
        current = new LinkedHashMap<>();
        putKeyValue(current, trimmed.substring(2).trim());
        String key = current.get("payload_type");
        if (key != null) {
          records.put(key, current);
        }
      } else if (current != null) {
        putKeyValue(current, trimmed);
      }
    }
    return records;
  }

  /** Direct children (indent 2) of a top-level block; deeper nested blocks are ignored. */
  private static Map<String, String> parseFlatBlock(String yaml, String blockKey) {
    Map<String, String> values = new LinkedHashMap<>();
    boolean inBlock = false;
    for (String line : yaml.split("\n")) {
      String trimmed = line.trim();
      if (trimmed.equals(blockKey + ":")) {
        inBlock = true;
        continue;
      }
      if (!inBlock) {
        continue;
      }
      if (trimmed.isEmpty() || trimmed.startsWith("#")) {
        continue;
      }
      int lineIndent = indent(line);
      if (lineIndent < 2) {
        inBlock = false;
        continue;
      }
      if (lineIndent == 2) {
        putKeyValue(values, trimmed);
      }
    }
    return values;
  }

  private static void putKeyValue(Map<String, String> target, String text) {
    int colon = text.indexOf(':');
    if (colon <= 0) {
      return;
    }
    String key = text.substring(0, colon).trim();
    String value = text.substring(colon + 1).trim();
    if (value.startsWith("\"") && value.endsWith("\"") && value.length() >= 2) {
      value = value.substring(1, value.length() - 1);
    }
    target.put(key, value);
  }

  private static int indent(String line) {
    int i = 0;
    while (i < line.length() && line.charAt(i) == ' ') {
      i++;
    }
    return i;
  }

  private static boolean isSha256(String value) {
    return value != null && value.matches("[0-9a-f]{64}");
  }

  private static FileDescriptorProto loadFile(String descriptorSetPath, String fileName)
      throws Exception {
    DescriptorProtos.FileDescriptorSet set;
    try (FileInputStream in = new FileInputStream(descriptorSetPath)) {
      set = DescriptorProtos.FileDescriptorSet.parseFrom(in);
    }
    for (FileDescriptorProto file : set.getFileList()) {
      if (file.getName().equals(fileName)) {
        return file;
      }
    }
    throw new IllegalStateException(fileName + " not found in " + descriptorSetPath);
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

  private static void fail(String what) {
    checks++;
    failures++;
    System.out.println("  ✗ " + what);
  }

  // ---- field spec builders ----------------------------------------------
  private static final class FieldSpec {
    final String name;
    final int number;
    final FieldDescriptorProto.Type type;
    final boolean optional;
    final boolean repeated;
    final String typeName;

    FieldSpec(String name, int number, FieldDescriptorProto.Type type, boolean optional,
        boolean repeated, String typeName) {
      this.name = name;
      this.number = number;
      this.type = type;
      this.optional = optional;
      this.repeated = repeated;
      this.typeName = typeName;
    }
  }

  private static FieldSpec str(String name, int number) {
    return new FieldSpec(name, number, FieldDescriptorProto.Type.TYPE_STRING, false, false, null);
  }

  private static FieldSpec repeatedStr(String name, int number) {
    return new FieldSpec(name, number, FieldDescriptorProto.Type.TYPE_STRING, false, true, null);
  }

  private static FieldSpec uint32(String name, int number) {
    return new FieldSpec(name, number, FieldDescriptorProto.Type.TYPE_UINT32, false, false, null);
  }

  private static FieldSpec optUint32(String name, int number) {
    return new FieldSpec(name, number, FieldDescriptorProto.Type.TYPE_UINT32, true, false, null);
  }

  private static FieldSpec uint64(String name, int number) {
    return new FieldSpec(name, number, FieldDescriptorProto.Type.TYPE_UINT64, false, false, null);
  }

  private static FieldSpec optUint64(String name, int number) {
    return new FieldSpec(name, number, FieldDescriptorProto.Type.TYPE_UINT64, true, false, null);
  }

  private static FieldSpec int64(String name, int number) {
    return new FieldSpec(name, number, FieldDescriptorProto.Type.TYPE_INT64, false, false, null);
  }

  private static FieldSpec optInt64(String name, int number) {
    return new FieldSpec(name, number, FieldDescriptorProto.Type.TYPE_INT64, true, false, null);
  }

  private static FieldSpec enumF(String name, int number, String enumName) {
    return new FieldSpec(name, number, FieldDescriptorProto.Type.TYPE_ENUM, false, false, enumName);
  }

  private static FieldSpec optEnum(String name, int number, String enumName) {
    return new FieldSpec(name, number, FieldDescriptorProto.Type.TYPE_ENUM, true, false, enumName);
  }

  private static FieldSpec msg(String name, int number, String messageName) {
    return new FieldSpec(name, number, FieldDescriptorProto.Type.TYPE_MESSAGE, false, false,
        messageName);
  }

  private static FieldSpec repeatedMsg(String name, int number, String messageName) {
    return new FieldSpec(name, number, FieldDescriptorProto.Type.TYPE_MESSAGE, false, true,
        messageName);
  }

  private static Set<String> setOf(String... values) {
    return new LinkedHashSet<>(Arrays.asList(values));
  }
}
