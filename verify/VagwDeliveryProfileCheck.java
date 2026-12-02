import com.google.protobuf.DescriptorProtos;
import java.io.FileInputStream;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import vagw.v1.Delivery;

/**
 * VAGW delivery profile gate (PAR-PROTO-DSN-CR-013 §4.3/§4.4/§7,
 * PAR-PROTO-DSN-CR-014 §7, SPEC 设计 §16).
 *
 * Verifies:
 *   1. verify/vagw-delivery-profiles.json structure: schema_version, semantic
 *      type, the two profiles, exact Topic/encoding/Key/producer/consumer, the
 *      exact per-profile stage vocabulary, conditional original_message_id
 *      presence rule and the single registered JSON extension;
 *   2. cross-checks the registry against the committed DescriptorSet: the
 *      semantic type resolves, field 4 is a string stage, field 1 is
 *      proto3_optional and the JSON key set is exactly the 9 proto fields;
 *   3. the reference FOTA/RVO validators: registered stages accepted, RVO-only
 *      stage rejected by FOTA (and vice versa), absent vs explicit empty,
 *      missing/empty original_message_id, EX-01 tolerance and forbidden keys.
 *
 * The gate does not prove cross-service behaviour: real VAGW production and real
 * IOV-TSP consumption stay explicitly untested here.
 */
public class VagwDeliveryProfileCheck {
  private static final Pattern STAGE =
      Pattern.compile("[A-Z][A-Z0-9_]*");

  private static int failures = 0;

  public static void main(String[] args) throws Exception {
    Path registryPath = Paths.get(args.length > 0 ? args[0] : VagwDeliveryProfile.REGISTRY.toString());
    Path descriptorPath =
        Paths.get(args.length > 1 ? args[1] : VagwDeliveryProfile.DESCRIPTOR.toString());
    VagwDeliveryProfile registry = VagwDeliveryProfile.load(registryPath);

    checkRegistryStructure(registry);
    checkDescriptorCrossReference(descriptorPath, registry);
    checkFotaValidator(registry);
    checkRvoValidator(registry);
    checkEx01Invariance(registry);
    checkForbiddenKeys(registry);

    System.out.println();
    if (failures == 0) {
      System.out.println("✅ VAGW DELIVERY PROFILE CHECK PASSED "
          + "(registry structure + descriptor cross-check + FOTA/RVO validators + EX-01)");
      System.exit(0);
    } else {
      System.out.println("❌ " + failures + " VAGW DELIVERY PROFILE failure(s)");
      System.exit(1);
    }
  }

  private static void checkRegistryStructure(VagwDeliveryProfile registry) {
    Map<String, Object> root = registry.root();
    check("registry root keys are exactly schema_version/semantic_type/profiles",
        root.keySet().equals(new LinkedHashSet<>(
            List.of("schema_version", "semantic_type", "profiles"))));
    check("schema_version = 1", Long.valueOf(1).equals(root.get("schema_version")));
    check("semantic_type = vagw.v1.GatewayDeliveryStatus",
        VagwDeliveryProfile.SEMANTIC_TYPE.equals(root.get("semantic_type")));

    Map<String, Object> profiles = Json.asObject(root.get("profiles"), "profiles");
    check("exactly two profiles: fota + rvo",
        profiles.keySet().equals(new LinkedHashSet<>(List.of("fota", "rvo"))));

    // ---- FOTA profile ---------------------------------------------------------
    Map<String, Object> fota = registry.profile("fota");
    check("fota profile keys are exactly the registered set",
        fota.keySet().equals(new LinkedHashSet<>(List.of(
            "topic", "encoding", "kafka_key", "producer", "consumer",
            "allowed_stages", "original_message_id"))));
    check("fota topic = vagw.fota.delivery",
        VagwDeliveryProfile.TOPIC_FOTA.equals(fota.get("topic")));
    // PAR-PROTO-DSN-CR-014 §7 gate 1: the retired CR-003/CR-013 value must never
    // come back; no alias, prefix match or dual registration is permitted.
    check("fota topic is not the retired iov.vagw.delivery.fota",
        !VagwDeliveryProfile.TOPIC_FOTA_RETIRED.equals(fota.get("topic"))
            && !VagwDeliveryProfile.TOPIC_FOTA_RETIRED.equals(VagwDeliveryProfile.TOPIC_FOTA));
    check("fota encoding = PROTOBUF", "PROTOBUF".equals(fota.get("encoding")));
    check("fota kafka_key = VIN", "VIN".equals(fota.get("kafka_key")));
    check("fota producer/consumer = VAGW/IOV-OTA",
        "VAGW".equals(fota.get("producer")) && "IOV-OTA".equals(fota.get("consumer")));
    check("fota allowed_stages = [DOWNLINK_RECEIVED, MQTT_PUBLISHED]",
        registry.allowedStages("fota").equals(List.of("DOWNLINK_RECEIVED", "MQTT_PUBLISHED")));
    check("fota original_message_id = REQUIRED_NON_EMPTY",
        "REQUIRED_NON_EMPTY".equals(fota.get("original_message_id")));

    // ---- RVO profile ----------------------------------------------------------
    Map<String, Object> rvo = registry.profile("rvo");
    check("rvo profile keys are exactly the registered set",
        rvo.keySet().equals(new LinkedHashSet<>(List.of(
            "topic", "encoding", "kafka_key", "producer", "consumer",
            "allowed_stages", "original_message_id", "json_extensions"))));
    check("rvo topic = vagw.rvo.delivery",
        VagwDeliveryProfile.TOPIC_RVO.equals(rvo.get("topic")));
    check("rvo encoding = JSON", "JSON".equals(rvo.get("encoding")));
    check("rvo kafka_key = VIN", "VIN".equals(rvo.get("kafka_key")));
    check("rvo producer/consumer = VAGW/IOV-TSP",
        "VAGW".equals(rvo.get("producer")) && "IOV-TSP".equals(rvo.get("consumer")));
    check("rvo allowed_stages = [DOWNLINK_RECEIVED, WAKE_GATE, SESSION_RECOVERY]",
        registry.allowedStages("rvo").equals(
            List.of("DOWNLINK_RECEIVED", "WAKE_GATE", "SESSION_RECOVERY")));
    Map<String, Object> presence =
        Json.asObject(rvo.get("original_message_id"), "rvo original_message_id");
    check("rvo presence rule keys are exactly required_non_empty_stages/absent_allowed_stages",
        presence.keySet().equals(new LinkedHashSet<>(
            List.of("required_non_empty_stages", "absent_allowed_stages"))));
    check("rvo required_non_empty_stages = [DOWNLINK_RECEIVED]",
        registry.requiredNonEmptyStages().equals(List.of("DOWNLINK_RECEIVED")));
    check("rvo absent_allowed_stages = [WAKE_GATE, SESSION_RECOVERY]",
        registry.absentAllowedStages().equals(List.of("WAKE_GATE", "SESSION_RECOVERY")));
    check("rvo every allowed stage is covered by the presence rule",
        new LinkedHashSet<>(registry.allowedStages("rvo")).equals(
            union(registry.requiredNonEmptyStages(), registry.absentAllowedStages())));
    check("rvo required and absent-allowed stage sets are disjoint",
        disjoint(registry.requiredNonEmptyStages(), registry.absentAllowedStages()));

    // ---- Stage vocabulary isolation ------------------------------------------
    List<String> stages = new ArrayList<>();
    stages.addAll(registry.allowedStages("fota"));
    stages.addAll(registry.allowedStages("rvo"));
    boolean tokensOk = true;
    for (String stage : stages) {
      if (!STAGE.matcher(stage).matches() || stage.contains("*") || stage.contains("?")) {
        tokensOk = false;
        fail("stage '" + stage + "' is not an exact uppercase token (no wildcard/prefix match)");
      }
    }
    check("every stage is an exact controlled token", tokensOk);
    check("fota stage list has no duplicates",
        registry.allowedStages("fota").size()
            == new LinkedHashSet<>(registry.allowedStages("fota")).size());
    check("rvo stage list has no duplicates",
        registry.allowedStages("rvo").size()
            == new LinkedHashSet<>(registry.allowedStages("rvo")).size());
    check("fota stage set has no RVO-only stage",
        disjoint(registry.allowedStages("fota"), List.of("WAKE_GATE", "SESSION_RECOVERY")));
    check("rvo stage set has no FOTA-only stage (MQTT_PUBLISHED)",
        !registry.allowedStages("rvo").contains("MQTT_PUBLISHED"));

    // ---- EX-01 ---------------------------------------------------------------
    check("rvo json_extensions = exactly [gateway_trace_id]",
        registry.jsonExtensions().equals(List.of("gateway_trace_id")));
    check("json extension is not a proto field name",
        !VagwDeliveryProfile.PROTO_KEYS.contains(VagwDeliveryProfile.EXTENSION_GATEWAY_TRACE_ID));
    check("json extension is not a registered stage",
        !stages.contains(VagwDeliveryProfile.EXTENSION_GATEWAY_TRACE_ID));
    check("topics contain no wildcard/prefix characters",
        !VagwDeliveryProfile.TOPIC_FOTA.matches(".*[*?#].*")
            && !VagwDeliveryProfile.TOPIC_RVO.matches(".*[*?#].*"));
  }

  private static void checkDescriptorCrossReference(
      Path descriptorPath, VagwDeliveryProfile registry) throws Exception {
    DescriptorProtos.FileDescriptorSet set;
    try (FileInputStream in = new FileInputStream(descriptorPath.toFile())) {
      set = DescriptorProtos.FileDescriptorSet.parseFrom(in);
    }
    check("descriptor set contains only vagw/v1/delivery.proto",
        set.getFileCount() == 1 && set.getFile(0).getName().equals("vagw/v1/delivery.proto"));
    DescriptorProtos.FileDescriptorProto file = set.getFile(0);
    check("descriptor package = vagw.v1", file.getPackage().equals("vagw.v1"));
    check("registry semantic_type resolves in descriptor",
        (file.getPackage() + "." + file.getMessageType(0).getName())
            .equals(VagwDeliveryProfile.SEMANTIC_TYPE));
    DescriptorProtos.DescriptorProto message = file.getMessageType(0);
    check("message has 9 fields (no field 10 in this CR)",
        message.getFieldCount() == 9);

    Set<String> fieldNames = new LinkedHashSet<>();
    DescriptorProtos.FieldDescriptorProto idField = null;
    DescriptorProtos.FieldDescriptorProto stageField = null;
    for (DescriptorProtos.FieldDescriptorProto field : message.getFieldList()) {
      fieldNames.add(field.getName());
      if (field.getNumber() == 1) {
        idField = field;
      }
      if (field.getNumber() == 4) {
        stageField = field;
      }
    }
    check("proto field names equal the registered JSON key set",
        fieldNames.equals(new LinkedHashSet<>(VagwDeliveryProfile.PROTO_KEYS)));
    check("field 1 original_message_id is proto3_optional",
        idField != null
            && idField.getProto3Optional()
            && idField.getType() == DescriptorProtos.FieldDescriptorProto.Type.TYPE_STRING);
    check("field 4 stage is a plain string (stage stays string + registry vocabulary)",
        stageField != null
            && stageField.getType() == DescriptorProtos.FieldDescriptorProto.Type.TYPE_STRING
            && !stageField.getProto3Optional());
    check("semantic type is not a vehicle-boundary payload",
        !VagwDeliveryProfile.SEMANTIC_TYPE.startsWith("vehicle."));
    check("rvo consumer is IOV-TSP (VAGW does not depend on proto-rvo)",
        "IOV-TSP".equals(registry.profile("rvo").get("consumer")));
  }

  private static void checkFotaValidator(VagwDeliveryProfile registry) {
    expectAccepted("fota accepts DOWNLINK_RECEIVED with present id",
        registry.validateFota(fota("DOWNLINK_RECEIVED", "msg-3001", true)));
    expectAccepted("fota accepts MQTT_PUBLISHED with present id",
        registry.validateFota(fota("MQTT_PUBLISHED", "msg-3001", true)));
    expectRejected("fota rejects RVO-only stage WAKE_GATE",
        registry.validateFota(fota("WAKE_GATE", "msg-3001", true)));
    expectRejected("fota rejects RVO-only stage SESSION_RECOVERY",
        registry.validateFota(fota("SESSION_RECOVERY", "msg-3001", true)));
    expectRejected("fota rejects unregistered stage",
        registry.validateFota(fota("MQTT_PUBLISH_FAILED", "msg-3001", true)));

    Delivery.GatewayDeliveryStatus absentId = fota("DOWNLINK_RECEIVED", null, false);
    expectRejected("fota rejects absent original_message_id",
        registry.validateFota(absentId));
    Delivery.GatewayDeliveryStatus emptyId = fota("DOWNLINK_RECEIVED", "", true);
    expectRejected("fota rejects explicit empty original_message_id",
        registry.validateFota(emptyId));

    check("Java presence: absent id -> hasOriginalMessageId()=false, getter empty",
        !absentId.hasOriginalMessageId() && absentId.getOriginalMessageId().isEmpty());
    check("Java presence: explicit empty -> hasOriginalMessageId()=true, getter empty",
        emptyId.hasOriginalMessageId() && emptyId.getOriginalMessageId().isEmpty());
    check("absent and explicit empty id differ on the wire",
        !java.util.Arrays.equals(absentId.toByteArray(), emptyId.toByteArray()));
  }

  private static void checkRvoValidator(VagwDeliveryProfile registry) {
    expectAccepted("rvo accepts DOWNLINK_RECEIVED with present + non-empty id",
        registry.validateRvoJson(rvoJson(
            "\"original_message_id\":\"msg-3001\",\"vin\":\"LSVAB4187N2188888\","
                + "\"stage\":\"DOWNLINK_RECEIVED\",\"outcome\":\"OUTCOME_ACCEPTED\","
                + "\"retryable\":false,\"occurred_at_ms\":1723600000000")));
    expectAccepted("rvo accepts WAKE_GATE with omitted id key",
        registry.validateRvoJson(rvoJson(
            "\"vin\":\"LSVAB4187N2188888\",\"stage\":\"WAKE_GATE\","
                + "\"outcome\":\"OUTCOME_ACCEPTED\",\"retryable\":false,"
                + "\"occurred_at_ms\":1723600000000")));
    expectAccepted("rvo accepts SESSION_RECOVERY with omitted id key",
        registry.validateRvoJson(rvoJson(
            "\"vin\":\"LSVAB4187N2188888\",\"stage\":\"SESSION_RECOVERY\","
                + "\"outcome\":\"OUTCOME_UNKNOWN\",\"reason\":\"SESSION_STATE_UNKNOWN\","
                + "\"retryable\":true,\"occurred_at_ms\":1723600000000")));
    expectAccepted("rvo accepts REJECTED with non-empty reason + retry_after_ms",
        registry.validateRvoJson(rvoJson(
            "\"original_message_id\":\"msg-3002\",\"correlation_id\":\"corr-4002\","
                + "\"vin\":\"LSVAB4187N2188888\",\"stage\":\"WAKE_GATE\","
                + "\"outcome\":\"OUTCOME_REJECTED\",\"reason\":\"VEHICLE_OFFLINE\","
                + "\"retryable\":true,\"retry_after_ms\":30000,"
                + "\"occurred_at_ms\":1723600000000")));

    expectRejected("rvo rejects DOWNLINK_RECEIVED with missing id",
        registry.validateRvoJson(rvoJson(
            "\"vin\":\"LSVAB4187N2188888\",\"stage\":\"DOWNLINK_RECEIVED\","
                + "\"outcome\":\"OUTCOME_ACCEPTED\",\"retryable\":false,"
                + "\"occurred_at_ms\":1723600000000")));
    expectRejected("rvo rejects DOWNLINK_RECEIVED with explicit empty id",
        registry.validateRvoJson(rvoJson(
            "\"original_message_id\":\"\",\"vin\":\"LSVAB4187N2188888\","
                + "\"stage\":\"DOWNLINK_RECEIVED\",\"outcome\":\"OUTCOME_ACCEPTED\","
                + "\"retryable\":false,\"occurred_at_ms\":1723600000000")));
    expectRejected("rvo rejects WAKE_GATE with explicit empty id (empty never encodes absent)",
        registry.validateRvoJson(rvoJson(
            "\"original_message_id\":\"\",\"vin\":\"LSVAB4187N2188888\","
                + "\"stage\":\"WAKE_GATE\",\"outcome\":\"OUTCOME_ACCEPTED\","
                + "\"retryable\":false,\"occurred_at_ms\":1723600000000")));
    expectRejected("rvo rejects FOTA-only stage MQTT_PUBLISHED",
        registry.validateRvoJson(rvoJson(
            "\"original_message_id\":\"msg-3001\",\"vin\":\"LSVAB4187N2188888\","
                + "\"stage\":\"MQTT_PUBLISHED\",\"outcome\":\"OUTCOME_ACCEPTED\","
                + "\"retryable\":false,\"occurred_at_ms\":1723600000000")));
    expectRejected("rvo rejects unregistered stage (no prefix matching)",
        registry.validateRvoJson(rvoJson(
            "\"vin\":\"LSVAB4187N2188888\",\"stage\":\"SESSION_RECOVERED\","
                + "\"outcome\":\"OUTCOME_ACCEPTED\",\"retryable\":false,"
                + "\"occurred_at_ms\":1723600000000")));
    expectRejected("rvo rejects OUTCOME_UNSPECIFIED",
        registry.validateRvoJson(rvoJson(
            "\"vin\":\"LSVAB4187N2188888\",\"stage\":\"WAKE_GATE\","
                + "\"outcome\":\"OUTCOME_UNSPECIFIED\",\"retryable\":false,"
                + "\"occurred_at_ms\":1723600000000")));
    expectRejected("rvo rejects missing retryable",
        registry.validateRvoJson(rvoJson(
            "\"vin\":\"LSVAB4187N2188888\",\"stage\":\"WAKE_GATE\","
                + "\"outcome\":\"OUTCOME_ACCEPTED\",\"occurred_at_ms\":1723600000000")));
    expectRejected("rvo rejects non-boolean retryable",
        registry.validateRvoJson(rvoJson(
            "\"vin\":\"LSVAB4187N2188888\",\"stage\":\"WAKE_GATE\","
                + "\"outcome\":\"OUTCOME_ACCEPTED\",\"retryable\":\"false\","
                + "\"occurred_at_ms\":1723600000000")));
    expectRejected("rvo rejects REJECTED without reason",
        registry.validateRvoJson(rvoJson(
            "\"vin\":\"LSVAB4187N2188888\",\"stage\":\"WAKE_GATE\","
                + "\"outcome\":\"OUTCOME_REJECTED\",\"retryable\":true,"
                + "\"occurred_at_ms\":1723600000000")));
    expectRejected("rvo rejects missing vin",
        registry.validateRvoJson(rvoJson(
            "\"stage\":\"WAKE_GATE\",\"outcome\":\"OUTCOME_ACCEPTED\","
                + "\"retryable\":false,\"occurred_at_ms\":1723600000000")));
    expectRejected("rvo rejects string occurred_at_ms",
        registry.validateRvoJson(rvoJson(
            "\"vin\":\"LSVAB4187N2188888\",\"stage\":\"WAKE_GATE\","
                + "\"outcome\":\"OUTCOME_ACCEPTED\",\"retryable\":false,"
                + "\"occurred_at_ms\":\"1723600000000\"")));
  }

  private static void checkEx01Invariance(VagwDeliveryProfile registry) {
    String base = "{\"original_message_id\":\"msg-3001\","
        + "\"vin\":\"LSVAB4187N2188888\",\"stage\":\"DOWNLINK_RECEIVED\","
        + "\"outcome\":\"OUTCOME_ACCEPTED\",\"reason\":\"\",\"retryable\":false,"
        + "\"occurred_at_ms\":1723600000000}";
    Map<String, Object> withoutTrace = parseObject(base);
    Map<String, Object> withTrace =
        parseObject(base.replace("}", ",\"gateway_trace_id\":\"tr-0001\"}"));
    Map<String, Object> withNullTrace =
        parseObject(base.replace("}", ",\"gateway_trace_id\":null}"));
    expectAccepted("EX-01 unknown string tolerated", registry.validateRvoJson(withTrace));
    expectAccepted("EX-01 null tolerated", registry.validateRvoJson(withNullTrace));
    check("EX-01 does not change derived outcome/reason/retryable/id/correlation",
        VagwDeliveryProfile.rvoSemantics(withoutTrace)
            .equals(VagwDeliveryProfile.rvoSemantics(withTrace))
            && VagwDeliveryProfile.rvoSemantics(withoutTrace)
                .equals(VagwDeliveryProfile.rvoSemantics(withNullTrace)));
    check("EX-01 is not a proto field and cannot replace correlation_id",
        !VagwDeliveryProfile.PROTO_KEYS.contains("gateway_trace_id"));
  }

  private static void checkForbiddenKeys(VagwDeliveryProfile registry) {
    String body = "\"vin\":\"LSVAB4187N2188888\",\"stage\":\"WAKE_GATE\","
        + "\"outcome\":\"OUTCOME_ACCEPTED\",\"retryable\":false,"
        + "\"occurred_at_ms\":1723600000000";
    expectRejected("rvo rejects another non-Proto key",
        registry.validateRvoJson(rvoJson(body + ",\"deliveryStatus\":\"ACCEPTED\"")));
    expectRejected("rvo rejects TSP technicalStatus",
        registry.validateRvoJson(rvoJson(body + ",\"technicalStatus\":\"PUBLISHED\"")));
    expectRejected("rvo rejects TSP tri-state rejectReason",
        registry.validateRvoJson(rvoJson(body + ",\"rejectReason\":\"VEHICLE_OFFLINE\"")));
    expectRejected("rvo rejects vehicle-side reasonCode",
        registry.validateRvoJson(rvoJson(body + ",\"reasonCode\":2002")));
    expectRejected("rvo rejects payload bytes",
        registry.validateRvoJson(rvoJson(body + ",\"payload\":\"CgA=\"")));
    expectRejected("rvo rejects raw Envelope",
        registry.validateRvoJson(rvoJson(body + ",\"envelope\":{\"message_id\":\"m-1\"}")));
  }

  private static Delivery.GatewayDeliveryStatus fota(
      String stage, String originalMessageId, boolean present) {
    Delivery.GatewayDeliveryStatus.Builder builder = Delivery.GatewayDeliveryStatus.newBuilder()
        .setVin("LSVAB4187N2188888")
        .setStage(stage)
        .setOutcome(Delivery.Outcome.OUTCOME_ACCEPTED)
        .setRetryable(false)
        .setOccurredAtMs(1723600000000L);
    if (present) {
      builder.setOriginalMessageId(originalMessageId);
    }
    return builder.build();
  }

  private static Map<String, Object> rvoJson(String objectBody) {
    return Json.asObject(Json.parse("{" + objectBody + "}"), "rvo json");
  }

  private static Map<String, Object> parseObject(String json) {
    return Json.asObject(Json.parse(json), "rvo json");
  }

  private static Set<String> union(List<String> first, List<String> second) {
    Set<String> out = new LinkedHashSet<>(first);
    out.addAll(second);
    return out;
  }

  private static boolean disjoint(List<String> first, List<String> second) {
    for (String value : first) {
      if (second.contains(value)) {
        return false;
      }
    }
    return true;
  }

  private static void expectAccepted(String label, List<String> violations) {
    if (violations.isEmpty()) {
      pass(label);
    } else {
      fail(label + " (unexpected violations: " + violations + ")");
    }
  }

  private static void expectRejected(String label, List<String> violations) {
    if (!violations.isEmpty()) {
      pass(label);
    } else {
      fail(label + " (expected a violation, got none)");
    }
  }

  private static void check(String label, boolean ok) {
    if (ok) {
      pass(label);
    } else {
      fail(label);
    }
  }

  private static void pass(String label) {
    System.out.println("  ✓ " + label);
  }

  private static void fail(String label) {
    System.out.println("  ✗ " + label);
    failures++;
  }
}
