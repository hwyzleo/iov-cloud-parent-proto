import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import vagw.v1.Delivery;

/**
 * Machine-readable VAGW delivery profile registry (PAR-PROTO-DSN-CR-013 §4.3 /
 * PAR-PROTO-DSN-CR-014 §4 / SPEC 设计 §16.4) plus the reference profile
 * validator used by the repository gates and the RVO JSON fixtures.
 *
 * The registry is the SSOT for Topic, encoding, Key, producer/consumer, the
 * exact stage vocabulary, the conditional presence of original_message_id and
 * the single non-Proto JSON extension. delivery.proto remains the field
 * structure SSOT; this class never invents a second semantic model and never
 * performs wildcard, prefix or name-based stage matching.
 */
final class VagwDeliveryProfile {
  static final Path REGISTRY = Paths.get("verify/vagw-delivery-profiles.json");
  static final Path DESCRIPTOR = Paths.get("descriptors/vagw-delivery-v1.pb");

  static final int SCHEMA_VERSION = 1;
  static final String SEMANTIC_TYPE = "vagw.v1.GatewayDeliveryStatus";

  static final String FOTA = "fota";
  static final String RVO = "rvo";

  // PAR-PROTO-DSN-CR-014: corrected to the Topic already in production use by
  // EDD-VAGW-DSN-CR-008. The retired value must never be re-registered.
  static final String TOPIC_FOTA = "vagw.fota.delivery";
  static final String TOPIC_FOTA_RETIRED = "iov.vagw.delivery.fota";
  static final String TOPIC_RVO = "vagw.rvo.delivery";
  static final String EXTENSION_GATEWAY_TRACE_ID = "gateway_trace_id";

  /** Proto field names of GatewayDeliveryStatus fields 1..9 (snake_case JSON keys). */
  static final List<String> PROTO_KEYS = List.of(
      "original_message_id", "correlation_id", "vin", "stage", "outcome", "reason",
      "retryable", "retry_after_ms", "occurred_at_ms");

  static final List<String> FOTA_STAGES = List.of("DOWNLINK_RECEIVED", "MQTT_PUBLISHED");
  static final List<String> RVO_STAGES =
      List.of("DOWNLINK_RECEIVED", "WAKE_GATE", "SESSION_RECOVERY");
  static final List<String> RVO_REQUIRED_NON_EMPTY_STAGES = List.of("DOWNLINK_RECEIVED");
  static final List<String> RVO_ABSENT_ALLOWED_STAGES = List.of("WAKE_GATE", "SESSION_RECOVERY");

  /** RVO JSON outcome vocabulary; OUTCOME_UNSPECIFIED is never emitted. */
  static final List<String> RVO_OUTCOMES =
      List.of("OUTCOME_ACCEPTED", "OUTCOME_REJECTED", "OUTCOME_UNKNOWN");

  private final Map<String, Object> root;

  private VagwDeliveryProfile(Map<String, Object> root) {
    this.root = root;
  }

  static VagwDeliveryProfile load() throws IOException {
    return load(REGISTRY);
  }

  static VagwDeliveryProfile load(Path registry) throws IOException {
    Object parsed = Json.parse(Files.readString(registry));
    return new VagwDeliveryProfile(Json.asObject(parsed, "profile registry"));
  }

  Map<String, Object> root() {
    return root;
  }

  Map<String, Object> profile(String name) {
    Map<String, Object> profiles = Json.asObject(root.get("profiles"), "profiles");
    Map<String, Object> profile = profiles.get(name) == null
        ? null
        : Json.asObject(profiles.get(name), "profiles." + name);
    if (profile == null) {
      throw new IllegalArgumentException("delivery profile not registered: " + name);
    }
    return profile;
  }

  List<String> allowedStages(String name) {
    return strings(profile(name), "allowed_stages");
  }

  List<String> jsonExtensions() {
    return strings(profile(RVO), "json_extensions");
  }

  List<String> requiredNonEmptyStages() {
    Map<String, Object> presence =
        Json.asObject(profile(RVO).get("original_message_id"), "profiles.rvo.original_message_id");
    return strings(presence, "required_non_empty_stages");
  }

  List<String> absentAllowedStages() {
    Map<String, Object> presence =
        Json.asObject(profile(RVO).get("original_message_id"), "profiles.rvo.original_message_id");
    return strings(presence, "absent_allowed_stages");
  }

  /**
   * FOTA profile rules: every registered stage carries a present, non-empty
   * original_message_id; RVO-only stages and unregistered stages fail closed.
   */
  List<String> validateFota(Delivery.GatewayDeliveryStatus status) {
    List<String> violations = new ArrayList<>();
    if (!allowedStages(FOTA).contains(status.getStage())) {
      violations.add("stage not in fota allowed_stages: '" + status.getStage() + "'");
    }
    if (!status.hasOriginalMessageId()) {
      violations.add("original_message_id absent (fota requires present + non-empty)");
    } else if (status.getOriginalMessageId().isEmpty()) {
      violations.add("original_message_id present but empty (empty string never encodes absent)");
    }
    if (status.getVin().isEmpty()) {
      violations.add("vin empty");
    }
    if (status.getOutcome() == Delivery.Outcome.OUTCOME_UNSPECIFIED) {
      violations.add("outcome OUTCOME_UNSPECIFIED");
    }
    return violations;
  }

  /**
   * RVO JSON profile rules (SPEC 设计 §16.3). Only proto-derived snake_case keys
   * plus the registered EX-01 extension are accepted; original_message_id follows
   * the per-stage presence rule; gateway_trace_id is tolerated when missing,
   * null or any string and never participates in outcome/reason/retryable.
   */
  List<String> validateRvoJson(Map<String, Object> json) {
    List<String> violations = new ArrayList<>();
    Set<String> allowedKeys = new LinkedHashSet<>(PROTO_KEYS);
    allowedKeys.addAll(jsonExtensions());
    for (String key : json.keySet()) {
      if (!allowedKeys.contains(key)) {
        violations.add("unregistered non-Proto key: '" + key + "'");
      }
    }

    String vin = requireString(json, "vin", true, violations);
    String stage = requireString(json, "stage", true, violations);
    String outcome = requireString(json, "outcome", true, violations);
    requireBoolean(json, "retryable", violations);
    requireInt64(json, "occurred_at_ms", violations);
    optionalString(json, "correlation_id", violations);
    optionalInt64(json, "retry_after_ms", violations);

    if (stage != null && !allowedStages(RVO).contains(stage)) {
      violations.add("stage not in rvo allowed_stages: '" + stage + "'");
    }
    if (outcome != null && !RVO_OUTCOMES.contains(outcome)) {
      violations.add("outcome not an RVO JSON outcome: '" + outcome + "'");
    }
    if (stage != null) {
      boolean required = requiredNonEmptyStages().contains(stage);
      boolean absentAllowed = absentAllowedStages().contains(stage);
      if (!required && !absentAllowed) {
        violations.add("stage not covered by original_message_id presence rule: '" + stage + "'");
      }
      Object id = json.get("original_message_id");
      if (id != null) {
        if (id == Json.NULL || !(id instanceof String) || ((String) id).isEmpty()) {
          violations.add("original_message_id present but not a non-empty string");
        }
      } else if (required) {
        violations.add("original_message_id absent for stage '" + stage + "'");
      }
    }

    Object reason = json.get("reason");
    if (reason != null && (reason == Json.NULL || !(reason instanceof String))) {
      violations.add("reason must be a string when present");
    }
    if ("OUTCOME_REJECTED".equals(outcome)) {
      if (reason == null || reason == Json.NULL || ((String) reason).isEmpty()) {
        violations.add("reason required non-empty for OUTCOME_REJECTED");
      }
    }

    Object trace = json.get("gateway_trace_id");
    if (trace != null && trace != Json.NULL && !(trace instanceof String)) {
      violations.add("gateway_trace_id must be a string or null when present");
    }
    return violations;
  }

  /**
   * Derives the technical view a consumer may keep from an RVO JSON event.
   * gateway_trace_id is intentionally not part of it: EX-01 must never influence
   * outcome/reason/retryable, correlation, idempotency or business state.
   */
  static String rvoSemantics(Map<String, Object> json) {
    Map<String, Object> copy = new LinkedHashMap<>(json);
    copy.remove("gateway_trace_id");
    return "vin=" + copy.get("vin")
        + "|stage=" + copy.get("stage")
        + "|outcome=" + copy.get("outcome")
        + "|reason=" + copy.get("reason")
        + "|retryable=" + copy.get("retryable")
        + "|retry_after_ms=" + copy.get("retry_after_ms")
        + "|id=" + copy.get("original_message_id")
        + "|correlation=" + copy.get("correlation_id");
  }

  static String quote(Object value) {
    return value == null ? "<absent>" : "'" + value + "'";
  }

  static List<String> strings(Map<String, Object> object, String key) {
    Object value = object.get(key);
    if (!(value instanceof List)) {
      throw new IllegalArgumentException(key + " must be a JSON array");
    }
    List<String> out = new ArrayList<>();
    for (Object item : (List<?>) value) {
      if (!(item instanceof String)) {
        throw new IllegalArgumentException(key + " must contain only strings");
      }
      out.add((String) item);
    }
    return out;
  }

  static String string(Map<String, Object> object, String key) {
    Object value = object.get(key);
    if (!(value instanceof String)) {
      throw new IllegalArgumentException(key + " must be a JSON string");
    }
    return (String) value;
  }

  private static String requireString(
      Map<String, Object> json, String key, boolean nonEmpty, List<String> violations) {
    Object value = json.get(key);
    if (value == null) {
      violations.add(key + " missing");
      return null;
    }
    if (value == Json.NULL || !(value instanceof String)) {
      violations.add(key + " must be a string");
      return null;
    }
    String text = (String) value;
    if (nonEmpty && text.isEmpty()) {
      violations.add(key + " must be non-empty");
    }
    return text;
  }

  private static void requireBoolean(
      Map<String, Object> json, String key, List<String> violations) {
    Object value = json.get(key);
    if (value == null) {
      violations.add(key + " missing");
    } else if (!(value instanceof Boolean)) {
      violations.add(key + " must be a boolean");
    }
  }

  private static void requireInt64(
      Map<String, Object> json, String key, List<String> violations) {
    Object value = json.get(key);
    if (value == null) {
      violations.add(key + " missing");
    } else if (!(value instanceof Long)) {
      violations.add(key + " must be an integer (int64 epoch millis)");
    }
  }

  private static void optionalString(
      Map<String, Object> json, String key, List<String> violations) {
    Object value = json.get(key);
    if (value != null && (value == Json.NULL || !(value instanceof String))) {
      violations.add(key + " must be a string when present (omit the key when absent)");
    }
  }

  private static void optionalInt64(
      Map<String, Object> json, String key, List<String> violations) {
    Object value = json.get(key);
    if (value != null && !(value instanceof Long)) {
      violations.add(key + " must be an integer when present (omit the key when absent)");
    }
  }
}
