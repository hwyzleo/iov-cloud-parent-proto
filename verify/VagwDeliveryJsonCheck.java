import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * RVO JSON fixture gate (PAR-PROTO-DSN-CR-013 §7.1/§7.2, SPEC 设计 §16.3/§16.5).
 *
 * Every fixture under positive/ MUST be accepted by the registered RVO profile
 * and every fixture under negative/ MUST be rejected. The bundle is integrity
 * pinned by verify/vagw-delivery-json/SHA256SUMS, so a renamed/edited/deleted
 * fixture cannot silently weaken the gate.
 *
 * These fixtures are reference vectors for the PAR-PROTO contract. They are NOT
 * cross-service E2E evidence: real VAGW production and real IOV-TSP Kafka
 * consumption remain explicitly untested.
 */
public class VagwDeliveryJsonCheck {
  private static final int EXPECTED_POSITIVE = 6;
  private static final int EXPECTED_NEGATIVE = 14;

  private static int failures = 0;

  public static void main(String[] args) throws Exception {
    Path root = Paths.get(args.length > 0 ? args[0] : "verify/vagw-delivery-json");
    VagwDeliveryProfile registry = VagwDeliveryProfile.load();

    verifyChecksums(root);
    List<Path> positives = fixtures(root.resolve("positive"));
    List<Path> negatives = fixtures(root.resolve("negative"));

    check("positive fixture count = " + EXPECTED_POSITIVE, positives.size() == EXPECTED_POSITIVE);
    check("negative fixture count = " + EXPECTED_NEGATIVE, negatives.size() == EXPECTED_NEGATIVE);

    for (Path fixture : positives) {
      List<String> violations = registry.validateRvoJson(load(fixture));
      if (violations.isEmpty()) {
        pass("positive accepted: " + relative(root, fixture));
      } else {
        fail("positive rejected: " + relative(root, fixture) + " -> " + violations);
      }
    }
    for (Path fixture : negatives) {
      List<String> violations = registry.validateRvoJson(load(fixture));
      if (!violations.isEmpty()) {
        pass("negative rejected: " + relative(root, fixture));
      } else {
        fail("negative accepted: " + relative(root, fixture)
            + " (profile must fail closed)");
      }
    }

    System.out.println();
    if (failures == 0) {
      System.out.println("✅ RVO JSON FIXTURE CHECK PASSED ("
          + positives.size() + " positive / " + negatives.size()
          + " negative, SHA256SUMS pinned)");
      System.exit(0);
    } else {
      System.out.println("❌ " + failures + " RVO JSON FIXTURE failure(s)");
      System.exit(1);
    }
  }

  private static void verifyChecksums(Path root) throws Exception {
    Path sums = root.resolve("SHA256SUMS");
    if (!Files.isRegularFile(sums)) {
      fail("missing fixture checksum file: " + sums);
      return;
    }
    Map<String, String> expected = new LinkedHashMap<>();
    for (String line : Files.readAllLines(sums)) {
      if (line.isBlank()) {
        continue;
      }
      String[] parts = line.trim().split("\\s+", 2);
      if (parts.length != 2 || parts[0].length() != 64) {
        fail("malformed SHA256SUMS line: " + line);
        continue;
      }
      expected.put(parts[1].trim(), parts[0]);
    }
    Set<String> actual = new LinkedHashSet<>();
    for (Path fixture : fixtures(root.resolve("positive"))) {
      actual.add(relative(root, fixture));
    }
    for (Path fixture : fixtures(root.resolve("negative"))) {
      actual.add(relative(root, fixture));
    }
    check("SHA256SUMS lists every fixture and nothing else",
        expected.keySet().equals(actual));
    boolean hashesOk = true;
    for (Map.Entry<String, String> entry : expected.entrySet()) {
      Path file = root.resolve(entry.getKey());
      if (!Files.isRegularFile(file)) {
        hashesOk = false;
        fail("SHA256SUMS entry without file: " + entry.getKey());
        continue;
      }
      if (!sha256(file).equals(entry.getValue())) {
        hashesOk = false;
        fail("fixture hash mismatch: " + entry.getKey());
      }
    }
    check("fixture SHA-256 values match SHA256SUMS", hashesOk);
  }

  private static List<Path> fixtures(Path dir) throws Exception {
    if (!Files.isDirectory(dir)) {
      fail("missing fixture directory: " + dir);
      return new ArrayList<>();
    }
    try (Stream<Path> stream = Files.list(dir)) {
      return stream
          .filter(path -> Files.isRegularFile(path))
          .filter(path -> path.getFileName().toString().endsWith(".json"))
          .sorted()
          .collect(Collectors.toList());
    }
  }

  private static Map<String, Object> load(Path fixture) throws Exception {
    return Json.asObject(Json.parse(Files.readString(fixture)), "fixture " + fixture);
  }

  private static String relative(Path root, Path fixture) {
    return root.relativize(fixture).toString();
  }

  private static String sha256(Path file) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    return HexFormatHolder.format(digest.digest(Files.readAllBytes(file)));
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

  /** Keeps HexFormat usage in one place for Java 17 source compatibility. */
  private static final class HexFormatHolder {
    private static String format(byte[] bytes) {
      return java.util.HexFormat.of().formatHex(bytes);
    }
  }
}
