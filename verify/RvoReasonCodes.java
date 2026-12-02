import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Machine-readable RVO reason_code registry (PAR-PROTO-DSN-CR-012 §6.3,
 * SPEC 设计 §15.3). This is the only accepted symbol source for Java checks and
 * the golden producer; producers use the closed set and consumers keep
 * out-of-registry numbers verbatim.
 */
final class RvoReasonCodes {
  static final Path REGISTRY = Paths.get("verify/rvo-reason-codes.json");
  static final int OK = 0;
  private static final int EXPECTED_COUNT = 18;
  private static final Pattern ENTRY = Pattern.compile("\\{[^{}]*\"code\"[^{}]*\\}");
  private static final Pattern CODE = Pattern.compile("\"code\"\\s*:\\s*(\\d+)");
  private static final Pattern SYMBOL = Pattern.compile("\"symbol\"\\s*:\\s*\"([A-Za-z0-9_]+)\"");

  private final Map<Integer, String> byCode;
  private final Map<String, Integer> bySymbol;

  private RvoReasonCodes(Map<Integer, String> byCode, Map<String, Integer> bySymbol) {
    this.byCode = Collections.unmodifiableMap(byCode);
    this.bySymbol = Collections.unmodifiableMap(bySymbol);
  }

  static RvoReasonCodes load() throws IOException {
    String json = Files.readString(REGISTRY);
    Map<Integer, String> byCode = new LinkedHashMap<>();
    Map<String, Integer> bySymbol = new LinkedHashMap<>();
    Matcher entries = ENTRY.matcher(json);
    while (entries.find()) {
      String entry = entries.group();
      Matcher codeMatcher = CODE.matcher(entry);
      Matcher symbolMatcher = SYMBOL.matcher(entry);
      if (!codeMatcher.find() || !symbolMatcher.find()) {
        throw new IllegalArgumentException("Malformed reason_code entry: " + entry);
      }
      int code = Integer.parseInt(codeMatcher.group(1));
      String symbol = symbolMatcher.group(1);
      if (byCode.putIfAbsent(code, symbol) != null) {
        throw new IllegalArgumentException("Duplicate reason_code: " + code);
      }
      if (bySymbol.putIfAbsent(symbol, code) != null) {
        throw new IllegalArgumentException("Duplicate reason_code symbol: " + symbol);
      }
    }
    if (byCode.size() != EXPECTED_COUNT) {
      throw new IllegalArgumentException(
          "RVO reason_code count must be " + EXPECTED_COUNT + ", got " + byCode.size());
    }
    if (!"OK".equals(byCode.get(OK))) {
      throw new IllegalArgumentException("reason_code 0 must be OK");
    }
    for (Map.Entry<Integer, String> entry : byCode.entrySet()) {
      if (entry.getKey() == OK && !"OK".equals(entry.getValue())) {
        throw new IllegalArgumentException("reason_code 0 must be OK");
      }
      if (entry.getKey() != OK && "OK".equals(entry.getValue())) {
        throw new IllegalArgumentException("OK may only be reason_code 0");
      }
    }
    return new RvoReasonCodes(byCode, bySymbol);
  }

  boolean isRegistered(int code) {
    return byCode.containsKey(code);
  }

  /** Returns null for out-of-registry codes (never a fabricated symbol). */
  String symbolFor(int code) {
    return byCode.get(code);
  }

  int codeFor(String symbol) {
    Integer code = bySymbol.get(symbol);
    if (code == null) {
      throw new IllegalArgumentException("Unregistered RVO reason_code symbol: " + symbol);
    }
    return code;
  }

  Map<Integer, String> codes() {
    return byCode;
  }
}
