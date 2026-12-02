import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal strict JSON reader for PAR-PROTO-DSN-CR-013 artefacts (the delivery
 * profile registry and the RVO JSON fixtures). The repository deliberately has
 * no JSON runtime dependency (see verify/RvoReasonCodes.java); production JSON
 * codecs are owned by VAGW / IOV-TSP and MUST NOT be derived from this helper.
 *
 * Mapping: object -> LinkedHashMap, array -> ArrayList, string -> String,
 * integer -> Long, real -> Double, true/false -> Boolean, null -> {@link #NULL}.
 * {@link #NULL} is distinct from an absent key so presence rules are testable.
 */
final class Json {
  /** JSON null; distinct from "key absent" and from Java null values. */
  static final Object NULL = new Object() {
    @Override
    public String toString() {
      return "null";
    }
  };

  private final String text;
  private int pos;

  private Json(String text) {
    this.text = text;
  }

  static Object parse(String text) {
    Json parser = new Json(text);
    parser.skipWhitespace();
    Object value = parser.readValue();
    parser.skipWhitespace();
    if (parser.pos != text.length()) {
      throw parser.error("trailing content");
    }
    return value;
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> asObject(Object value, String label) {
    if (!(value instanceof Map)) {
      throw new IllegalArgumentException(label + " must be a JSON object");
    }
    return (Map<String, Object>) value;
  }

  private Object readValue() {
    if (pos >= text.length()) {
      throw error("unexpected end of input");
    }
    char c = text.charAt(pos);
    switch (c) {
      case '{':
        return readObject();
      case '[':
        return readArray();
      case '"':
        return readString();
      case 't':
        expect("true");
        return Boolean.TRUE;
      case 'f':
        expect("false");
        return Boolean.FALSE;
      case 'n':
        expect("null");
        return NULL;
      default:
        if (c == '-' || (c >= '0' && c <= '9')) {
          return readNumber();
        }
        throw error("unexpected character '" + c + "'");
    }
  }

  private Map<String, Object> readObject() {
    Map<String, Object> object = new LinkedHashMap<>();
    pos++; // '{'
    skipWhitespace();
    if (peek('}')) {
      pos++;
      return object;
    }
    while (true) {
      skipWhitespace();
      if (!peek('"')) {
        throw error("object key must be a string");
      }
      String key = readString();
      skipWhitespace();
      if (!peek(':')) {
        throw error("missing ':' after object key \"" + key + "\"");
      }
      pos++;
      skipWhitespace();
      Object value = readValue();
      if (object.putIfAbsent(key, value) != null) {
        throw error("duplicate object key \"" + key + "\"");
      }
      skipWhitespace();
      if (peek(',')) {
        pos++;
        continue;
      }
      if (peek('}')) {
        pos++;
        return object;
      }
      throw error("missing ',' or '}' in object");
    }
  }

  private List<Object> readArray() {
    List<Object> array = new ArrayList<>();
    pos++; // '['
    skipWhitespace();
    if (peek(']')) {
      pos++;
      return array;
    }
    while (true) {
      skipWhitespace();
      array.add(readValue());
      skipWhitespace();
      if (peek(',')) {
        pos++;
        continue;
      }
      if (peek(']')) {
        pos++;
        return array;
      }
      throw error("missing ',' or ']' in array");
    }
  }

  private String readString() {
    StringBuilder out = new StringBuilder();
    pos++; // opening quote
    while (pos < text.length()) {
      char c = text.charAt(pos++);
      if (c == '"') {
        return out.toString();
      }
      if (c != '\\') {
        if (c < 0x20) {
          throw error("unescaped control character in string");
        }
        out.append(c);
        continue;
      }
      if (pos >= text.length()) {
        throw error("unterminated escape sequence");
      }
      char esc = text.charAt(pos++);
      switch (esc) {
        case '"':
          out.append('"');
          break;
        case '\\':
          out.append('\\');
          break;
        case '/':
          out.append('/');
          break;
        case 'b':
          out.append('\b');
          break;
        case 'f':
          out.append('\f');
          break;
        case 'n':
          out.append('\n');
          break;
        case 'r':
          out.append('\r');
          break;
        case 't':
          out.append('\t');
          break;
        case 'u':
          if (pos + 4 > text.length()) {
            throw error("truncated \\u escape");
          }
          String hex = text.substring(pos, pos + 4);
          pos += 4;
          try {
            out.append((char) Integer.parseInt(hex, 16));
          } catch (NumberFormatException e) {
            throw error("invalid \\u escape \"" + hex + "\"");
          }
          break;
        default:
          throw error("invalid escape '\\" + esc + "'");
      }
    }
    throw error("unterminated string");
  }

  private Object readNumber() {
    int start = pos;
    if (peek('-')) {
      pos++;
    }
    if (!digit()) {
      throw error("invalid number");
    }
    while (digit()) {
      pos++;
    }
    boolean real = false;
    if (peek('.')) {
      real = true;
      pos++;
      if (!digit()) {
        throw error("invalid fraction");
      }
      while (digit()) {
        pos++;
      }
    }
    if (peek('e') || peek('E')) {
      real = true;
      pos++;
      if (peek('+') || peek('-')) {
        pos++;
      }
      if (!digit()) {
        throw error("invalid exponent");
      }
      while (digit()) {
        pos++;
      }
    }
    String literal = text.substring(start, pos);
    if (!real) {
      try {
        return Long.parseLong(literal);
      } catch (NumberFormatException e) {
        // integer literal beyond long range: keep it non-integral on purpose so
        // callers fail closed instead of silently truncating.
        throw error("integer literal out of range: " + literal);
      }
    }
    return Double.parseDouble(literal);
  }

  private boolean digit() {
    return pos < text.length() && text.charAt(pos) >= '0' && text.charAt(pos) <= '9';
  }

  private void expect(String literal) {
    if (!text.startsWith(literal, pos)) {
      throw error("expected \"" + literal + "\"");
    }
    pos += literal.length();
  }

  private boolean peek(char c) {
    return pos < text.length() && text.charAt(pos) == c;
  }

  private void skipWhitespace() {
    while (pos < text.length()) {
      char c = text.charAt(pos);
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        pos++;
      } else {
        return;
      }
    }
  }

  private IllegalArgumentException error(String message) {
    return new IllegalArgumentException("JSON error at offset " + pos + ": " + message);
  }
}
