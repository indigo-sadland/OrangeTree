import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/*
 * Small JSON parser used for ffuf output files.
 */
final class SimpleJsonParser {
    // Full JSON text being parsed.
    private final String text;

    // Current position inside text.
    private int index;

    SimpleJsonParser(String text) {
        this.text = text;
    }

    Object parse() {
        // Parse one complete JSON value, then make sure there are no extra characters.
        Object value = readValue();
        skipWhitespace();
        if (index != text.length()) {
            throw new IllegalArgumentException("Unexpected trailing JSON");
        }
        return value;
    }

    private Object readValue() {
        // A JSON value can start with different characters. The first non-whitespace
        // character tells us which specific reader method to call.
        skipWhitespace();
        if (index >= text.length()) {
            throw new IllegalArgumentException("Unexpected end of JSON");
        }
        char current = text.charAt(index);
        if (current == '{') {
            return readObject();
        }
        if (current == '[') {
            return readArray();
        }
        if (current == '"') {
            return readString();
        }
        if (current == 't' || current == 'f') {
            return readBoolean();
        }
        if (current == 'n') {
            readLiteral("null");
            return null;
        }
        return readNumber();
    }

    private Map<String, Object> readObject() {
        // JSON object syntax:
        //   { "key": value, "other": value }
        Map<String, Object> object = new HashMap<>();
        expect('{');
        skipWhitespace();
        if (peek('}')) {
            index++;
            return object;
        }
        while (true) {
            // Object keys must be strings.
            String key = readString();
            skipWhitespace();
            expect(':');
            object.put(key, readValue());
            skipWhitespace();
            if (peek('}')) {
                // End of object.
                index++;
                return object;
            }
            // If the object is not finished, the next character must separate entries.
            expect(',');
        }
    }

    private List<Object> readArray() {
        // JSON array syntax:
        //   [ value, value, value ]
        List<Object> array = new ArrayList<>();
        expect('[');
        skipWhitespace();
        if (peek(']')) {
            index++;
            return array;
        }
        while (true) {
            array.add(readValue());
            skipWhitespace();
            if (peek(']')) {
                // End of array.
                index++;
                return array;
            }
            // If the array is not finished, the next character must separate values.
            expect(',');
        }
    }

    private String readString() {
        // JSON strings start and end with double quotes. Escape sequences are handled by
        // readEscape().
        expect('"');
        StringBuilder builder = new StringBuilder();
        while (index < text.length()) {
            char current = text.charAt(index++);
            if (current == '"') {
                return builder.toString();
            }
            if (current == '\\') {
                // Backslash means the next character has special meaning.
                builder.append(readEscape());
            } else {
                builder.append(current);
            }
        }
        throw new IllegalArgumentException("Unterminated string");
    }

    private char readEscape() {
        // Convert JSON escape sequences into Java characters.
        // For example, JSON "\n" becomes Java newline '\n'.
        if (index >= text.length()) {
            throw new IllegalArgumentException("Unterminated escape");
        }
        char escaped = text.charAt(index++);
        return switch (escaped) {
            case '"', '\\', '/' -> escaped;
            case 'b' -> '\b';
            case 'f' -> '\f';
            case 'n' -> '\n';
            case 'r' -> '\r';
            case 't' -> '\t';
            case 'u' -> (char) Integer.parseInt(text.substring(index, index += 4), 16);
            default -> throw new IllegalArgumentException("Invalid escape");
        };
    }

    private Boolean readBoolean() {
        // Booleans are literal words in JSON.
        if (text.startsWith("true", index)) {
            readLiteral("true");
            return Boolean.TRUE;
        }
        readLiteral("false");
        return Boolean.FALSE;
    }

    private Number readNumber() {
        // Read characters that are valid in JSON numbers. Decimal/exponent numbers become
        // Double; whole numbers become Long.
        int start = index;
        while (index < text.length() && "-+0123456789.eE".indexOf(text.charAt(index)) >= 0) {
            index++;
        }
        String number = text.substring(start, index);
        if (number.contains(".") || number.contains("e") || number.contains("E")) {
            return Double.parseDouble(number);
        }
        return Long.parseLong(number);
    }

    private void readLiteral(String literal) {
        // Used for exact words like true, false, and null.
        if (!text.startsWith(literal, index)) {
            throw new IllegalArgumentException("Expected " + literal);
        }
        index += literal.length();
    }

    private void expect(char expected) {
        // Require a specific character at the current position. This also skips whitespace
        // first because JSON allows spaces between tokens.
        skipWhitespace();
        if (index >= text.length() || text.charAt(index) != expected) {
            throw new IllegalArgumentException("Expected " + expected);
        }
        index++;
    }

    private boolean peek(char expected) {
        // Check for a character without consuming it. Whitespace before the character is
        // still skipped.
        skipWhitespace();
        return index < text.length() && text.charAt(index) == expected;
    }

    private void skipWhitespace() {
        // Move past spaces, tabs, and newlines between JSON tokens.
        while (index < text.length() && Character.isWhitespace(text.charAt(index))) {
            index++;
        }
    }
}
