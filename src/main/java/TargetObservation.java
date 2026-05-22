import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse;

/*
 * TargetObservation is one recorded version of a request.
 *
 * A TargetEntry represents one unique method + URL. That same URL can be seen more
 * than once: from Burp's Site map, from an ffuf JSON file, or with different auth
 * headers. Each of those versions is stored as a TargetObservation.
 *
 * The class is immutable from the outside: its fields are final and set once in the
 * constructor. That makes observations simple to store, compare, and display.
 */
final class TargetObservation {
    // Version number for the serialized metadata format. If the format changes later,
    // fromMetadata(...) can detect old data and handle it safely.
    private static final String VERSION = "2";

    // Origin tells the UI/persistence code where this observation came from.
    private static final String ORIGIN_BURP = "burp";
    private static final String ORIGIN_FFUF = "ffuf";

    // Package-private final fields are read directly by other classes in this small
    // extension. Because they are final, their values cannot be changed after creation.
    final String key;
    final String url;
    final String method;
    final String host;
    final short status;
    final long timestamp;
    final String sourceFile;
    final long length;
    final long words;
    final long lines;
    final String contentType;
    final String redirectLocation;
    final String inputText;
    final String headersText;
    final String commandLine;
    final HttpRequestResponse requestResponse;

    private final String origin;

    private TargetObservation(String key, String url, String method, String host, short status, long timestamp,
                              String origin, String sourceFile, long length, long words, long lines,
                              String contentType, String redirectLocation, String inputText, String headersText,
                              String commandLine, HttpRequestResponse requestResponse) {
        // Private constructor forces callers to use burp(...) or ffuf(...). Those factory
        // methods fill in the right defaults depending on where the data came from.
        this.key = key;
        this.url = url;
        this.method = method;
        this.host = host;
        this.status = status;
        this.timestamp = timestamp;
        this.origin = origin;
        this.sourceFile = sourceFile;
        this.length = length;
        this.words = words;
        this.lines = lines;
        this.contentType = contentType;
        this.redirectLocation = redirectLocation;
        this.inputText = inputText;
        this.headersText = headersText;
        this.commandLine = commandLine;
        this.requestResponse = requestResponse;
    }

    static TargetObservation burp(String key, String url, String method, String host, short status, long timestamp,
                                  HttpRequest request, HttpResponse response) {
        // Burp observations usually have a real request and maybe a real response, but
        // they do not have ffuf-specific length/word/line metadata. -1 means "unknown".
        return new TargetObservation(key, url, method, host, status, timestamp, ORIGIN_BURP, "", -1, -1, -1,
                "", "", "", contextHeaders(request), "", httpRequestResponse(request, response));
    }

    static TargetObservation ffuf(String key, String url, String method, String host, short status, long timestamp,
                                  Path sourceFile, long length, long words, long lines, String contentType,
                                  String redirectLocation, Map<String, String> input, Map<String, String> headers,
                                  String commandLine, HttpRequest request) {
        // ffuf observations come from JSON scan output. They normally have a synthetic
        // request recreated from the URL/method/headers, but no HTTP response body.
        return new TargetObservation(key, url, method, host, status, timestamp, ORIGIN_FFUF,
                sourceFile == null ? "" : sourceFile.getFileName().toString(), length, words, lines,
                text(contentType), text(redirectLocation), mapText(input), mapText(headers), text(commandLine),
                httpRequestResponse(request, null));
    }

    String statusText() {
        // Status -1 is used when no response is available.
        return status < 0 ? "no response" : Short.toString(status);
    }

    boolean hasFfufMetadata() {
        // The panel uses this to decide whether to show ffuf-specific metadata rows.
        return ORIGIN_FFUF.equals(origin);
    }

    String dedupKey() {
        // Used to decide whether a new observation replaces an existing one. The context
        // text is included so the same URL can keep separate auth contexts.
        return origin + "\n" + method + "\n" + url + "\n" + contextText();
    }

    private String contextText() {
        // Prefer stored header text. If this observation came from older persisted data,
        // reconstruct context from the request itself.
        if (!headersText.isBlank()) {
            return headersText;
        }
        return contextHeaders(requestResponse.request());
    }

    String toMetadata() {
        // Persist only simple text metadata here. The actual request/response object is
        // stored separately in Burp's PersistedList<HttpRequestResponse>.
        //
        // Tabs separate fields. Each text field is Base64-encoded so tabs/newlines inside
        // headers, command lines, or URLs cannot break the format.
        return String.join("\t",
                VERSION,
                encode(key),
                encode(url),
                encode(method),
                encode(host),
                Short.toString(status),
                Long.toString(timestamp),
                encode(origin),
                encode(sourceFile),
                Long.toString(length),
                Long.toString(words),
                Long.toString(lines),
                encode(contentType),
                encode(redirectLocation),
                encode(inputText),
                encode(headersText),
                encode(commandLine)
        );
    }

    static TargetObservation fromMetadata(String value, HttpRequestResponse requestResponse) {
        // Convert one stored metadata line back into a TargetObservation.
        // Return null for invalid data so one bad persisted item does not break loading.
        String[] parts = value.split("\\t", -1);
        if (parts.length == 6 && requestResponse != null) {
            return fromLegacyMetadata(parts, requestResponse);
        }
        if (parts.length != 17 || !VERSION.equals(parts[0]) || requestResponse == null) {
            return null;
        }
        try {
            return new TargetObservation(decode(parts[1]), decode(parts[2]), decode(parts[3]), decode(parts[4]),
                    Short.parseShort(parts[5]), Long.parseLong(parts[6]), decode(parts[7]), decode(parts[8]),
                    Long.parseLong(parts[9]), Long.parseLong(parts[10]), Long.parseLong(parts[11]),
                    decode(parts[12]), decode(parts[13]), decode(parts[14]), decode(parts[15]),
                    decode(parts[16]), requestResponse);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static TargetObservation fromLegacyMetadata(String[] parts, HttpRequestResponse requestResponse) {
        // Older versions stored fewer fields. This method reads that old six-column
        // format and turns it into the current object shape.
        try {
            String key = decode(parts[0]);
            String url = decode(parts[1]);
            String method = decode(parts[2]);
            short status = Short.parseShort(parts[3]);
            long timestamp = Long.parseLong(parts[5]);
            return burp(key, url, method, "", status, timestamp, requestResponse.request(), requestResponse.response());
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String contextHeaders(HttpRequest request) {
        // Only keep headers that are useful for distinguishing auth context. This avoids
        // treating every tiny header difference as a separate observation.
        Map<String, String> headers = new LinkedHashMap<>();
        addHeaderIfPresent(headers, request, "Cookie");
        addHeaderIfPresent(headers, request, "Authorization");
        return mapText(headers);
    }

    private static void addHeaderIfPresent(Map<String, String> headers, HttpRequest request, String name) {
        try {
            String value = request.headerValue(name);
            if (value != null && !value.isBlank()) {
                headers.put(name, value);
            }
        } catch (RuntimeException ignored) {
            // Some malformed/synthetic requests may not allow header lookup. Ignore that
            // and continue without the header.
        }
    }

    private static String mapText(Map<String, String> values) {
        // Convert a map into display-friendly lines like:
        //   Cookie: session=abc
        //   Authorization: Bearer ...
        if (values == null || values.isEmpty()) {
            return "";
        }
        StringBuilder builder = new StringBuilder();
        values.forEach((key, value) -> {
            if (!builder.isEmpty()) {
                builder.append('\n');
            }
            builder.append(key).append(": ").append(value);
        });
        return builder.toString();
    }

    private static String text(String value) {
        // Normalize null strings to empty strings so UI and persistence code can avoid
        // repeated null checks.
        return value == null ? "" : value;
    }

    private static String encode(String value) {
        // Base64 stores arbitrary text safely inside a tab-separated metadata line.
        return Base64.getEncoder().encodeToString(text(value).getBytes(StandardCharsets.UTF_8));
    }

    private static String decode(String value) {
        // Reverse of encode(...).
        return new String(Base64.getDecoder().decode(value), StandardCharsets.UTF_8);
    }

    @Override
    public String toString() {
        // Used by debugging/logging and any UI component that asks for a simple label.
        StringBuilder label = new StringBuilder(method).append(" ").append(statusText());
        if (!sourceFile.isBlank()) {
            label.append(" ").append(sourceFile);
        }
        if (!headersText.isBlank()) {
            label.append(" headers");
        }
        return label.toString();
    }
}
