import java.net.URI;
import java.util.ArrayList;
import java.util.List;

/*
 * TargetEntry groups observations for one logical target.
 *
 * The extension uses the method + normalized URL as a key. For that key, it keeps one
 * TargetEntry and stores all matching TargetObservation objects inside it. This lets the
 * UI show one tree row for a URL while still comparing multiple contexts or sources.
 */
final class TargetEntry {
    // key is the normalized lookup key used by Extension.entriesByKey.
    final String key;

    // url and method are shown in the tree/details UI.
    final String url;
    final String method;

    // host is cached when possible so the tree can group entries by host without parsing
    // the URL every time.
    private final String host;

    // Most recent observation is kept at index 0 by sortObservations().
    private final List<TargetObservation> observations = new ArrayList<>();

    TargetEntry(String key, String url, String method, String host) {
        this.key = key;
        this.url = url;
        this.method = method;
        this.host = host;
    }

    String statusText() {
        // The tree uses the primary observation as the representative status for the row.
        return primaryObservation().statusText();
    }

    short status() {
        // Same idea as statusText(), but returns the raw numeric value for badge coloring.
        return primaryObservation().status;
    }

    List<TargetObservation> observations() {
        // Return a copy so callers can read observations but cannot modify this object's
        // internal list by accident.
        return List.copyOf(observations);
    }

    TargetObservation primaryObservation() {
        // The first observation is the newest one because addObservation(...) sorts by
        // timestamp after every change.
        return observations.get(0);
    }

    boolean addObservation(TargetObservation observation) {
        // If an equivalent observation already exists, replace it with the newer object.
        // Equivalent means same origin, method, URL, and auth/context headers.
        for (int i = 0; i < observations.size(); i++) {
            if (observations.get(i).dedupKey().equals(observation.dedupKey())) {
                observations.set(i, observation);
                sortObservations();
                return true;
            }
        }

        // If it is a new context/source, append it and then sort newest-first.
        observations.add(observation);
        sortObservations();
        return true;
    }

    private void sortObservations() {
        // Long.compare(right, left) sorts descending, so newest timestamps come first.
        observations.sort((left, right) -> Long.compare(right.timestamp, left.timestamp));
    }

    String hostLabel() {
        // Prefer the stored host. If it is missing, parse it from the URL.
        if (host != null && !host.isBlank()) {
            return host;
        }
        try {
            URI uri = URI.create(url);
            int port = uri.getPort();
            return uri.getHost() + (port == -1 ? "" : ":" + port);
        } catch (RuntimeException e) {
            // Malformed URLs still need somewhere to appear in the tree.
            return "unknown";
        }
    }

    String pathLabel() {
        // Return the path/query part shown in copy actions and sorting.
        try {
            URI uri = URI.create(url);
            String path = uri.getRawPath() == null || uri.getRawPath().isBlank() ? "/" : uri.getRawPath();
            return uri.getRawQuery() == null ? path : path + "?" + uri.getRawQuery();
        } catch (RuntimeException e) {
            // If URI parsing fails, return the original URL rather than dropping data.
            return url;
        }
    }

    List<String> pathSegments() {
        // Split the URL path into tree segments. For example "/admin/users" becomes
        // ["admin", "users"]. The root path is represented as ["/"].
        String path;
        try {
            path = URI.create(url).getRawPath();
        } catch (RuntimeException e) {
            return List.of(url);
        }
        if (path == null || path.equals("/") || path.isBlank()) {
            return List.of("/");
        }

        List<String> segments = new ArrayList<>();
        for (String segment : path.split("/")) {
            // path.split("/") creates empty strings around slashes; ignore them.
            if (!segment.isBlank()) {
                segments.add(segment);
            }
        }
        return segments.isEmpty() ? List.of("/") : segments;
    }

    int observationCount() {
        // Number of contexts/sources saved for this target.
        return observations.size();
    }
}
