import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;

import javax.swing.JFileChooser;
import javax.swing.SwingUtilities;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.IOException;
import java.net.URI;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/*
 * Main Burp extension class.
 *
 * Burp loads this class because it implements BurpExtension. The initialize(...) method
 * is the entry point: it receives Burp's MontoyaApi, builds the UI, restores saved data,
 * and registers handlers.
 *
 * This class also implements OrangeTreePanel.Actions. That means the UI calls methods on
 * this class when the user clicks buttons, changes filters, copies values, or sends
 * requests to Burp tools.
 */
public class Extension implements BurpExtension, OrangeTreePanel.Actions {
    // Short delays used to batch repeated work. For example, importing many requests
    // should not refresh the UI or persist to disk after every single request.
    private static final int UI_REFRESH_DELAY_MS = 350;
    private static final int PERSIST_DELAY_MS = 1500;

    private MontoyaApi api;

    private PersistedObject store;

    private OrangeTreePanel panel;

    // Main in-memory data store. LinkedHashMap keeps insertion order stable.
    // Synchronize on this map whenever reading/writing because worker threads and UI
    // actions can both access it.
    private final Map<String, TargetEntry> entriesByKey = new LinkedHashMap<>();

    // Single background thread for file parsing, manual Site map loading, and persistence.
    // Keeping one worker avoids multiple imports modifying entriesByKey at the same time.
    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    // Java WatchService state for monitoring a folder of ffuf JSON files.
    private WatchService watchService;
    private Thread watchThread;
    private volatile boolean watching;

    // Swing timers run on the Event Dispatch Thread. They are used here as debouncers:
    // restart many times, execute once after changes settle.
    private javax.swing.Timer uiRefreshTimer;
    private javax.swing.Timer persistTimer;

    @Override
    public void initialize(MontoyaApi montoyaApi) {
        // Save Burp's API and persistent storage for later use.
        this.api = montoyaApi;
        this.store = montoyaApi.persistence().extensionData();

        // Set the extension name, create the tab UI, apply Burp's theme, and register
        // the tab so the user can open it in Burp.
        api.extension().setName(OrangeTreeConstants.EXTENSION_NAME);
        panel = new OrangeTreePanel(api, this);
        initializeDebouncedTasks();
        api.userInterface().applyThemeToComponent(panel);
        api.userInterface().registerSuiteTab(OrangeTreeConstants.EXTENSION_NAME, panel);

        // Restore old data and register shutdown so timers, threads, and persistence are
        // cleaned up when Burp unloads the extension.
        loadPersistedEntries();
        api.extension().registerUnloadingHandler(this::shutdown);

        panel.refreshTree();
        restoreWatchedFolder();
    }

    private void initializeDebouncedTasks() {
        // After a burst of changes, refresh the tree once.
        uiRefreshTimer = new javax.swing.Timer(UI_REFRESH_DELAY_MS, event -> panel.refreshTree());
        uiRefreshTimer.setRepeats(false);

        // After a burst of changes, persist entries once on the worker thread.
        persistTimer = new javax.swing.Timer(PERSIST_DELAY_MS, event -> worker.submit(this::persistEntries));
        persistTimer.setRepeats(false);
    }

    @Override
    public void refreshSiteMap() {
        // Site map loading can be slow, so it only runs when the user clicks Refresh Burp.
        // It also runs on the worker thread instead of the Swing UI thread.
        worker.submit(() -> {
            int count = 0;
            for (HttpRequestResponse requestResponse : api.siteMap().requestResponses(node -> api.scope().isInScope(node.url()))) {
                addEntry(requestResponse.request(), requestResponse.response(), false);
                count++;
            }
            int loadedCount = count;
            SwingUtilities.invokeLater(() -> {
                panel.setStatus("Loaded " + loadedCount + " in-scope Site map item(s).");
                panel.refreshTree();
            });
        });
    }

    private void addEntry(HttpRequest request, HttpResponse response, boolean refreshNow) {
        // Defensive check: Burp should normally provide a request, but skip safely if not.
        if (request == null) {
            return;
        }

        String url;
        String method;
        try {
            // Burp may throw for malformed requests. Log and skip instead of failing the
            // whole import/load process.
            url = request.url();
            method = request.method();
        } catch (RuntimeException e) {
            api.logging().logToError("Orange Tree skipped malformed request: " + e.getMessage());
            return;
        }

        // Normalize request information into the extension's domain model.
        String key = entryKey(method, url);
        String host = hostFromUrl(url);
        short status = response == null ? -1 : response.statusCode();
        TargetObservation observation = TargetObservation.burp(key, url, method, host, status, Instant.now().toEpochMilli(), request, response);
        synchronized (entriesByKey) {
            // If this URL already exists, add/replace one observation inside it.
            TargetEntry existing = entriesByKey.get(key);
            if (existing != null) {
                if (existing.addObservation(observation) && refreshNow) {
                    schedulePersist();
                    scheduleUiRefresh();
                }
                return;
            }

            // Create a new TargetEntry and store it.
            TargetEntry entry = new TargetEntry(key, url, method, host);
            entry.addObservation(observation);
            entriesByKey.put(key, entry);
            if (refreshNow) {
                schedulePersist();
            }
        }

        if (refreshNow) {
            scheduleUiRefresh();
        }
    }

    private void scheduleUiRefresh() {
        // Timer operations must happen on the Swing Event Dispatch Thread.
        SwingUtilities.invokeLater(() -> uiRefreshTimer.restart());
    }

    private void schedulePersist() {
        // Debounce persistence so a burst of imports writes storage only once.
        SwingUtilities.invokeLater(() -> persistTimer.restart());
    }

    private String entryKey(String method, String url) {
        // Build a stable key so the same request is grouped even if letter casing differs
        // in the URL scheme/host. Query string is included because different query values
        // can represent different targets.
        try {
            URI uri = URI.create(url);
            String scheme = lower(uri.getScheme());
            String host = lower(uri.getHost());
            int port = uri.getPort();
            String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
            String query = uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery();
            return method.toUpperCase(Locale.ROOT) + " " + scheme + "://" + host + (port == -1 ? "" : ":" + port) + path + query;
        } catch (RuntimeException e) {
            // If the URL cannot be parsed, still create a predictable key from raw text.
            return method.toUpperCase(Locale.ROOT) + " " + url;
        }
    }

    private void loadPersistedEntries() {
        // Metadata and request/response messages are saved in parallel lists. The same
        // index in both lists belongs to the same observation.
        PersistedList<String> metadata = store.getStringList(OrangeTreeConstants.STORE_META);
        PersistedList<HttpRequestResponse> messages = store.getHttpRequestResponseList(OrangeTreeConstants.STORE_MESSAGES);
        if (metadata == null || messages == null) {
            return;
        }

        synchronized (entriesByKey) {
            // Use the shorter list length in case persistence was interrupted and the two
            // lists somehow ended up with different sizes.
            int count = Math.min(metadata.size(), messages.size());
            for (int index = 0; index < count; index++) {
                TargetObservation observation = TargetObservation.fromMetadata(metadata.get(index), messages.get(index));
                if (observation != null) {
                    // Only ffuf imports are persisted. Older saved Burp Site map entries
                    // are ignored so they are not reloaded into long-term storage.
                    if (!observation.hasFfufMetadata()) {
                        continue;
                    }
                    // computeIfAbsent creates the TargetEntry only when this key has not
                    // already been loaded.
                    TargetEntry entry = entriesByKey.computeIfAbsent(observation.key,
                            key -> new TargetEntry(observation.key, observation.url, observation.method, observation.host));
                    entry.addObservation(observation);
                }
            }
        }
    }

    private void persistEntries() {
        // Convert the in-memory map into Burp PersistedList values.
        PersistedList<String> metadata = PersistedList.persistedStringList();
        PersistedList<HttpRequestResponse> messages = PersistedList.persistedHttpRequestResponseList();

        synchronized (entriesByKey) {
            for (TargetEntry entry : entriesByKey.values()) {
                for (TargetObservation observation : entry.observations()) {
                    // Burp Site map observations duplicate data already owned by Burp and
                    // can be large in big projects. Persist only ffuf observations.
                    if (!observation.hasFfufMetadata()) {
                        continue;
                    }
                    // Metadata is stored as text; the request/response object is stored
                    // separately using Burp's native persistence support.
                    metadata.add(observation.toMetadata());
                    messages.add(observation.requestResponse);
                }
            }
        }

        store.setStringList(OrangeTreeConstants.STORE_META, metadata);
        store.setHttpRequestResponseList(OrangeTreeConstants.STORE_MESSAGES, messages);
    }

    private void importFfufJson(Path file) {
        // File reading and parsing run on the worker thread
        // so large ffuf files do not freeze Burp's UI.
        worker.submit(() -> {
            try {
                String json = Files.readString(file);
                Object parsed = new SimpleJsonParser(json).parse();
                int imported = importParsedFfuf(file, parsed);
                persistEntries();
                SwingUtilities.invokeLater(() -> {
                    // UI updates must run on the Swing thread.
                    panel.setStatus("Imported " + imported + " ffuf result(s) from " + file.getFileName() + ".");
                    panel.refreshTree();
                });
            } catch (Exception e) {
                // Parsing errors are logged for detail and summarized in the status line.
                api.logging().logToError("Orange Tree failed to import ffuf JSON " + file + ": " + e.getMessage());
                SwingUtilities.invokeLater(() -> panel.setStatus("Failed to import " + file.getFileName() + ". See extension errors."));
            }
        });
    }

    private int importParsedFfuf(Path file, Object parsed) {
        // ffuf output root should be a JSON object. If it is not, nothing can be imported.
        if (!(parsed instanceof Map<?, ?> root)) {
            return 0;
        }

        String method = methodFromFfuf(root);
        Object resultsValue = root.get("results");
        // ffuf stores scan findings in the "results" array.
        if (!(resultsValue instanceof List<?> results)) {
            return 0;
        }

        int imported = 0;
        for (Object resultValue : results) {
            // Each result should be a JSON object with fields such as url, status, length.
            if (!(resultValue instanceof Map<?, ?> result)) {
                continue;
            }
            Object urlValue = result.get("url");
            // A result without a URL cannot be shown or sent to Burp tools.
            if (!(urlValue instanceof String url) || url.isBlank()) {
                continue;
            }

            // Convert loose JSON values into strongly typed Java values with fallbacks.
            short status = shortValue(result.get("status"));
            String host = stringValue(result.get("host"), hostFromUrl(url));
            Map<String, String> headers = headersFromFfuf(root);
            HttpRequest request = ffufRequest(url, method, root, headers);
            String key = entryKey(method, url);
            TargetObservation observation = TargetObservation.ffuf(key, url, method, host, status, fileLastModified(file),
                    file, longValue(result.get("length")), longValue(result.get("words")),
                    longValue(result.get("lines")), stringValue(result.get("content-type"), ""),
                    stringValue(result.get("redirectlocation"), ""), stringMap(result.get("input")),
                    headers, commandLineFromFfuf(root), request);

            synchronized (entriesByKey) {
                // Group imported ffuf observations under the same TargetEntry model used
                // for Burp Site map observations.
                TargetEntry entry = entriesByKey.computeIfAbsent(key, ignored -> new TargetEntry(key, url, method, host));
                if (entry.addObservation(observation)) {
                    imported++;
                }
            }
        }
        return imported;
    }

    // Check which HTTP method was used in ffuf command.
    private String methodFromFfuf(Map<?, ?> root) {
        // Prefer ffuf's structured config.method field when it is present.
        Object config = root.get("config");
        if (config instanceof Map<?, ?> configMap) {
            Object method = configMap.get("method");
            if (method instanceof String value && !value.isBlank()) {
                return value.toUpperCase(Locale.ROOT);
            }
        }

        // If there is for some reason no method in config.method field, check the command line for
        // "-X POST" or "--method POST".
        Object commandLine = root.get("commandline");
        if (commandLine instanceof String value) {
            String[] parts = value.split("\\s+");
            for (int i = 0; i < parts.length - 1; i++) {
                if (parts[i].equals("-X") || parts[i].equals("--method")) {
                    return parts[i + 1].toUpperCase(Locale.ROOT);
                }
            }
        }
        return "GET";
    }

    private String commandLineFromFfuf(Map<?, ?> root) {
        // Preserve the ffuf command line when available so the UI can show scan context.
        Object commandLine = root.get("commandline");
        if (commandLine instanceof String value && !value.isBlank()) {
            return value;
        }
        Object config = root.get("config");
        if (config instanceof Map<?, ?> configMap) {
            Object cmdline = configMap.get("cmdline");
            if (cmdline instanceof String value) {
                return value;
            }
        }
        return "";
    }

    private Map<String, String> headersFromFfuf(Map<?, ?> root) {
        // ffuf stores configured headers under config.headers.
        Object config = root.get("config");
        if (config instanceof Map<?, ?> configMap) {
            return stringMap(configMap.get("headers"));
        }
        return Map.of();
    }

    private HttpRequest ffufRequest(String url, String method, Map<?, ?> root, Map<String, String> headers) {
        // Recreate a Burp HttpRequest from ffuf data. This lets the user send imported
        // ffuf findings to Repeater/Intruder even though they did not originate in Burp.
        HttpRequest request = HttpRequest.httpRequestFromUrl(url).withMethod(method);
        for (Map.Entry<String, String> header : headers.entrySet()) {
            request = request.withHeader(header.getKey(), header.getValue());
        }

        Object config = root.get("config");
        if (config instanceof Map<?, ?> configMap) {
            Object postData = configMap.get("postdata");
            if (postData instanceof String value && !value.isEmpty()) {
                // ffuf postdata becomes the request body for methods such as POST.
                request = request.withBody(value);
            }
        }
        return request;
    }

    @Override
    public void chooseImportFile() {
        // Show a standard file picker and import the selected ffuf JSON file.
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Import ffuf JSON");
        chooser.setFileSelectionMode(JFileChooser.FILES_ONLY);
        if (chooser.showOpenDialog(panel) == JFileChooser.APPROVE_OPTION) {
            importFfufJson(chooser.getSelectedFile().toPath());
        }
    }

    @Override
    public void chooseWatchFolder() {
        // Show a folder picker and start watching that folder for ffuf JSON output.
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Watch ffuf output folder");
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if (chooser.showOpenDialog(panel) == JFileChooser.APPROVE_OPTION) {
            startWatching(chooser.getSelectedFile().toPath());
        }
    }

    private void restoreWatchedFolder() {
        // If the user watched a folder in a previous Burp session, resume watching it.
        String folder = store.getString(OrangeTreeConstants.STORE_WATCH_FOLDER);
        if (folder != null && !folder.isBlank()) {
            startWatching(Path.of(folder));
        }
    }

    private void startWatching(Path folder) {
        // Only directories can be watched.
        if (!Files.isDirectory(folder)) {
            panel.setStatus("Selected folder does not exist: " + folder);
            return;
        }

        // Stop any previous watcher before creating a new one.
        stopWatching();
        try {
            // WatchService is Java's built-in filesystem notification API.
            watchService = FileSystems.getDefault().newWatchService();
            folder.register(watchService, StandardWatchEventKinds.ENTRY_CREATE, StandardWatchEventKinds.ENTRY_MODIFY);
            watching = true;
            store.setString(OrangeTreeConstants.STORE_WATCH_FOLDER, folder.toString());
            panel.setWatchFolder(folder);

            // Import existing files first, then follow new ffuf output.
            watchThread = new Thread(() -> watchLoop(folder), "Orange Tree watcher");
            watchThread.setDaemon(true);
            watchThread.start();
            panel.setStatus("Watching ffuf JSON output in " + folder + ".");
            importExistingJsonFiles(folder);
        } catch (IOException e) {
            panel.setStatus("Unable to watch folder. See extension errors.");
            api.logging().logToError("Orange Tree watcher error: " + e.getMessage());
        }
    }

    private void importExistingJsonFiles(Path folder) {
        // When watching starts, import JSON files that are already present.
        worker.submit(() -> {
            try (var paths = Files.list(folder)) {
                paths.filter(this::isJsonFile).forEach(this::importFfufJson);
            } catch (IOException e) {
                api.logging().logToError("Orange Tree folder scan error: " + e.getMessage());
            }
        });
    }

    private void watchLoop(Path folder) {
        // queued prevents the same file from being imported many times while ffuf is
        // still writing it and the OS sends multiple modify events.
        Set<Path> queued = Collections.synchronizedSet(new HashSet<>());
        while (watching) {
            try {
                // take() blocks until the OS reports a filesystem event.
                WatchKey key = watchService.take();
                for (WatchEvent<?> event : key.pollEvents()) {
                    Path changed = folder.resolve((Path) event.context());
                    if (isJsonFile(changed) && queued.add(changed)) {
                        worker.submit(() -> {
                            // Wait for the file size/timestamp to stop changing before
                            // parsing, otherwise we might read a half-written JSON file.
                            waitUntilStable(changed);
                            queued.remove(changed);
                            importFfufJson(changed);
                        });
                    }
                }
                key.reset();
            } catch (InterruptedException e) {
                // Interruption is the normal way stopWatching() asks the thread to exit.
                Thread.currentThread().interrupt();
                return;
            } catch (Exception e) {
                if (watching) {
                    api.logging().logToError("Orange Tree watcher error: " + e.getMessage());
                }
            }
        }
    }

    private boolean isJsonFile(Path path) {
        // Watch only regular files whose names end in .json, case-insensitively.
        return Files.isRegularFile(path) && path.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".json");
    }

    private void waitUntilStable(Path file) {
        // A file is considered stable after its size and modified time match twice in a row.
        long previousSize = -1;
        long previousModified = -1;
        int stableChecks = 0;

        while (stableChecks < 2) {
            try {
                long size = Files.size(file);
                long modified = Files.getLastModifiedTime(file).toMillis();
                if (size == previousSize && modified == previousModified) {
                    // One more matching check means the file looks unchanged.
                    stableChecks++;
                } else {
                    // Any change resets the stability counter.
                    stableChecks = 0;
                    previousSize = size;
                    previousModified = modified;
                }
                Thread.sleep(750);
            } catch (Exception e) {
                // If the file disappears or cannot be read, give up on this import attempt.
                return;
            }
        }
    }

    private void stopWatching() {
        // Signal the watch thread to stop and close the WatchService so blocking take()
        // calls are released.
        watching = false;
        if (watchThread != null) {
            watchThread.interrupt();
        }
        if (watchService != null) {
            try {
                watchService.close();
            } catch (IOException ignored) {
                // Closing a dead watcher is harmless.
            }
        }
    }

    private void shutdown() {
        // Called by Burp when the extension is unloaded. Stop timers/threads and save data.
        if (uiRefreshTimer != null) {
            uiRefreshTimer.stop();
        }
        if (persistTimer != null) {
            persistTimer.stop();
        }
        persistEntries();
        stopWatching();
        worker.shutdownNow();
    }

    @Override
    public void clearEntries() {
        // Clear both in-memory data and persisted data.
        synchronized (entriesByKey) {
            entriesByKey.clear();
        }
        store.deleteStringList(OrangeTreeConstants.STORE_META);
        store.deleteHttpRequestResponseList(OrangeTreeConstants.STORE_MESSAGES);
        panel.refreshTree();
        panel.clearDetails();
        panel.setStatus("Orange Tree entries are cleared");
    }

    @Override
    public List<TargetEntry> filteredEntries() {
        // The panel calls this whenever it needs the list currently visible in the tree.
        String query = lower(panel.searchText());
        String method = panel.methodFilter();
        String status = panel.statusFilter();
        List<TargetEntry> entries;

        synchronized (entriesByKey) {
            // Copy while synchronized, then filter/sort outside the lock.
            entries = new ArrayList<>(entriesByKey.values());
        }

        // Remove entries that fail search/method/status filters.
        entries.removeIf(entry -> !matches(entry, query, method, status));
        entries.sort(Comparator.comparing(TargetEntry::hostLabel).thenComparing(TargetEntry::pathLabel).thenComparing(entry -> entry.method));
        return entries;
    }

    @Override
    public Set<String> availableMethods() {
        // Build the method dropdown values from currently known entries.
        Set<String> methods = new HashSet<>();
        synchronized (entriesByKey) {
            for (TargetEntry entry : entriesByKey.values()) {
                methods.add(entry.method);
            }
        }
        return methods;
    }

    private boolean matches(TargetEntry entry, String query, String method, String status) {
        // Search filter: build one searchable text block from URL, method, status, and observation metadata.
        if (!query.isBlank()) {
            StringBuilder haystack = new StringBuilder(entry.url).append(' ').append(entry.method).append(' ').append(entry.statusText());
            for (TargetObservation observation : entry.observations()) {
                haystack.append(' ').append(observation.statusText()).append(' ')
                        .append(observation.sourceFile).append(' ')
                        .append(observation.contentType).append(' ')
                        .append(observation.redirectLocation).append(' ')
                        .append(observation.inputText).append(' ')
                        .append(observation.headersText);
            }
            if (!matchesQuery(lower(haystack.toString()), query)) {
                return false;
            }
        }

        // Method filter from the toolbar dropdown.
        if (!"All methods".equals(method) && !entry.method.equals(method)) {
            return false;
        }

        // Status filter accepts an entry if any observation has the selected class:
        // 2xx, 3xx, 4xx, or 5xx.
        if (!"All statuses".equals(status)) {
            String prefix = status.substring(0, 1);
            for (TargetObservation observation : entry.observations()) {
                if (observation.status >= 0 && String.valueOf(observation.status).startsWith(prefix)) {
                    return true;
                }
            }
            return false;
        }
        return true;
    }

    private static boolean matchesQuery(String haystack, String query) {
        // First try normal substring matching.
        if (haystack.contains(query)) {
            return true;
        }

        // Fuzzy fallback: all query characters must appear in order, but they do not need
        // to be next to each other. Example: "adm" matches "api/dashboard/main".
        int queryIndex = 0;
        for (int i = 0; i < haystack.length() && queryIndex < query.length(); i++) {
            if (haystack.charAt(i) == query.charAt(queryIndex)) {
                queryIndex++;
            }
        }
        return queryIndex == query.length();
    }

    @Override
    public void copy(String value) {
        // Put text on the system clipboard.
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(value), null);
        panel.setStatus("Copied to clipboard");
    }

    @Override
    public void sendToRepeater(TargetObservation observation) {
        api.repeater().sendToRepeater(observation.requestResponse.request(), OrangeTreeConstants.EXTENSION_NAME);
    }

    @Override
    public void sendToIntruder(TargetObservation observation) {
        api.intruder().sendToIntruder(observation.requestResponse.request(), OrangeTreeConstants.EXTENSION_NAME);
    }

    private static long fileLastModified(Path file) {
        // Use the file timestamp for ffuf observations. Fall back to current time if the
        // filesystem timestamp cannot be read.
        try {
            return Files.getLastModifiedTime(file).toMillis();
        } catch (IOException e) {
            return Instant.now().toEpochMilli();
        }
    }

    private static short shortValue(Object value) {
        // Convert JSON values that may be Number or String into a short.
        if (value instanceof Number number) {
            return number.shortValue();
        }
        if (value instanceof String text) {
            try {
                return Short.parseShort(text);
            } catch (NumberFormatException ignored) {
                return (short) -1;
            }
        }
        return (short) -1;
    }

    private static long longValue(Object value) {
        // Convert JSON values that may be Number or String into a long.
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String text) {
            try {
                return Long.parseLong(text);
            } catch (NumberFormatException ignored) {
                return -1;
            }
        }
        return -1;
    }

    private static String stringValue(Object value, String fallback) {
        // Return only real strings; otherwise use the provided fallback.
        return value instanceof String text ? text : fallback;
    }

    private static Map<String, String> stringMap(Object value) {
        // Convert a loosely typed parsed JSON object into Map<String, String>.
        if (!(value instanceof Map<?, ?> map)) {
            return Map.of();
        }
        Map<String, String> result = new LinkedHashMap<>();
        map.forEach((key, item) -> {
            // Convert key/value objects with toString() so numbers/booleans can still be
            // shown in the UI instead of being dropped.
            if (key != null && item != null) {
                result.put(key.toString(), item.toString());
            }
        });
        return result;
    }

    private static String hostFromUrl(String url) {
        // Extract host[:port] from a URL for tree grouping.
        try {
            URI uri = URI.create(url);
            int port = uri.getPort();
            String host = uri.getHost();
            return host == null ? "" : host + (port == -1 ? "" : ":" + port);
        } catch (RuntimeException e) {
            return "";
        }
    }

    private static String lower(String value) {
        // Locale.ROOT avoids language-specific lowercasing rules.
        return value == null ? "" : value.toLowerCase(Locale.ROOT);
    }
}
