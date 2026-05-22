/*
 * Shared constant values for the extension.
 */
final class OrangeTreeConstants {
    static final String EXTENSION_NAME = "Orange Tree";

    // Keys used for Burp's extension persistence storage.
    static final String STORE_META = "orangeTreeMeta";
    static final String STORE_MESSAGES = "orangeTreeMessages";
    static final String STORE_WATCH_FOLDER = "orangeTreeWatchFolder";

    private OrangeTreeConstants() {
        // This class only contains constants, so nobody should create an instance of it.
    }
}
