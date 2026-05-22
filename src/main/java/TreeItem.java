import java.util.Objects;

/*
 * Simple label object for tree-like UI items.
 *
 * This project currently uses OrangeTreePanel.TreeNode for the main custom tree, but this
 * class is still a small data holder for a label plus optional TargetEntry.
 */
final class TreeItem {
    // Text shown to the user.
    final String label;

    // The request represented by this item. null means the item is only a grouping label.
    final TargetEntry entry;

    private TreeItem(String label, TargetEntry entry) {
        // Constructor is private, so instances can only be created from inside this class.
        // There are no factory methods at the moment, so this class is effectively unused.
        this.label = label;
        this.entry = entry;
    }

    @Override
    public String toString() {
        // Swing components often call toString() to decide what text to display.
        return label;
    }

    @Override
    public boolean equals(Object other) {
        // Grouping items with the same label are considered equal. Items that point to a
        // real TargetEntry are not treated as equal here.
        return other instanceof TreeItem item && entry == null && item.entry == null && Objects.equals(label, item.label);
    }

    @Override
    public int hashCode() {
        // Must stay consistent with equals(...): equal objects should have equal hashes.
        return Objects.hash(label);
    }
}
