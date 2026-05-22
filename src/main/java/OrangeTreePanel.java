import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.Icon;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.Timer;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.Cursor;
import java.awt.Point;
import java.awt.GridLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/*
 * Swing panel for the Orange Tree Burp tab.
 *
 * A JPanel is a rectangular Swing container. This class builds one complete
 * screen: a toolbar at the top, a request tree on the left, details on the right,
 * and a one-line status label at the bottom.
 *
 * This class is deliberately UI-only: it does not read files, talk to Burp's Site map,
 * or persist data by itself. Those actions are delegated to the Actions interface below.
 *
 * The panel has three main areas:
 * 1. Top toolbar: search, filters, and action buttons.
 * 2. Left tree: host/path hierarchy built from TargetEntry objects.
 * 3. Right details pane: context comparison table, metadata table, and Burp message editors.
 *
 * Important Swing idea: most methods here create or update UI components. When a user
 * clicks, types, or selects a row, Swing calls the listener methods registered below.
 * Those listeners then update this panel and sometimes call Actions to ask the extension
 * for data or side effects.
 */
final class OrangeTreePanel extends JPanel {
    /*
     * Callbacks implemented by Extension.
     *
     * OrangeTreePanel asks for data and commands through this interface, so the UI stays
     * separated from Burp API, file import, persistence, and clipboard logic.
     */
    interface Actions {
        void chooseImportFile();

        void chooseWatchFolder();

        void refreshSiteMap();

        void clearEntries();

        List<TargetEntry> filteredEntries();

        Set<String> availableMethods();

        void copy(String value);

        void sendToRepeater(TargetObservation observation);

        void sendToIntruder(TargetObservation observation);
    }

    private final Actions actions;

    // Toolbar controls.
    // Their current values are later read by Extension.filteredEntries().
    private final JTextField search = new JTextField(28);
    private final JComboBox<String> method = new JComboBox<>(new String[]{"Select method"});
    private final JComboBox<String> status = new JComboBox<>(new String[]{"All statuses", "2xx", "3xx", "4xx", "5xx"});

    // Observation table.
    // It compares different observations/auth contexts for the selected URL.
    private final ObservationTableModel observationTableModel = new ObservationTableModel();
    private final JTable observationTable = new JTable(observationTableModel);
    private final JScrollPane observationScroll = new JScrollPane(observationTable);

    // Metadata table shosw ffuf scan metadata and parsed HTTP parameters.
    private final MetadataTableModel metadataTableModel = new MetadataTableModel();
    private final JTable metadataTable = new JTable(metadataTableModel);
    private final JScrollPane metadataScroll = new JScrollPane(metadataTable);
    private final MetadataTableModel parameterTableModel = new MetadataTableModel();
    private final JTable parameterTable = new JTable(parameterTableModel);
    private final JScrollPane parameterScroll = new JScrollPane(parameterTable);

    // The tree is not a JTree. It is a simple vertical stack of custom row panels.
    // Rebuilding a stack of panels makes it easier to show custom badges and metadata.
    private final JPanel treeRows = new JPanel();
    private final JScrollPane treeScroll = new JScrollPane(treeRows);

    // Expansion state is stored by stable node ids, so refreshes can rebuild rows
    // without forgetting which branches were open. Host nodes and path nodes are tracked
    // separately because hosts start open by default, while deeper path nodes start closed.
    private final Set<String> openNodeIds = new HashSet<>();
    private final Set<String> collapsedHostIds = new HashSet<>();

    private final JLabel statusLine = new JLabel("Ready");
    private final JLabel selectedSummary = new JLabel("No request selected");
    private final JPanel parameterDetails = new JPanel();
    private final JLabel metadataLabel = sectionLabel("Ffuf parameters:");
    private final JLabel parameterLabel = sectionLabel("Parameters:");
    private final JLabel watchFolder = new JLabel("No watch folder");
    private final HttpRequestEditor requestEditor;
    private final HttpResponseEditor responseEditor;

    // Search/filter changes can fire very quickly while the user types.
    // The timer batches those changes into one refresh after 150 ms.
    private final Timer refreshTimer = new Timer(150, event -> refreshTree());

    // Currently selected URL entry and currently selected observation for that URL.
    // selectedEntry answers "which URL/path is selected?"
    // selectedObservation answers "which auth context/version of that URL is selected?"
    private TargetEntry selectedEntry;
    private TargetObservation selectedObservation;

    // Guard flags prevent programmatic table/combo updates from triggering event handlers recursively.
    // Example: rebuilding a dropdown changes its selected item, which fires an ActionEvent.
    // These flags tell listeners "this change came from our code, not from the user."
    private boolean updatingMethodFilter;
    private boolean updatingObservationSelection;

    OrangeTreePanel(MontoyaApi api, Actions actions) {
        // The superclass constructor receives the layout manager for this JPanel.
        // BorderLayout divides the panel into five optional regions. This class uses
        // PAGE_START, CENTER, and PAGE_END below.
        super(new BorderLayout(0, 0));
        this.actions = actions;

        // Montoya provides Burp-native HTTP editors. We use read-only editors because
        // this panel is for inspecting imported/discovered requests and not editing them.
        requestEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        responseEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);

        // treeRows is rebuilt from scratch on each refresh. BoxLayout stacks each NodeRow vertically.
        treeRows.setOpaque(true);
        treeRows.setBackground(uiColor("Panel.background", getBackground()));
        treeRows.setLayout(new BoxLayout(treeRows, BoxLayout.Y_AXIS));
        treeRows.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
        refreshTimer.setRepeats(false);

        // PAGE_START/CENTER/PAGE_END keeps the toolbar and status line outside the split pane
        // to avoid the tree/details area overlapping the search panel.
        add(toolbar(), BorderLayout.PAGE_START);
        add(splitPane(), BorderLayout.CENTER);
        add(statusLine, BorderLayout.PAGE_END);
    }

    private JComponent toolbar() {
        // Two rows prevent the toolbar from becoming too crowded on narrower Burp windows.
        JPanel toolbar = new JPanel(new GridLayout(2, 1, 0, 3));
        toolbar.setOpaque(true);
        toolbar.setBackground(uiColor("Panel.background", getBackground()));
        toolbar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, uiColor("Separator.foreground", new Color(128, 128, 128))),
                BorderFactory.createEmptyBorder(5, 6, 5, 6)
        ));
        JPanel filters = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        JPanel commands = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        JButton importButton = new JButton("Import ffuf JSON");
        JButton watchButton = new JButton("Watch ffuf folder");
        JButton refreshButton = new JButton("Refresh Burp");
        JButton expandButton = new JButton("Expand");
        JButton collapseButton = new JButton("Collapse");
        JButton clearButton = new JButton("Clear");
        search.setToolTipText("Filter by keyword, path, status, ffuf input, headers, or file name");

        // Buttons call Actions methods. The actual work happens in Extension.
        importButton.addActionListener(event -> actions.chooseImportFile());
        watchButton.addActionListener(event -> actions.chooseWatchFolder());
        refreshButton.addActionListener(event -> actions.refreshSiteMap());
        expandButton.addActionListener(event -> expandAll());
        collapseButton.addActionListener(event -> collapseAll());
        clearButton.addActionListener(event -> actions.clearEntries());

        // Any text change in the search box schedules a debounced tree refresh.
        search.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                scheduleRefresh();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                scheduleRefresh();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                scheduleRefresh();
            }
        });

        // Rebuilding the method combo also fires ActionEvents, so updatingMethodFilter
        // tells this listener to ignore programmatic changes.
        method.addActionListener(event -> {
            if (!updatingMethodFilter) {
                scheduleRefresh();
            }
        });
        status.addActionListener(event -> scheduleRefresh());

        // Left side toolbar.
        filters.add(new JLabel("Search"));
        filters.add(search);
        filters.add(method);
        filters.add(status);

        // Right side toolbar.
        commands.add(watchFolder);
        commands.add(importButton);
        commands.add(watchButton);
        commands.add(refreshButton);
        commands.add(expandButton);
        commands.add(collapseButton);
        commands.add(clearButton);

        toolbar.add(filters);
        toolbar.add(commands);
        return toolbar;
    }

    private JComponent splitPane() {
        // The right side uses a normal BorderLayout:
        // - NORTH: selected URL summary + context/metadata tables.
        // - CENTER: Burp request/response editors.
        JPanel details = new JPanel(new BorderLayout(6, 6));
        JPanel summary = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        summary.add(selectedSummary);

        // top stacks all small inspector widgets above the message editors.
        // BoxLayout.Y_AXIS means every component is placed below the previous one.
        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));
        top.add(summary);

        // Context table is hidden until the selected URL has more than one observation.
        configureObservationTable();
        observationScroll.setVisible(false);
        top.add(observationScroll);

        // Metadata and parameter tables are reused for each selected observation.
        // Only their table models are replaced when selection changes.
        configureMetadataTable(metadataTable, metadataScroll, 112);
        configureMetadataTable(parameterTable, parameterScroll, 88);
        parameterDetails.setLayout(new BoxLayout(parameterDetails, BoxLayout.Y_AXIS));
        parameterDetails.setBorder(BorderFactory.createEmptyBorder(0, 8, 6, 8));
        parameterDetails.setVisible(false);
        metadataLabel.setVisible(false);
        metadataScroll.setVisible(false);
        parameterLabel.setVisible(false);
        parameterScroll.setVisible(false);
        parameterDetails.add(metadataLabel);
        parameterDetails.add(metadataScroll);
        parameterDetails.add(parameterLabel);
        parameterDetails.add(parameterScroll);
        top.add(parameterDetails);

        // Request and response editors show the currently selected observation.
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Request", requestEditor.uiComponent());
        tabs.addTab("Response", responseEditor.uiComponent());
        details.add(top, BorderLayout.NORTH);
        details.add(tabs, BorderLayout.CENTER);
        details.setOpaque(true);
        details.setBackground(uiColor("Panel.background", getBackground()));
        details.setBorder(BorderFactory.createMatteBorder(0, 1, 0, 0, uiColor("Separator.foreground", new Color(128, 128, 128))));

        treeScroll.setBorder(BorderFactory.createEmptyBorder());
        treeScroll.getViewport().setBackground(uiColor("Panel.background", getBackground()));

        // JSplitPane gives a standard draggable divider between tree and details.
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, treeScroll, details);
        split.setBorder(BorderFactory.createEmptyBorder());
        split.setResizeWeight(0.38);
        split.setDividerLocation(380);
        split.setContinuousLayout(true);
        split.setPreferredSize(new Dimension(980, 620));
        return split;
    }

    private void configureObservationTable() {
        // The observation table compares different auth contexts for the same URL.
        // It is a compact table, so grid lines are hidden, and rows are kept short.
        observationTable.setFillsViewportHeight(false);
        observationTable.setRowHeight(24);
        observationTable.setShowGrid(false);
        observationTable.setIntercellSpacing(new Dimension(0, 0));
        observationTable.setSelectionMode(javax.swing.ListSelectionModel.SINGLE_SELECTION);
        observationTable.getTableHeader().setReorderingAllowed(false);
        observationTable.setDefaultRenderer(Object.class, new ObservationCellRenderer());

        // Selecting a context row changes the active observation.
        // The request/response editors and metadata table are updated from that observation.
        observationTable.getSelectionModel().addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting() && !updatingObservationSelection) {
                int row = observationTable.getSelectedRow();
                if (row >= 0) {
                    TargetObservation observation = observationTableModel.observationAt(observationTable.convertRowIndexToModel(row));
                    showObservation(observation);
                    refreshTree();
                }
            }
        });
        observationScroll.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createEmptyBorder(0, 8, 6, 8),
                BorderFactory.createLineBorder(uiColor("Separator.foreground", new Color(128, 128, 128)))
        ));
        observationScroll.setPreferredSize(new Dimension(1, 104));
        observationScroll.setMaximumSize(new Dimension(Integer.MAX_VALUE, 104));
    }

    private void configureMetadataTable(JTable table, JScrollPane scroll, int height) {
        table.setFillsViewportHeight(false);
        table.setRowHeight(28);
        table.setShowGrid(false);
        table.setIntercellSpacing(new Dimension(0, 0));
        table.setSelectionMode(javax.swing.ListSelectionModel.SINGLE_SELECTION);
        table.getTableHeader().setReorderingAllowed(false);
        table.setDefaultRenderer(Object.class, new ObservationCellRenderer());
        table.getColumnModel().getColumn(0).setPreferredWidth(130);
        table.getColumnModel().getColumn(1).setPreferredWidth(520);
        scroll.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createEmptyBorder(0, 0, 6, 0),
                BorderFactory.createLineBorder(uiColor("Separator.foreground", new Color(128, 128, 128)))
        ));
        scroll.setPreferredSize(new Dimension(1, height));
        scroll.setMaximumSize(new Dimension(Integer.MAX_VALUE, height));
    }

    private static JLabel sectionLabel(String text) {
        // Section labels are regular labels above table blocks.
        JLabel label = new JLabel(text);
        label.setForeground(uiColor("Label.disabledForeground", Color.GRAY));
        label.setBorder(BorderFactory.createEmptyBorder(3, 8, 3, 8));
        label.setAlignmentX(Component.CENTER_ALIGNMENT);
        label.setMaximumSize(new Dimension(Integer.MAX_VALUE, label.getPreferredSize().height));
        return label;
    }

    void refreshTree() {
        // Remember where the user had scrolled before rebuilding the rows.
        // Without this, every search/filter refresh would jump back to the top.
        Point scrollPosition = treeScroll.getViewport().getViewPosition();

        // Ask the owner object for the current list after applying search/method/status filters.
        // OrangeTreePanel does not decide which entries match; it only displays the result.
        List<TargetEntry> visibleEntries = actions.filteredEntries();
        Collection<TreeNode> hosts = buildTree(visibleEntries);

        // The visual tree is regenerated from the filtered data. removeAll() clears old
        // row components, then addNode(...) creates fresh rows for the current state.
        treeRows.removeAll();
        if (hosts.isEmpty()) {
            treeRows.add(emptyState());
        } else {
            for (TreeNode host : hosts) {
                addNode(host, 0);
            }
        }
        treeRows.add(Box.createVerticalGlue());

        // revalidate() tells Swing that component sizes/layout may have changed.
        // repaint() tells Swing to draw the updated tree.
        treeRows.revalidate();
        treeScroll.getViewport().setViewPosition(clampedScrollPosition(scrollPosition));
        treeRows.repaint();

        rebuildMethodFilter(actions.availableMethods());
        setStatus(hosts.size() + " host(s), " + visibleEntries.size() + " visible request(s).");
    }

    private Point clampedScrollPosition(Point point) {
        // If the content became smaller after filtering, the old scroll position may be
        // outside the new valid range. Clamp it so Swing never receives impossible values.
        Dimension view = treeScroll.getViewport().getExtentSize();
        Dimension content = treeRows.getPreferredSize();
        int x = Math.max(0, Math.clamp(content.width - view.width, 0, point.x));
        int y = Math.max(0, Math.clamp(content.height - view.height, 0, point.y));
        return new Point(x, y);
    }

    private Collection<TreeNode> buildTree(List<TargetEntry> entries) {
        // Convert a flat list like:
        //   example.com / admin / users
        //   example.com / admin / roles
        // into nested TreeNode objects:
        //   example.com
        //     admin
        //       users
        //       roles
        //
        // LinkedHashMap keeps insertion order, so hosts appear in the same order as entries.
        Map<String, TreeNode> hosts = new LinkedHashMap<>();
        for (TargetEntry entry : entries) {

            TreeNode parent = hosts.computeIfAbsent(entry.hostLabel(), label -> new TreeNode(label, label, null));
            String currentId = entry.hostLabel();
            List<String> segments = entry.pathSegments();
            for (int i = 0; i < segments.size(); i++) {
                String segment = segments.get(i);

                // Build a stable id for this branch. It is used only for remembering
                // expanded/collapsed state; the label shown to the user is just segment.
                currentId = currentId + "/" + segment;
                TreeNode child = parent.children.get(segment);
                if (child == null) {
                    child = new TreeNode(segment, currentId, parent);
                    parent.children.put(segment, child);
                }
                parent = child;
            }
            parent.directEntries.add(entry);
        }
        return hosts.values();
    }

    private void addNode(TreeNode node, int depth) {
        // This method is recursive: it adds one row, then calls itself for child nodes
        // when the current node is open. depth controls indentation.
        boolean open = isOpen(node);
        NodeRow row = new NodeRow(node, depth, open);
        row.setAlignmentX(Component.LEFT_ALIGNMENT);
        treeRows.add(row);

        if (open) {
            for (TreeNode child : node.sortedChildren()) {
                addNode(child, depth + 1);
            }
        }
    }

    private JComponent emptyState() {
        JLabel label = new JLabel("No matching requests");
        label.setForeground(uiColor("Label.disabledForeground", Color.GRAY));
        label.setBorder(BorderFactory.createEmptyBorder(18, 12, 12, 12));
        label.setAlignmentX(Component.LEFT_ALIGNMENT);
        return label;
    }

    private boolean isOpen(TreeNode node) {
        // While searching, automatically open branches so matching nested paths are visible.
        if (!searchText().isBlank() && node.hasChildren()) {
            return true;
        }

        // Hosts behave slightly differently from other nodes:
        // hosts are open unless explicitly collapsed; deeper nodes are closed unless opened.
        if (node.parent == null) {
            return !collapsedHostIds.contains(node.id);
        }
        return openNodeIds.contains(node.id);
    }

    private void toggleNode(TreeNode node) {
        // Leaf rows have no children, so there is nothing to expand or collapse.
        if (!node.hasChildren()) {
            return;
        }
        if (node.parent == null) {
            if (collapsedHostIds.contains(node.id)) {
                collapsedHostIds.remove(node.id);
            } else {
                collapsedHostIds.add(node.id);
            }
            return;
        }
        if (openNodeIds.contains(node.id)) {
            openNodeIds.remove(node.id);
        } else {
            openNodeIds.add(node.id);
        }
    }

    private void expandAll() {
        // Fill openNodeIds with every possible branch id from the currently visible entries.
        // Hosts are removed from collapsedHostIds so they become visible too.
        collapsedHostIds.clear();
        for (TargetEntry entry : actions.filteredEntries()) {
            String currentId = entry.hostLabel();
            openNodeIds.add(currentId);
            for (String segment : entry.pathSegments()) {
                currentId = currentId + "/" + segment;
                openNodeIds.add(currentId);
            }
        }
        refreshTree();
    }

    private void collapseAll() {
        // Clear all expanded path nodes, then mark every currently visible host collapsed.
        openNodeIds.clear();
        collapsedHostIds.clear();
        for (TargetEntry entry : actions.filteredEntries()) {
            collapsedHostIds.add(entry.hostLabel());
        }
        refreshTree();
    }

    private void rebuildMethodFilter(Set<String> methods) {
        // Preserve the user's current selection while rebuilding from the latest observed methods.
        String selected = methodFilter();
        List<String> sorted = new ArrayList<>(methods);
        Collections.sort(sorted);

        // Suppress action events fired by removeAllItems/addItem so the rebuild does not trigger another refresh.
        updatingMethodFilter = true;
        method.removeAllItems();
        method.setToolTipText("Select method");
        for (String value : sorted) {
            method.addItem(value);
        }
        // Fall back to the placeholder when the previously selected method no longer exists.
        method.setSelectedItem(sorted.contains(selected) ? selected : "Select method");
        updatingMethodFilter = false;
    }

    private void showDetails(TargetEntry entry) {
        // A TargetEntry represents one URL/path in the tree. Selecting it updates every
        // detail widget on the right side of the split pane.
        selectedEntry = entry;
        selectedSummary.setText(entry.method + " " + entry.url);

        // The observation table may contain multiple rows for the same URL, for example
        // unauthenticated vs authenticated responses. Pick the first row by default.
        updatingObservationSelection = true;
        observationTableModel.setObservations(entry.observations());
        observationScroll.setVisible(entry.observationCount() > 1);
        if (entry.observationCount() > 0) {
            observationTable.setRowSelectionInterval(0, 0);
        }
        updatingObservationSelection = false;
        showObservation(entry.primaryObservation());
    }

    private void showObservation(TargetObservation observation) {
        // A TargetObservation contains the actual HTTP request/response pair and optional
        // ffuf metadata. This method is called when the user picks a context row.
        selectedObservation = observation;
        updateParameterDetails(observation);
        requestEditor.setRequest(observation.requestResponse.request());
        if (observation.requestResponse.response() != null) {
            responseEditor.setResponse(observation.requestResponse.response());
        } else {
            // Burp's editor expects a response object. Use an empty response when this
            // observation only has a request.
            responseEditor.setResponse(HttpResponse.httpResponse());
        }
    }

    void clearDetails() {
        // Reset the right pane to its empty state. This is used when nothing is selected
        // or when the underlying entries have been cleared.
        selectedEntry = null;
        selectedObservation = null;
        selectedSummary.setText("No request selected");
        observationTableModel.setObservations(List.of());
        observationScroll.setVisible(false);
        metadataTableModel.setRows(List.of());
        parameterTableModel.setRows(List.of());
        parameterDetails.setVisible(false);
        metadataLabel.setVisible(false);
        metadataScroll.setVisible(false);
        parameterLabel.setVisible(false);
        parameterScroll.setVisible(false);
        requestEditor.setRequest(HttpRequest.httpRequest());
        responseEditor.setResponse(HttpResponse.httpResponse());
    }

    private void updateParameterDetails(TargetObservation observation) {
        // Parameters come from Burp's parsed request object. Metadata comes from ffuf.
        // If neither exists, hide the whole parameter area so the UI stays compact.
        List<ParsedHttpParameter> parameters = parameters(observation);
        if (!observation.hasFfufMetadata() && parameters.isEmpty()) {
            parameterDetails.setVisible(false);
            metadataLabel.setVisible(false);
            metadataScroll.setVisible(false);
            parameterLabel.setVisible(false);
            parameterScroll.setVisible(false);
            return;
        }

        metadataTableModel.setRows(metadataRows(observation));
        boolean hasMetadata = metadataTableModel.getRowCount() > 0;
        metadataLabel.setVisible(hasMetadata);
        metadataScroll.setVisible(hasMetadata);
        List<MetadataRow> parameterRows = new ArrayList<>();
        if (!parameters.isEmpty()) {
            for (ParsedHttpParameter parameter : parameters) {
                // Store each parameter as a simple label/value row for the two-column table.
                parameterRows.add(new MetadataRow(parameter.type().toString(), parameter.name() + " = " + parameter.value()));
            }
        }
        parameterTableModel.setRows(parameterRows);
        parameterLabel.setVisible(!parameterRows.isEmpty());
        parameterScroll.setVisible(!parameterRows.isEmpty());
        parameterDetails.setVisible(hasMetadata || !parameterRows.isEmpty());
        parameterDetails.revalidate();
        parameterDetails.repaint();
    }

    private List<MetadataRow> metadataRows(TargetObservation observation) {
        // Only non-empty values are displayed. addMetadataRow(...) below filters out
        // missing fields, which avoids rows with blank values.
        List<MetadataRow> rows = new ArrayList<>();
        addMetadataRow(rows, "Status", observation.statusText());
        addMetadataRow(rows, "Length", numberText(observation.length));
        addMetadataRow(rows, "Words", numberText(observation.words));
        addMetadataRow(rows, "Lines", numberText(observation.lines));
        addMetadataRow(rows, "Content-Type", observation.contentType);
        addMetadataRow(rows, "Redirect", observation.redirectLocation);
        addMetadataRow(rows, "Headers", observation.headersText);
        addMetadataRow(rows, "Input", observation.inputText);
        addMetadataRow(rows, "Source file", observation.sourceFile);
        addMetadataRow(rows, "Command", observation.commandLine);
        return rows;
    }

    private void addMetadataRow(List<MetadataRow> rows, String label, String value) {
        if (value != null && !value.isBlank()) {
            String[] lines = value.split("\\R");
            for (int index = 0; index < lines.length; index++) {
                if (!lines[index].isBlank()) {
                    rows.add(new MetadataRow(index == 0 ? label : "", lines[index]));
                }
            }
        }
    }

    private void scheduleRefresh() {
        // restart() starts the timer over. If the user keeps typing, the timer keeps
        // restarting and refreshTree() only runs after the user pauses briefly.
        refreshTimer.restart();
    }

    String searchText() {
        return search.getText();
    }

    String methodFilter() {
        Object selected = method.getSelectedItem();
        return selected == null ? "All methods" : selected.toString();
    }

    String statusFilter() {
        return (String) status.getSelectedItem();
    }

    void setStatus(String text) {
        statusLine.setText(text);
    }

    void setWatchFolder(Path folder) {
        watchFolder.setText("Watching: " + folder);
    }

    private JPopupMenu contextMenu(TargetEntry entry) {
        // Right-click menu for a tree row that represents an actual request.
        JPopupMenu menu = new JPopupMenu();
        JMenuItem copyUrl = new JMenuItem("Copy URL");
        JMenuItem copyPath = new JMenuItem("Copy path");
        JMenuItem sendRepeater = new JMenuItem("Send to Repeater");
        JMenuItem sendIntruder = new JMenuItem("Send to Intruder");

        copyUrl.addActionListener(event -> actions.copy(entry.url));
        copyPath.addActionListener(event -> actions.copy(entry.pathLabel()));
        sendRepeater.addActionListener(event -> actions.sendToRepeater(activeObservation(entry)));
        sendIntruder.addActionListener(event -> actions.sendToIntruder(activeObservation(entry)));

        menu.add(copyUrl);
        menu.add(copyPath);
        menu.addSeparator();
        menu.add(sendRepeater);
        menu.add(sendIntruder);
        return menu;
    }

    private TargetObservation activeObservation(TargetEntry entry) {
        // If the row being acted on is currently selected, use the context row selected
        // in the observation table. Otherwise, use that entry's primary/default observation.
        if (entry == selectedEntry && selectedObservation != null) {
            return selectedObservation;
        }
        return entry.primaryObservation();
    }

    private static Color uiColor(String key, Color fallback) {
        // UIManager reads colors from the current Swing theme.
        // A fallback prevents null values if the theme did not define the key.
        Color color = UIManager.getColor(key);
        return color == null ? fallback : color;
    }

    private static Color mix(Color a, Color b, float bWeight) {
        // Blend two colors. bWeight controls how much of color b is mixed in.
        // For example, bWeight 0.25 means 75% of a and 25% of b.
        float aWeight = 1.0f - bWeight;
        return new Color(
                Math.clamp(Math.round(a.getRed() * aWeight + b.getRed() * bWeight), 0, 255),
                Math.clamp(Math.round(a.getGreen() * aWeight + b.getGreen() * bWeight), 0, 255),
                Math.clamp(Math.round(a.getBlue() * aWeight + b.getBlue() * bWeight), 0, 255)
        );
    }

    private final class NodeRow extends JPanel {
        private static final int ROW_HEIGHT = 26;

        // Each NodeRow is one visible line in the left tree. It knows which TreeNode it
        // represents, whether the branch is open, whether it is selected, and whether
        // the mouse is hovering over it.
        private final TreeNode node;
        private final boolean open;
        private final boolean selected;
        private boolean hover;

        NodeRow(TreeNode node, int depth, boolean open) {
            super(new BorderLayout(8, 0));
            this.node = node;
            this.open = open;

            // A row is selected when its TreeNode directly contains the selected entry.
            // Folder-only parent rows are not marked selected for child selections.
            this.selected = selectedEntry != null && node.directEntries.contains(selectedEntry);
            setOpaque(false);

            // The left border creates indentation. Larger depth means a deeper path segment.
            setBorder(BorderFactory.createEmptyBorder(2, depth * 14 + 6, 2, 8));
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setMaximumSize(new Dimension(Integer.MAX_VALUE, ROW_HEIGHT));
            setPreferredSize(new Dimension(1, ROW_HEIGHT));
            setToolTipText(node.tooltip());

            JPanel content = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 1));
            content.setOpaque(false);
            content.add(chevronLabel());
            content.add(kindLabel());
            content.add(nameLabel());
            add(content, BorderLayout.CENTER);
            add(metaLabel(), BorderLayout.EAST);

            addMouseListener(new MouseAdapter() {
                @Override
                public void mouseEntered(MouseEvent event) {
                    // Store hover state and repaint so paintComponent can draw the hover background.
                    hover = true;
                    repaint();
                }

                @Override
                public void mouseExited(MouseEvent event) {
                    hover = false;
                    repaint();
                }

                @Override
                public void mousePressed(MouseEvent event) {
                    // Some platforms trigger popup menus on mouse press.
                    if (event.isPopupTrigger()) {
                        showPopup(event);
                    }
                }

                @Override
                public void mouseReleased(MouseEvent event) {
                    // Other platforms trigger popup menus on mouse release, so both
                    // mousePressed and mouseReleased check isPopupTrigger().
                    if (event.isPopupTrigger()) {
                        showPopup(event);
                        return;
                    }

                    // Normal click: select this row's request if it has one, then toggle
                    // the branch open/closed and rebuild the tree.
                    TargetEntry entry = node.primaryEntry();
                    if (entry != null) {
                        showDetails(entry);
                    } else {
                        clearDetails();
                    }
                    toggleNode(node);
                    refreshTree();
                }
            });
        }

        private JLabel chevronLabel() {
            // Chevron shows whether a branch can be expanded and whether it is open.
            JLabel label = new JLabel(node.hasChildren() ? (open ? "▾" : "▸") : "");
            label.setPreferredSize(new Dimension(10, 18));
            label.setForeground(rowSecondaryForeground());
            return label;
        }

        private JLabel kindLabel() {
            // Use icons provided by the active Swing theme so the UI matches Burp.
            Icon icon = node.hasChildren()
                    ? uiIcon(open ? "Tree.openIcon" : "Tree.closedIcon")
                    : uiIcon("Tree.leafIcon");
            JLabel label = new JLabel(icon);
            label.setPreferredSize(new Dimension(16, 18));
            return label;
        }

        private JLabel nameLabel() {
            // Hosts are bold because they are the top-level grouping.
            String text = node.label;
            JLabel label = new JLabel(text);
            label.setFont(label.getFont().deriveFont(node.parent == null ? Font.BOLD : Font.PLAIN));
            label.setForeground(rowForeground());
            return label;
        }

        private JComponent metaLabel() {
            // The right side of the row shows either:
            // - a child count for folder-only branches, or
            // - method/status/context count for actual request rows.
            TargetEntry entry = node.primaryEntry();
            if (entry == null) {
                String text = node.entryCount() == 0 ? "" : node.entryCount() + " paths";
                JLabel label = new JLabel(text);
                label.setFont(label.getFont().deriveFont(Math.max(11.0f, label.getFont().getSize2D() - 1.0f)));
                label.setForeground(rowSecondaryForeground());
                label.setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 0));
                label.setToolTipText("Discovered paths under this branch");
                return label;
            }
            JPanel meta = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
            meta.setOpaque(false);
            JLabel methodLabel = new JLabel(entry.method);
            methodLabel.setFont(methodLabel.getFont().deriveFont(Math.max(11.0f, methodLabel.getFont().getSize2D() - 1.0f)));
            methodLabel.setForeground(rowSecondaryForeground());
            meta.add(methodLabel);
            meta.add(statusBadge(entry.status(), selected));
            if (entry.observationCount() > 1) {
                JLabel count = new JLabel(entry.observationCount() + " contexts");
                count.setFont(count.getFont().deriveFont(Math.max(11.0f, count.getFont().getSize2D() - 1.0f)));
                count.setForeground(rowSecondaryForeground());
                count.setToolTipText("Different observations/auth contexts for this path");
                meta.add(count);
            }
            return meta;
        }

        private Color rowForeground() {
            // Selected rows use standard list-selection colors from the theme.
            return selected ? uiColor("List.selectionForeground", Color.WHITE) : uiColor("Label.foreground", Color.DARK_GRAY);
        }

        private Color rowSecondaryForeground() {
            // Secondary text is blended toward the background so it appears less prominent
            // than the main row label while still staying readable.
            Color base = rowForeground();
            Color background = selected ? uiColor("List.selectionBackground", new Color(60, 110, 180))
                    : uiColor("Panel.background", getBackground());
            return mix(base, background, 0.35f);
        }

        private void showPopup(MouseEvent event) {
            // Only rows with an actual request get a context menu.
            TargetEntry entry = node.primaryEntry();
            if (entry != null) {
                contextMenu(entry).show(this, event.getX(), event.getY());
            }
        }

        @Override
        protected void paintComponent(Graphics graphics) {
            // Custom painting draws the selected/hover background behind the normal labels.
            // Graphics2D gives access to anti-aliased rounded rectangles.
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);

            Color background = uiColor("Panel.background", getBackground());
            Color selection = uiColor("List.selectionBackground", new Color(60, 110, 180));
            Color hoverColor = mix(background, uiColor("Label.foreground", Color.GRAY), 0.055f);
            if (selected) {
                g.setColor(selection);
                g.fillRoundRect(1, 1, getWidth() - 2, getHeight() - 2, 6, 6);
            } else if (hover) {
                g.setColor(hoverColor);
                g.fillRoundRect(1, 1, getWidth() - 2, getHeight() - 2, 6, 6);
            }
            g.dispose();

            // Let JPanel paint its child components after the background shape is drawn.
            super.paintComponent(graphics);
        }
    }

    private static Icon uiIcon(String key) {
        // Ask Swing for a standard icon. If that icon is unavailable, use a generic file icon.
        Icon icon = UIManager.getIcon(key);
        return icon == null ? UIManager.getIcon("FileView.fileIcon") : icon;
    }

    private static JLabel statusBadge(short status, boolean selected) {
        // A status badge is just a JLabel with background, foreground, and border colors.
        JLabel label = new JLabel(status < 0 ? "no response" : Short.toString(status));
        StatusPalette palette = statusPalette(status, selected);
        label.setOpaque(true);
        label.setBackground(palette.background);
        label.setForeground(palette.foreground);
        label.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(palette.border),
                BorderFactory.createEmptyBorder(1, 6, 1, 6)
        ));
        label.setFont(label.getFont().deriveFont(Font.BOLD, Math.max(10.5f, label.getFont().getSize2D() - 1.0f)));
        return label;
    }

    // Choose badge colors based on HTTP status class.
    private static StatusPalette statusPalette(short status, boolean selected) {
        if (selected) {
            Color selection = uiColor("List.selectionBackground", new Color(60, 110, 180));
            Color foreground = uiColor("List.selectionForeground", Color.WHITE);
            Color border = mix(selection, foreground, 0.35f);
            return new StatusPalette(mix(selection, foreground, 0.18f), foreground, border);
        }
        if (status >= 500) {
            return new StatusPalette(new Color(254, 226, 226), new Color(153, 27, 27), new Color(248, 180, 180));
        }
        if (status >= 400) {
            return new StatusPalette(new Color(243, 244, 246), new Color(55, 65, 81), new Color(209, 213, 219));
        }
        if (status >= 300) {
            return new StatusPalette(new Color(219, 234, 254), new Color(30, 64, 175), new Color(147, 197, 253));
        }
        if (status >= 200) {
            return new StatusPalette(new Color(220, 252, 231), new Color(22, 101, 52), new Color(134, 239, 172));
        }
        return new StatusPalette(new Color(241, 245, 249), new Color(71, 85, 105), new Color(203, 213, 225));
    }

    private static List<ParsedHttpParameter> parameters(TargetObservation observation) {
        // Burp parses query/body/cookie parameters for us. If parsing fails for any
        // unusual request, return an empty list so the UI can continue working.
        try {
            return observation.requestResponse.request().parameters();
        } catch (RuntimeException e) {
            return List.of();
        }
    }

    private static String numberText(long value) {
        // Negative values are used by the model to mean "unknown / not available".
        return value < 0 ? "" : Long.toString(value);
    }

    // Records are compact immutable data holders. Java automatically creates
    // constructor/accessor methods for background(), foreground(), and border().
    private record StatusPalette(Color background, Color foreground, Color border) {
    }

    // One row in the metadata tables.
    private record MetadataRow(String label, String value) {
    }

    private static final class ObservationTableModel extends AbstractTableModel {
        private static final String[] COLUMNS = {"Context", "Status", "Length", "Words", "Lines", "Content-Type", "Source"};
        private final List<TargetObservation> observations = new ArrayList<>();

        void setObservations(List<TargetObservation> values) {
            // Replace the table's data and notify JTable that every visible cell may
            // need to be redrawn.
            observations.clear();
            observations.addAll(values);
            fireTableDataChanged();
        }

        TargetObservation observationAt(int row) {
            // JTable row indexes can be converted before calling this method. This model
            // stores the actual TargetObservation objects for each table row.
            return observations.get(row);
        }

        @Override
        public int getRowCount() {
            return observations.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            // Swing calls this for each cell it needs to paint.
            // The switch expression maps column number to the value displayed there.
            TargetObservation observation = observations.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> contextLabel(observation);
                case 1 -> observation.statusText();
                case 2 -> numberText(observation.length);
                case 3 -> numberText(observation.words);
                case 4 -> numberText(observation.lines);
                case 5 -> observation.contentType;
                case 6 -> observation.sourceFile;
                default -> "";
            };
        }

        private static String contextLabel(TargetObservation observation) {
            // Use auth-related headers as a short label for the observation context.
            // If no headers were recorded, the request is treated as unauthenticated.
            if (!observation.headersText.isBlank()) {
                String[] lines = observation.headersText.split("\\R");
                if (lines.length == 1) {
                    return compactHeader(lines[0]);
                }
                return lines.length + " headers";
            }
            return "No auth";
        }

        private static String compactHeader(String value) {
            // Convert long headers into short human-readable labels.
            // Example: "Cookie: session=abc" becomes "Cookie: session".
            String lower = value.toLowerCase(Locale.ROOT);
            if (lower.startsWith("cookie:")) {
                String cookie = value.substring(value.indexOf(':') + 1).trim();
                int equals = cookie.indexOf('=');
                return equals > 0 ? "Cookie: " + cookie.substring(0, equals).trim() : "Cookie";
            }
            if (lower.startsWith("authorization:")) {
                String auth = value.substring(value.indexOf(':') + 1).trim();
                int space = auth.indexOf(' ');
                return space > 0 ? "Authorization: " + auth.substring(0, space).trim() : "Authorization";
            }
            int colon = value.indexOf(':');
            return colon > 0 ? value.substring(0, colon).trim() : value;
        }
    }

    private static final class MetadataTableModel extends AbstractTableModel {
        private final List<MetadataRow> rows = new ArrayList<>();

        void setRows(List<MetadataRow> values) {
            // Replace the table rows and notify JTable to redraw.
            rows.clear();
            rows.addAll(values);
            fireTableDataChanged();
        }

        @Override
        public int getRowCount() {
            // One table row per MetadataRow object.
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            // The metadata table always has two columns: field name and field value.
            return 2;
        }

        @Override
        public String getColumnName(int column) {
            // Header text for the two metadata columns.
            return column == 0 ? "Field" : "Value";
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            // Return the label for column 0 and the value for column 1.
            MetadataRow row = rows.get(rowIndex);
            return columnIndex == 0 ? row.label : row.value;
        }
    }

    private static final class ObservationCellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected, boolean focus,
                                                       int row, int column) {
            // A renderer is reused by Swing to paint many cells. Do not store per-cell
            // state here; configure the label for the current cell and return it.
            JLabel label = (JLabel) super.getTableCellRendererComponent(table, value, selected, focus, row, column);
            label.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
            if (!selected) {
                // Alternate row background colors make dense tables easier to scan.
                label.setBackground(row % 2 == 0 ? uiColor("Table.background", Color.WHITE)
                        : mix(uiColor("Table.background", Color.WHITE), uiColor("Label.foreground", Color.GRAY), 0.035f));
                label.setForeground(uiColor("Table.foreground", Color.DARK_GRAY));
            }
            if (column == 1) {
                // Status column is emphasized.
                label.setHorizontalAlignment(JLabel.LEFT);
                label.setFont(label.getFont().deriveFont(Font.BOLD));
            } else if (column >= 2 && column <= 4) {
                // Numeric columns align right so digits line up vertically.
                label.setHorizontalAlignment(JLabel.RIGHT);
            } else {
                label.setHorizontalAlignment(JLabel.LEFT);
            }
            return label;
        }
    }

    private static final class TreeNode {
        // TreeNode is the in-memory structure behind the left-side tree.
        // It is separate from NodeRow: TreeNode is data, NodeRow is UI.
        final String label;
        final String id;
        final TreeNode parent;
        final Map<String, TreeNode> children = new LinkedHashMap<>();
        final List<TargetEntry> directEntries = new ArrayList<>();

        TreeNode(String label, String id, TreeNode parent) {
            this.label = label;
            this.id = id;
            this.parent = parent;
        }

        boolean hasChildren() {
            return !children.isEmpty();
        }

        TargetEntry primaryEntry() {
            // A node can represent a folder-like branch with no direct request, or an
            // actual request path with one or more TargetEntry objects.
            if (directEntries.isEmpty()) {
                return null;
            }
            return directEntries.getFirst();
        }

        int entryCount() {
            // Count direct entries plus entries under all child nodes.
            int count = directEntries.size();
            for (TreeNode child : children.values()) {
                count += child.entryCount();
            }
            return count;
        }

        List<TreeNode> sortedChildren() {
            // Return a new sorted list instead of changing the map itself.
            List<TreeNode> nodes = new ArrayList<>(children.values());
            nodes.sort((left, right) -> left.label.toLowerCase(Locale.ROOT).compareTo(right.label.toLowerCase(Locale.ROOT)));
            return nodes;
        }

        String tooltip() {
            // Folder rows show their label. Request rows show the full URL.
            TargetEntry entry = primaryEntry();
            return entry == null ? label : entry.url;
        }
    }
}
