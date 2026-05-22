# Orange Tree
Extension for reviewing `ffuf` scan results alongside Burp Site map traffic.
It imports `ffuf` JSON output, groups discovered URLs by host and path, and shows
scan metadata beside Burp-native request and response viewers.

**Orange Tree** can also load in-scope Burp Site map items on demand. When the same
method and URL appears in multiple places, you can compare those
observations, including different authorization contexts, and send the selected
request to Repeater or Intruder.

When several `ffuf` JSON files contain the same method and URL, **Orange Tree**
automatically groups those findings under one target. This helps compare repeated
scans, different wordlists, or authenticated and unauthenticated runs without
manually merging result files.

This can be especially useful in Burp Suite Community Edition, where Burp project
sessions are not persisted between restarts. Orange Tree can preserve imported
`ffuf` findings through Burp's extension storage, giving you a lightweight way to
return to external scan results later.

## Features

- Import `ffuf` JSON result files.
- Watch a folder for new or modified `ffuf` JSON files for automatic site map tree update.
- Group imported targets by host and path.
- Automatically merge matching targets across multiple `ffuf` JSON files.
- Search by URL, method, status, `ffuf` input, headers, content type, redirect, or source file.
- Filter by HTTP method and status code.
- Compare multiple observations for the same method and URL.
- View the selected request and response in Burp-native request editors.
- Copy URLs or paths from the tree.
- Send selected requests to Burp Repeater or Intruder.

## Requirements

- Burp Suite Community or Pro.
- JDK 21 to build from source.

## Build & Install

Build the extension JAR from the project root:

```bash
./gradlew jar
```

On Windows:

```bat
gradlew jar
```

The JAR is written to:

```text
build/libs/orangetree.jar
```

Or use already built from Release files.

### Install In Burp

1. Open Burp Suite.
2. Go to **Extensions > Installed**.
3. Click **Add**.
4. Choose **Java** as the extension type.
5. Select `orangetree.jar`.
6. Click **Next** and confirm that the extension loads without errors.

After loading, **Orange Tree** tab will appear.
![orange_tree_tab.png](assets/orange_tree_tab.png)

## Orange Tree UI Description

The toolbar has these controls:

- **Search**: filters visible requests by text.
- **Method dropdown**: filters by observed HTTP method.
- **Status dropdown**: filters by status class, such as `2xx` or `4xx`.
- **Import ffuf JSON**: imports one ffuf result file.
- **Watch ffuf folder**: watches a folder for ffuf JSON files.
- **Refresh Burp**: imports in-scope Burp Site map items for the current session.
- **Expand** and **Collapse**: opens or closes the target tree.
- **Clear**: clears Orange Tree entries and persisted ffuf data.

The left side shows a host/path tree. Select a row to view details on the right.
If the same method and URL has multiple observations, the context table lets you
switch between them.

Right-click a request row to:

- Copy the full URL.
- Copy the path and query.
- Send the active observation to Repeater.
- Send the active observation to Intruder.

## Workflow

Run ffuf with JSON output. For example:

```bash
ffuf -u https://example.com/FUZZ -w words.txt -of json -o ffuf-results.json
```

Open Burp, then use one of the import options in the **Orange Tree** tab:

- **Import ffuf JSON**: choose one ffuf JSON file.
- **Watch ffuf folder**: choose a folder. Existing `.json` files are imported, and new or modified `.json` files are imported when they become stable on disk.

For each `ffuf` result, **Orange Tree** stores metadata such as status, length, words,
lines, content type, redirect location, input values, source file, headers, and
command line.
![orange_tree_example.png](assets/orange_tree_example.png)

### Burp Site Map Workflow

**Orange Tree** does not automatically load the full Burp Site map when the extension
starts. This avoids unexpected work in large Burp projects.

To load Burp traffic into **Orange Tree**:

1. Configure Burp's target scope.
2. Click **Refresh Burp** in the Orange Tree toolbar.

Only in-scope Site map items are imported.

### Persistence

**Orange Tree** persists `ffuf` observations using Burp's extension persistence storage.
Persisted data includes `ffuf` metadata and the recreated Burp request object.

Please note that Burp Site map observations loaded with **Refresh Burp** are session-only and are
not persisted by **Orange Tree** at this moment.

The watched `ffuf` folder path is persisted and restored on the next extension load.


