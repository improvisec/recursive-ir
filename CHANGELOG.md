# Changelog

## 2026-12-21

### v0.10.8

Parser execution:

- Allow bundle and walk parsers to process the same stored evidence,
  e.g., "winevt" folder can be parsed by both hayabusa as a directory
  and evtx parser as individual log files when both parser config
  entries are enabled.
- Continue discovering individual files inside bundles when the bundle
  output is already current or the bundle parser is disabled.
- Respect enabled and routing-mode settings even when they appear after
  patterns in the parser configuration.
- Improve large scans by reusing routing hints instead of loading them
  separately for every file.
- Skip internal staging directories and avoid following symbolic links
  during raw artefact scans.

Artefact manifests:

- Improve routing performance for large evidence collections by appending
  new records instead of rewriting the entire manifest for every file.
- Preserve existing hashes and original ingestion and first-seen
  timestamps when updating last-seen metadata.
- Improve concurrent-writer locking, filename handling, JSON escaping,
  and handling of manifest write failures.

## 2026-12-19

### v0.10.7

Archive ingestion:
- Expand supported archives encountered during uploaded-folder walks and
  route their extracted contents while preserving folder and nested paths.
- Reuse guarded extraction and prevent failed or deferred archives from
  falling through to ordinary file moves.
- Record nested archive origins in inbox staging for restart recovery,
  protect parent folders while jobs are pending, and handle publication
  collisions without overwriting evidence.
- Preserve existing bundle routing, original archive retention, and
  recovery support for earlier staging formats.
- Prevent repeated expansion of deliberately retained inner archives.
- Keep folder-routing dry runs read-only and report extracted, deferred,
  failed, and moved items accurately in watcher statistics.
- Include the nested archive member name in extraction failure messages.

ZIP64 compatibility:
- Support validated single-volume ZIP64 archives whose locator reports
  zero total disks by normalizing only the reader's in-memory view.
- Preserve source ZIP bytes, CRC validation, metadata consistency checks,
  and existing extraction capacity and path protections.

Detector Field Mapping:
- Continue readiness assessment when a source-specific template is
  missing, reporting skipped sources and explicit partial results.
- Treat a matching missing detector index or alias as absent mapping
  state during readiness assessment.
- Preserve strict handling of authentication, unrelated HTTP, transport,
  malformed-response, permission, and shared-template failures.
- Handle empty source inventories and clean up partial readiness results.

Server evidence browser:
- Render the browser dialog through a portal with a scrollable body and
  a persistent Use this folder action.
- Clear stale listings during navigation and pagination, and disable
  folder selection while loading, on error, or at the evidence root.

## 2026-12-18

### v0.10.6

- Publish extracted archive folders into the inbox for normal parser routing.
- Use libarchive and zlib for monitored native archive extraction.
- Check available filesystem space during upload, extraction and assembly.
- Improve temporary-file cleanup, resumable uploads and storage-error handling.
- Authenticate upload requests and enforce ownership before capacity checks
  and multipart body processing.
- Add UI capacity checks and stop automatic retries on insufficient space.
- Include archive dependencies in both installation scripts and the build.
- Removed default columns for default data-views so exported events are cleaner.

## 2026-12-17

### v0.10.5

- Added Detector service in the Ingestion Health panel
- Added server-side evidence browsing and parsing for files and folders under `/mnt/recursive-ir`, allowing mounted evidence to be processed in place without uploading, copying, or moving the source files.
- Added an **On server** option to the existing file and folder selection interface, with automatic parser selection.
- Added support for reparsing registered server-side evidence paths, while ordinary reload continues to use the previously generated JSONL output.
- Added persistent server-side parsing requests, status reporting, cancellation, retry, and recovery handling.
- Improved the host artefacts list to show registered server paths independently of the **On server** selection, consolidate repeated parse attempts, and display source metadata with a separate **Parsed** timestamp.
- Updated folder uploads to preserve the top-level folder and publish it to the inbox only after the complete folder has been assembled.
- Added support for uploading multiple folders and loose files together, with improved upload-session isolation, retry handling, and recovery after interrupted finalization responses.
- Added an IIS parser and JSONL conversion helper for W3C access logs and HTTP.sys HTTPERR logs, including support for changing field headers, Unicode whitespace, and preservation of malformed records.
- Updated the bundled Hayabusa parser configuration for the Hayabusa 4 command-line syntax and JSONL output.
- Fixed case creation failures caused by retained case directories by requesting another case ID without overwriting existing case data.
- Changed OpenSearch index-listing, count, and delete-by-query requests to HTTP/1.1 and added stricter response validation for reload and reparse operations.
- Improved server-side reparse handling so requests remain on hold when OpenSearch counting or deletion fails.
- Fixed `dfir osd patterns-push --include-private` on fresh installations where the account database has not yet been initialized.
- Fixed ingestion settings not being applied correctly from the environment configuration file.
- Improved organization ID validation and handling of overlong paths and command strings.
- Added automatic creation of `/mnt/recursive-ir` during installation while preserving existing directory permissions and mounted evidence.
- Configured the Logstash OpenSearch output-plugin installation command to use a 4 GiB JVM heap.

## 2026-08-10

### v0.10.4

- Added Detector Field Mapping panel in the homepage to automatically match detector log types to existing source types and provide field matching statistics.
- Detector configuration page enables mapping of fields between Detector log types and the fields found in the indexed data.
- Security Analytics Detector findings are now viewable under security-analytics-findings-* data view in Discover app.
- Rules triggered and source event are also linked in each findings event with clickable links to view both Sigma rule and the converted OpenSearch query side by side.

## 2026-07-09

### v0.10.3

- Added System Health panel in the homepage to monitor ram and disk utilization.

### v0.10.2

- Added source type-scoped case artefacts reload for faster re-ingestion.

## 2026-07-08

### v0.10.1

- Improved quick steps status cards in the homepage by adding ready/not ready state.
- Added Ingestion Health panel in the homepage to indicate ingestion issues and interface to resolve them.
- Added ingestion services status and start/stop controls within the Ingestion Heatlh panel.
- Configured default 4gb heap to OpenSearch jvm.options to resolve crashes.
- Fixed authentication failing issues when OSD randomly returns 401.

## 2026-07-02

### v0.9.47

- Improved ingestion error pipeline's error field extraction logic.
- Updated ingestion-error index template.

### v0.9.46

- Added default jvm.options file with 4gb default heap size for logstash 

## 2026-07-02

### v0.9.45

- Fixed index not found error when loading SettingsPage on fresh install.

## 2026-07-02

### v0.9.41 - v0.9.44

- Added `update.sh` for upgrading an existing Recursive-IR installation without performing a full reinstall.

### v0.9.40 

- Added version tracking. The web interface now displays the installed version next to Recursive-IR banner.

## 2026-07-01

### v0.9.39

- Fixed missing flags enrichment badges next to each item in the search result panel.
- Added lock/unlock button to pin pivot tree panel.

### v0.9.38

- Fixed bulk enrichment issue due to malformed json object.
- Improved search result panel by making columns resizable.

### v0.9.37

- Fixed pivot tree node creation bug when clicking prev/next buttons in the search panel.

## 2026-06-30

### v0.9.35, v0.9.36

- Fixed search result freezing when the clicking the first item. 

### v0.9.34

- Fixed collections panel auto-closing after clicking apply button.

## 2026-06-29

### v0.9.33

- Fixed layout of search panel and added drag handle to make statistics panel resizable.

### v0.9.32

- Fixed improper rootca certificate permission.



