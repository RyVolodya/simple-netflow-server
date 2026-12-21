## v0.9.2

- Firewall: added separate chart lines for each event type, including Flow created, Flow deleted, Denied, Alert, Flow updated, Forwarded, Dropped, Consumed and Unknown event.
- Added legend toggles, an Events selector with Select all / Deselect all, and persistent per-browser series visibility.
- Preserved the All events line; the combined Denied / dropped line remains selectable and is hidden by default.
- All event counts use the same filtered time buckets; no database schema changes.

## v0.9.1

- Firewall: Events over time spans the exact selected Period, with zero-filled missing intervals and a precise final boundary.
- Added 6-hour and 12-hour Firewall periods, custom date-boundary support, and Traffic-style chart resolution.
- Short windows use 5-minute intervals; longer windows use Statistics resolution, with a bounded point count for unusually long custom ranges.
- No database schema changes.

## v0.9.0

- NetFlow v9 and IPFIX SNAT/DNAT endpoint resolution, with original and translated IPv4/IPv6 addresses and ports retained separately.
- Added NAT address resolution in Settings, reversible for newly collected traffic, including historical statistics and Dashboard rankings.
- Added Firewall page with explicit firewall and forwarding events, filters, counters, chart, CSV export and printing.
- Improved Firewall layout: padded statistics and chart, line-style chart legend, and compact rows-per-page selector above the event table.
- Independent Firewall retention (30 days by default).
- Additive PostgreSQL migration and GoFlow2 custom mapping with Cisco NSEL aliases; no database reset required.
- Unit tests and Docker-based wire decoding / migration integration workflow.

## v0.8.46

- Independent local and global reverse DNS settings; local PTR enabled by default.
- Resolve RFC 1918 IPv4 and IPv6 ULA using the configured backend DNS resolver.
- Preserve manual names and existing global DNS setting. No database reset required.

## v0.8.45

- Dashboard: fixed 5-minute Total Traffic chart buckets.
- Traffic: 5-minute chart buckets for periods up to and including 24 hours; longer periods follow Statistics resolution, including custom ranges. Stored protocol statistics retain their original resolution.

## v0.8.44

- Dashboard: Total Traffic chart uses the configured Statistics resolution (5, 10, 20, 30 or 60 minutes), including zero-filled buckets and a dynamic interval description. Existing minute aggregates and retention are unchanged.

## v0.8.43

- Renamed the Analysis tab to Traffic, including navigation, page title and filter labels. Existing API and traffic analysis behavior are unchanged.

## v0.8.42

- Optional dual-stack Docker bridge and automatic IPv6 detection via deploy.sh; preserves named data volumes during network migration.

## v0.8.41

- Backend DNS: optional IPv4 and IPv6 primary/secondary upstreams, validation, legacy fallback, Docker service discovery and separate Informational fields.

## v0.8.40

- Analysis: extend the first measured traffic interval to the exact chart start for all modes, without changing API buckets or traffic totals. The start tooltip identifies the first interval.

## v0.8.39

- Analysis: Custom period supports independent optional From and To boundaries, all retained history before To, and a 24-hour default when both are empty.

## v0.8.38

- Analysis: exact preset ranges ending at the last completed five-minute boundary, adaptive chart buckets labeled by their end time, and ordered period presets with Custom period.

## v0.8.37

- Export and Print: format Traffic in human-readable units in Flows and Conversation.

## v0.8.36

- Added Excel export and table printing for Flows and Conversation using the last loaded filters.

## v0.8.35

- Analysis: compact time axis for periods up to 24 hours, retaining date at day transitions and full timestamps in tooltips.

## v0.8.34

- Analysis: rename Series filter to Select and enable checkbox multi-selection for devices. Total Traffic reflects selected devices.

## v0.8.33

- Analysis: add responsive chart and panel spacing, solid traffic lines, thick line legend markers, and consistent Clear / Apply filters actions.

## v0.8.32

- Analysis: use 10-minute minimum protocol chart buckets and responsive checkbox series picker.
- Support explicit empty series selection.

## v0.8.31

- Added Analysis with device, protocol and interface traffic series, custom date ranges and per-series totals.
- Reuses existing historical statistics without schema changes.

## v0.8.30

- Fix stable release tag parsing for `v.0.8.23`, `v0.8.23` and `0.8.23`; distinguish newer local versions and log GitHub check failures.

- Add administrator-managed browser tab title (Application name), persisted in app_settings; product branding remains unchanged.
- Check latest stable GitHub release with server-side caching; show status in Informational.

- Removed the Theme row from the Informational table. Theme switching remains available.

## v0.8.29

- Configure backend upstream DNS in Compose (default 1.1.1.1), with BACKEND_DNS override.
- Display configured DNS in Informational. No database changes.

## v0.8.28

- Consolidate all Informational metrics and system information into one Parameter / Value table.
- Preserve Dashboard cards and automatic refresh. No database changes.

## v0.8.27

- Add Informational as the last sidebar item.
- Move the Information panel from Settings and duplicate all eight Dashboard summary cards with shared data and automatic refresh.
- No database schema or retention changes.

## v0.8.26

- Limit Total Traffic periods to configured detailed retention in frontend and API.
- Select the largest allowed period initially and clamp invalid selections after retention changes.
- Preserve 10-minute zero-filled timeline and existing storage.

## v0.8.25

- Fill missing Dashboard Total Traffic intervals with zero using a complete 10-minute timeline.
- Preserve rolling-window traffic totals and existing storage/retention settings.
- Use straight line segments to display zero intervals accurately.

## v0.8.24

- Single-column Settings and consolidated Information panel.
- Configurable historical resolution (5/10/20/30/60 minutes), new records only.
- Preserve existing history with per-row resolution and unchanged detailed/Dashboard aggregation.
- Historical queries include entire overlapping buckets.
- Backend version follows image rather than Compose environment.

## v0.8.23
- Align Source/Destination ports with the top DNS/custom-name line; when no name exists, align the port with the IP address.
- Render IP addresses at the same font size as ports and primary endpoint text.
- Render IP addresses using the primary text color in both Light and Dark themes.

# v0.8.23

- Fixed backend/frontend version synchronization: Docker Compose now passes APP_VERSION 0.8.23.
- Enforced `Name (IP)` spacing at render time for existing and new PTR, local, and manually named IP data.
- Added build verification for Compose/backend/frontend version consistency.

# v0.8.18
- Legacy name/IP spacing is normalized at render time for existing and new PTR, local and manually named IP records (`Name (IP)`).

- Added consistent spacing in host/DNS labels: `Name (IP)` instead of `Name(IP)`.
- Made Settings → IP address names input fields wider and responsive across desktop, tablet, and mobile layouts.
- Added `Collapse menu` text to the desktop sidebar control; the text is hidden automatically while the sidebar is collapsed.

# v0.8.16

- Moved the desktop sidebar Collapse / Expand control to the bottom of the sidebar.
- Preserved the collapsed sidebar state and icon-only behavior.
- No database, collector, or API changes.

# v0.8.16

- Reverse DNS (PTR) resolution explicitly supports global IPv4 and IPv6 addresses.
- Dashboard Top Source/Top Destination charts and ranking lists show resolved/custom names with the IP address on a second line.
- Flow and Conversation IP cells use a two-line Name + (IP address) layout when a name is available.
- Restyled horizontal and vertical scrollbars globally for Light and Dark themes.
- No database reset is required.

# v0.8.16

- Added custom names for exporter interfaces; manual names are preserved across SNMP polling.
- Added optional reverse DNS (PTR) resolution for global unicast IP addresses, disabled by default, with 24-hour positive/negative cache.
- Added custom IP address names with priority over DNS names.
- IP names are displayed alongside addresses in Flows and Conversation views.
- No flow-storage reset is required.

# v0.8.16

- Exporters: added administrator-defined custom names while preserving exporter IP and SNMP hostname.
- Exporter custom names are used in exporter selectors and Dashboard device/interface labels.
- Dashboard drill-down to Flows now resets all unrelated Flow filters before applying the clicked chart selection.
- Fixed stale Interface/Exporter and other hidden filters affecting Dashboard chart drill-down results.
- Version synchronization updated to v0.8.16.

## v0.8.12

- Fixed frontend/backend API version guard: frontend now accepts backend v0.8.12 instead of incorrectly checking for v0.8.10.
- Preserved the v0.8.11 Flows and Conversation inline controls and Conversation network icon.
- No database, collector, retention, or storage schema changes.

## v0.8.12

- Align Flows Detailed / Summary / Rows and row count on one line.
- Align Conversation Table / Chart / Show and row count on one line.
- Replace Conversation chat bubble icon with a network traffic relationship icon.
- Preserve existing API, data storage and both themes.

# v0.8.10

- Dashboard: compact period selectors on tablet widths (561–950 px).
- Login: added application logo and improved branding.
- Navigation: added semantic icons for Dashboard, Flows, Conversation, Exporters and Settings.
- Desktop: sidebar can collapse to icon-only mode; state is saved in the browser.
- Sidebar: application logo remains visible in expanded and collapsed desktop modes.
- Tables: styled horizontal/vertical scrollbars for Light and Dark themes.
- No API, database, retention, collector or flow-processing changes.

# v0.8.10

- Dashboard: period selectors are compact again on laptop/desktop widths (951px and above).
- Tablet/mobile period selectors remain responsive.
- No API, database, retention, collector, or storage changes.

# v0.8.10

- Responsive audit across phone, tablet, laptop and desktop layouts.
- Added global overflow protection for inputs, buttons, labels, cards, filters, modals, status elements and controls.
- Improved responsive header, pagers, settings forms, port-description forms and filter actions.
- Refreshed GUI styling while preserving the existing navigation, layout and functionality.
- Improved focus, hover, panel, field and button styling in both Light and Dark themes.
- Tables remain horizontally scrollable inside their own containers on narrow screens instead of overflowing the page.

# v0.8.10

- Fixed frontend/backend version synchronization.
- Settings → Application now displays version 0.8.10.
- Backend status guard now expects API version 0.8.10, so a matching backend is shown healthy instead of yellow.
- No database, retention, statistics, or spool changes.

# v0.8.6

- Custom period uses Detailed data only when both `From` and `To` are inside the current Detailed conversations retention window.
- If either `From` or `To` is outside that window, Flows and Conversation use 5-minute Statistics.

# v0.8.6

- Flows and Conversation: Custom period now uses Detailed data when the selected interval is fully within Detailed conversations retention.
- Custom period automatically switches to 5-minute Statistics only when the selected start is older than the Detailed retention cutoff.
- Result status explicitly identifies Detailed custom period vs 5-minute statistics.
- Synchronized frontend/backend/Compose version to 0.8.6.
- No database or spool reset required.

# v0.8.4

- Fixed duplicate datetime hint text in desktop Flows and Conversation filters.
- The custom `дд.мм.рррр --:--` overlay is now mobile-only; desktop uses the browser native datetime-local display.
- No database, API, retention, or spool changes.

## v0.8.4

- Fixed mobile Flows filters overflowing beyond the viewport.
- Flows filter controls now stay within the phone screen without horizontal scrolling, matching Conversation behavior.
- Added fixed Detailed retention choices: 1, 3, 6, 12, 24 hours.
- Changed Statistics retention to days only, minimum 1 day; UI recommends a maximum of 30 days for storage efficiency.
- Flow/Conversation period presets now follow Detailed retention.
- Custom period now uses compact 5-minute historical Source → Destination statistics.
- Added `flow_stats_conversations_5m`, excluding ephemeral client ports to limit database growth.
- Added in-place migration from legacy Statistics hours to days and first-start backfill from retained Detailed conversations.
- Exporter deletion now purges historical conversation statistics too.
- No database or spool reset required.

## v0.7.12

- Reordered the top-right header controls.
- `Logout` is now the rightmost icon button.
- `Toggle theme` is immediately to the left of `Logout`.
- No database, API, collector, spool, or retention changes.

## v0.7.10

- Moved live Spool usage from the global header to Settings → Storage.
- Storage now shows current spool size and pending backlog (for example `18 MB / pending 0 MB`).
- Spool state continues to refresh from `/api/system-status` every 5 seconds.
- No database schema or spool processing changes.

## v0.7.9

- Added cached `/api/dashboard-summary` endpoint for all Dashboard cards.
- Added 30-second configurable Dashboard summary TTL (`DASHBOARD_SUMMARY_CACHE_SECONDS`).
- Added single-flight locking so concurrent cache misses cannot run duplicate `COUNT(DISTINCT src_addr/dst_addr)` scans.
- Kept `/api/summary` as a compatibility alias.
- Frontend Dashboard now uses `/api/dashboard-summary`.
- Throttled SSE-triggered Dashboard card refresh requests to reduce Uvicorn/API request pressure during flow bursts.
- No database reset or schema migration required.

## v0.7.8

- Fixed the root cause of unbounded `flows.jsonl` growth under sustained NetFlow load.
- Reworked the spool ingester into an aggressive catch-up loop: it no longer sleeps for the full micro-batch interval while unread bytes are pending.
- Kept crash-safe EOF rotation, but made spool state transitions atomic in PostgreSQL to remove offset/rotation crash windows.
- Added automatic recovery when the persisted active offset is larger than the current spool file (truncate/new-generation recovery).
- Strengthened `spool-guard`: checks every second, pauses collector at 512 MiB by default, resumes below 384 MiB, and always sends `CONT` below the resume watermark so guard restarts cannot leave the collector paused.
- Backend now explicitly depends on `spool-guard`, ensuring the guard is started by normal `docker compose up`.
- Added `/api/spool-status` and spool data to `/api/system-status`: state, total bytes, committed offset, pending bytes, rotation bytes, thresholds and collector process state.
- Added a GUI Spool health indicator showing total/pending backlog.
- Existing PostgreSQL and Docker volumes are preserved; no database reset is required.

## v0.7.7

- Optimized PostgreSQL conversation storage for HOT updates and lower write amplification.
- Removed mutable `last_seen` and legacy single-column conversation indexes.
- Added time-aware indexes on immutable dimensions: source, destination, exporter/interface path, and protocol/service.
- Kept the unique `(bucket_start, conv_key)` index used by service-conversation UPSERTs.
- Set `flow_conversations_5m` `fillfactor=80` with more aggressive autovacuum/analyze thresholds.
- Removed `service_port`/`service_side` assignments from conflict updates so indexed service identity remains immutable.
- Flow time filters now use indexed `bucket_start` for candidate selection while retaining exact `received_at` boundary checks.
- Latest Conversations restricts queries to the newest buckets before sorting, eliminating the need for a global mutable last-seen index.
- Added `optimize-conversation-storage.sh` for one-time upgraded-table rewrite/reclaim and HOT-ready page layout.
- Extended `verify-storage.sh` with HOT update percentage, index/data ratio, and index usage/size.

## v0.7.6

- Fixed inconsistent known-port labels across the GUI.
- Added `/api/service-labels` as the shared effective service-name catalog for built-in well-known ports plus custom Port descriptions.
- Custom descriptions override built-in names for the same protocol/port.
- Dashboard, Latest Conversations, Flows Detailed/Summary, and other tables now render known services consistently, e.g. `SNMP UDP/161` and `SSH TCP/22`.
- Unknown ports still fall back to `TCP/<port>` or `UDP/<port>`.

## v0.7.5
- Fixed frontend/backend API version guard: v0.7.4 frontend still expected backend 0.7.3 and falsely showed `Backend 0.7.4 detected. Rebuild backend for v0.7.4 API.`
- Synchronized frontend, backend `APP_VERSION`, Docker Compose, health endpoint expectation, and displayed release version to 0.7.5.
- No database schema reset is required.

## v0.7.4

- Settings layout: Users now shares the same row as Collector.
- Port descriptions moved to the full-width bottom row.
- No database or API changes.

## v0.7.3
- Added SNMP interface alias display across the GUI.
- Interfaces with `ifAlias` are rendered as `ifName (ifAlias)`, for example `vlan52 (Home LAN)`.
- Applied to Dashboard Top Interfaces, Dashboard Latest Conversations, Flows, Conversation interface mode, and interface filters.
- Falls back to `ifName`, `ifDescr`, or `ifIndex N` when no alias is available.
- Alias remains SNMP metadata only and does not change aggregation keys or stored NetFlow conversation data.

# Changelog

## v0.7.3

- Added Settings → Port descriptions with administrator CRUD.
- Add one or many port descriptions in a single Add dialog.
- Unique descriptions are keyed by protocol + port and can be edited or deleted.
- Custom labels are applied without rewriting flow/conversation data.
- Dashboard Top Applications and Latest Conversations show labels such as `Proxmox TCP/8006`.
- Flows detailed/summary views use the same custom service labels.
- Retains v0.7.1 service-oriented aggregation and atomic spool-offset transactions.

## v0.7.1
- Reworked 5-minute conversation aggregation from full 5-tuple to **service-oriented directional conversations**.
- Service endpoint may be on either Source or Destination; `service_port` and `service_side` are stored explicitly.
- Stable service ports are kept in the aggregation key while identified client ephemeral ports are removed, reducing row cardinality substantially for repeated HTTPS, Zabbix, SMB, database and similar traffic.
- Ambiguous high-port/custom traffic falls back to the exact source/destination port pair to avoid incorrect merging.
- Exporter, source/destination IP, protocol, input interface and output interface remain directional key dimensions.
- Added an in-memory micro-batch conversation cache; default durable flush is every 10 seconds or 10,000 records.
- Conversation UPSERTs and `flow_spool_offset` now commit in the **same PostgreSQL transaction**, preventing double-counting after a crash between DB write and offset update.
- Dashboard renamed **Latest 10 Flows** to **Latest 10 Conversations** and now shows Last Seen, Service, Packets and represented Flows.
- Application/port aggregation uses the detected service port instead of assuming Destination is always the service.
- `verify-storage.sh` now reports compression ratio, service-detection coverage and table size.
- Retains v0.7.0 5-minute buckets, interface-to-interface Conversation mode, 24h detailed retention, 30d statistics, spool rotation and spool-guard protection.


## v0.6.7
- Fixed History device dropdown labels showing `(undefined)`.
- `/api/exporters` returns the device IP in `exporter`; History incorrectly read `ip`.
- Exporter filtering now submits the correct IP for Exporter and Interface historical views.
- History filter controls are context-aware: Exporter is available only where the aggregate table retains exporter dimension, Interface only for Interface history, Protocol only for Application history.
- This avoids silently applying a device filter to Source/Destination/Application/Total history where the current aggregate schema cannot correlate those rows back to an exporter.
- Keeps the v0.6.5 spool rotation/spool-guard protections and v0.6.6 API compatibility fix.


## v0.6.6
- Fixed a stale frontend API compatibility check that still expected backend version `0.6.4`.
- Frontend now correctly accepts backend version `0.6.6`.
- Updated sidebar, Settings/Application, realtime defaults and compatibility message to the same version.
- Retains the v0.6.5 spool rotation and spool-guard protections.


## v0.6.5
- Reworked GoFlow2 spool handling to prevent unbounded `flows.jsonl` growth.
- Added crash-safe spool rotation: rename -> SIGHUP collector -> ingest race-window tail -> delete only after PostgreSQL commit.
- Default spool rotation threshold is 128 MiB (`SPOOL_ROTATE_BYTES`).
- Backend now mounts `flow_spool` read/write and shares the collector PID namespace only to send GoFlow2 `SIGHUP`.
- Added independent `spool-guard`: pauses the collector at 1 GiB spool usage and resumes below 768 MiB, protecting the host filesystem if PostgreSQL/backend is unavailable.
- Added recovery metadata so an interrupted rotation is completed after backend restart without re-importing the already committed prefix.
- Existing large spools are compacted automatically after the backend catches up.


## v0.6.4
- Fixed History HTTP 500 when applying filters.
- Added missing `timedelta` import used by History retention-window calculations.
- Aligned backend/frontend/Compose version reporting to 0.6.4.
- History continues to clamp aggregate queries between Statistics retention and Raw flows retention boundaries.


## v0.6.3
- Added History tab backed by aggregate tables.
- Retention labels are read dynamically from Settings.
- History is automatically limited to data older than Raw flows retention and within Statistics retention.
- Views: Source IP, Destination IP, Exporter, Interface, Application/Port, Total traffic.
- Filters, pagination, Traffic/Packets/Flows and aggregate bucket ranges.


## v0.6.2

- Added a new **Conversation** tab.
- Added Flow-equivalent filters: period/custom range, exporter, protocol, source/destination IP, source/destination port and interface.
- Added directional `Source IP -> Destination IP` aggregation with summed traffic, packets and flow count.
- Added **Table / Chart** view switch.
- Added Top N selector: 10, 25, 50 or 100 conversations.
- Conversation results are always ordered by total traffic descending.
- Added table pagination and 30-second background refresh using the current filter snapshot.
- Added `/api/conversations` and `/api/conversations/count`.
- Application version bumped to 0.6.2.

## 0.6.1

- Fixed Exporters Delete button crash caused by calling `.find()` on a NodeList.
- Delete progress dialog now opens correctly after confirmation for Idle exporters.
- Active exporters no longer have a silent disabled Delete button; clicking Delete now shows a clear message that NetFlow export must be stopped and the exporter must become Idle first.
- Frontend host port is now configurable with `FRONTEND_PORT` (default 8080), so `FRONTEND_PORT=3080` works without editing Compose.


## v0.6.1

### Exporter deletion
- Reworked exporter deletion as an asynchronous backend job.
- Added a real progress dialog in Exporters.
- Raw flows are deleted from daily partitions in bounded batches so progress can be reported.
- Progress stages include exporter validation, raw flows, interfaces/SNMP, exporter aggregates, exporter record, and statistics rebuild.
- Backend errors are displayed directly in the progress dialog instead of failing silently.
- Added `GET /api/exporters/delete-jobs/{job_id}` for job status.
- `POST /api/exporters/delete` now starts a delete job and returns immediately.
- Existing legacy exporter-delete routes remain available for compatibility and also start jobs.
- After completion the Exporters list and Dashboard refresh automatically.

### Version
- Application version bumped to 0.6.1.
