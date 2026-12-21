<p align="center">
  <img src="docs/images/logo.svg" alt="Simple NetFlow Server logo" width="96" height="96">
</p>

<h1 align="center">Simple NetFlow Server</h1>

<p align="center">
  <strong>Lightweight NetFlow/IPFIX collection, NAT-aware traffic monitoring, firewall event visibility, and historical analytics in one web interface.</strong>
</p>

<p align="center">
  <a href="https://github.com/RyVolodya/simple-netflow-server/releases/latest"><img src="https://img.shields.io/github/v/release/RyVolodya/simple-netflow-server?label=Latest%20Release&logo=github" alt="Latest release"></a>
  <a href="https://github.com/RyVolodya/simple-netflow-server#installation"><img src="https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white" alt="Docker Ready"></a>
  <a href="https://www.postgresql.org/"><img src="https://img.shields.io/badge/PostgreSQL-Database-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL"></a>
  <a href="https://www.chartjs.org/"><img src="https://img.shields.io/badge/Chart.js-Frontend-FF6384?logo=chartdotjs&logoColor=white" alt="Chart.js"></a>
  <a href="https://fastapi.tiangolo.com/"><img src="https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi&logoColor=white" alt="FastAPI"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/GoFlow2-Collector-00ADD8?logo=go&logoColor=white" alt="GoFlow2"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-blue" alt="GPL-3.0"></a>
</p>

<p align="center">
  <a href="https://github.com/RyVolodya/simple-netflow-server/releases/latest">Download latest release</a> ·
  <a href="#features">Features</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#installation">Installation</a> ·
  <a href="https://github.com/RyVolodya/simple-netflow-server/issues">Report an issue</a>
</p>

---

## About

**Simple NetFlow Server** is an open-source network traffic monitoring and analysis platform for routers, switches, firewalls, and other flow-exporting devices. It combines a GoFlow2 collector, a FastAPI backend, a PostgreSQL database, and a lightweight JavaScript web frontend with Chart.js, deployed in Docker.

Designed for home labs, smaller networks, and network engineers, it offers traffic dashboards, detailed flow investigation, source-to-destination conversations, exporter and SNMP discovery, NAT-aware endpoint resolution, firewall event monitoring, and historical traffic analysis without the complexity of large monitoring platforms.

**Supported flow protocols:**

| Protocol | Default collector port |
| --- | --- |
| NetFlow v5 | 2055/UDP |
| NetFlow v9 | 2055/UDP |
| NetFlow v10 (IPFIX) | 2055/UDP |
| sFlow | 6343/UDP |

The storage model keeps recent traffic in **Detailed Conversations** and older data as compact historical statistics with configurable aggregation intervals. This supports short-term troubleshooting and longer-term analysis with reduced storage requirements.

Starting with **v0.9.0**, NetFlow v9 and IPFIX records can include original and translated NAT endpoints and firewall events. NAT and firewall visibility depends on the fields exported by the network device; standard traffic records are not automatically classified as firewall decisions.

**Latest release:** [GitHub Releases](https://github.com/RyVolodya/simple-netflow-server/releases/latest) (v0.9.0 at the time of this documentation update; the badge above tracks future releases automatically).

## Features

### Dashboard

The Dashboard provides a real-time overview of network activity.

**Information cards** at the top display:

- **Flows, Traffic, and Packets** — collected flow count, traffic volume, and packet count over the last 24 hours.
- **Exporters and Interfaces** — devices seen in flows and discovered network interfaces.
- **Sources and Destinations** — unique source and destination IP addresses.
- **Database size** — current PostgreSQL database size.

The **Total Traffic** line chart shows traffic over time in 5-minute intervals, with a selectable period based on Detailed Conversations retention.

Five interactive doughnut charts highlight the largest traffic consumers:

- **Top Source Traffic** — top 10 source IP addresses by traffic volume.
- **Top Destination Traffic** — top 10 destination IP addresses by traffic volume.
- **Top 10 Devices** — traffic distribution across flow exporters.
- **Top 10 Interfaces** — network interfaces with the highest traffic volume.
- **Top 10 Applications** — traffic by application, protocol, and service port (for example, HTTPS · TCP/443).

Each doughnut chart has its own 1, 3, 6, 12, or 24-hour period selector and ranked list. Click a chart segment to investigate matching records in Flows.

The **Latest 10 Conversations** table displays the most recently updated conversations. The header shows Collector, Backend, and Database health status.

### Flows

Investigate network traffic using filters for time period, exporter, interface, IP addresses, protocol, and source/destination ports.

- **Detailed** — inspect conversation records with timestamps, endpoints, services, interfaces, traffic, packets, and flow counts.
- **Summary** — view aggregated traffic grouped by endpoints, protocol, and service port.
- Sort and paginate detailed results (10 / 25 / 50 / 100 rows), export to Excel, or print tables with human-readable traffic sizes.

The application automatically selects detailed or historical data for custom periods according to [Storage & Retention](#storage--retention).

### Conversations

Analyze communication grouped by **Source IP → Destination IP** or **Input Interface → Output Interface**.

- Switch between table and doughnut chart views.
- Filter by time range, exporter, IP addresses, protocol, ports, and input/output interfaces.
- View the top 10 / 25 / 50 / 100 conversations by traffic, including packets and flow counts; export to Excel or print.

### Traffic

Analyze traffic trends using an interactive time-series chart and a summary table showing the total traffic for each selected series.

- **Devices** — compare traffic across exporters.
- **Protocols** — analyze traffic by network protocol.
- **Interfaces** — compare traffic across network interfaces.

Select all exporters or a specific exporter and choose the series to display. Available periods are 1, 6, 12, or 24 hours, 7 or 30 days, and a **Custom period**. The default period is 24 hours.

**Custom period behavior:**

| From | To | Result |
| --- | --- | --- |
| Set | Set | From the specified start to the specified end |
| Set | Empty | From the specified start until now |
| Empty | Set | From the earliest available retained data until the specified end |
| Empty | Empty | Last 24 hours |

The chart respects the selected time boundaries. Periods of up to 24 hours use 5-minute chart intervals; longer periods use the configured Statistics resolution. Available historical data depends on retention and the resolution used when it was collected.

### NAT Address Resolution (SNAT / DNAT)

NetFlow v9 and IPFIX can include source and destination addresses and ports before and after Network Address Translation (NAT). Simple NetFlow Server stores the original and translated endpoints independently and can display the internal endpoint for traffic investigation.

- Support for **SNAT, DNAT, and NAPT (port translation)**, including IPv4 and IPv6 NAT address fields.
- Standard post-NAT and post-NAPT fields, plus supported legacy Cisco NSEL aliases.
- Original and translated addresses and ports are retained regardless of the display setting.
- NAT-aware endpoint and service selection in Flows, Conversations, historical statistics, and Dashboard rankings, without changing total traffic counters.

To enable this feature, open **Settings → NAT address resolution**, enable **Show internal IP addresses (SNAT / DNAT)**, and save. It is disabled by default, and can be switched on or off without a restart.

| Example | Exported original endpoint | Exported translated endpoint | Internal endpoint displayed |
| --- | --- | --- | --- |
| Outgoing SNAT (source) | 192.168.10.20:52000 | 203.0.113.10:62000 | 192.168.10.20:52000 |
| Incoming DNAT (destination) | 203.0.113.10:8443 | 192.168.10.50:443 | 192.168.10.50:443 |

Internal addresses include RFC 1918 IPv4, RFC 6598 shared IPv4 space, and IPv6 ULA. When local reverse DNS is enabled, selected internal addresses can also be resolved to local hostnames.

NAT resolution requires the exporter to send the appropriate NAT fields in NetFlow v9 or IPFIX templates. Records without usable NAT metadata retain their original endpoints. Older records cannot be reconstructed retroactively; NetFlow v5 and sFlow retain their existing behavior.

### Firewall

The Firewall tab provides visibility into firewall events and forwarding status explicitly reported by NetFlow v9 and IPFIX exporters.

**Information cards:**
- **Total events** — number of stored events matching the selected filters.
- **Denied / dropped** — explicitly denied or dropped events.
- **Flow created** — reported flow creation events.
- **Forwarded** — events reporting forwarded traffic.

The **Events over time** line chart compares All events with Denied / dropped events in hourly intervals.

- Filter by time period (including 1 hour, 24 hours, 7 days, 30 days, or Custom period), exporter, event type, protocol, and IP address or port.
- Inspect timestamps, exporter, source and destination endpoints, post-NAT endpoints, protocol, interfaces, and firewall/forwarding codes.
- Distinguish flow creation, deletion, update, denial, alerts, and forwarding statuses such as Forwarded, Dropped, and Consumed.
- Select 10 / 25 / 50 / 100 rows per page using the selector above the event table.
- Export up to 10,000 filtered events to CSV or print the current table page.

Firewall retention is configured independently in **Settings → Storage → Firewall retention** (30 days by default). Zero-counter event-only records are not added to normal traffic totals.

> [!NOTE]
> The Firewall tab is a monitoring and reporting feature, not a firewall rule manager. It does not infer permit or deny decisions from ordinary traffic flows. The available events depend on the exporter, its configuration, and the fields included in its templates.

### Exporters

View automatically discovered flow exporters, their IP addresses, traffic, flow counts, interfaces, last activity, and active/idle status. Administrators can assign custom device names, configure SNMP, discover and name interfaces, and delete idle exporters together with their associated traffic data.

### Informational

View application version and update status, traffic counters, PostgreSQL storage usage (conversation data, indexes, and aggregates), spool status, statistics resolution, hourly cleanup interval, IPv4/IPv6 DNS settings, SNMP information, and collector protocols and ports.

### Settings & User Management

- Customize the application name, IP address names, and service/port descriptions.
- Independently enable or disable reverse DNS lookups for local and global IP addresses (local enabled by default).
- Enable or disable NAT address resolution to display internal SNAT/DNAT endpoints.
- Configure Detailed Conversations retention, Statistics retention, Statistics resolution (5 / 10 / 20 / 30 / 60 minutes), and independent Firewall retention.
- Administrators can manage users and application settings; standard users can view monitoring data and change their own password.
- Switch between light and dark themes using the header theme control.

### SNMP Enrichment

SNMP v2c discovery retrieves hostnames, interface names, descriptions, aliases, speed, and status. Map ifIndex values to readable interface names such as `ether1`, `VLAN100`, or `GigabitEthernet0/1`.

## Screenshots

### Dashboard (Dark theme)

![Dashboard — dark theme](docs/images/dashboard.png)

### Dashboard (Light theme)

![Dashboard — light theme](docs/images/dashboard-white.png)

### Flows

![Flows](docs/images/flows.png)

### Conversations

![Conversations](docs/images/conversations.png)

### Traffic

![Traffic tab — Devices, Protocols, and Interfaces](docs/images/traffic.png)

### Firewall

![Firewall tab — event statistics, line chart, filters, and event table](docs/images/firewall.png)

### Exporters

![Exporters](docs/images/exporters.png)

### Informational

![Informational tab — application status and DNS configuration](docs/images/informational.png)

### Settings

![Settings](docs/images/settings.png)

## Architecture

```text
Network device (NetFlow / IPFIX / sFlow export)
           |
           v
      GoFlow2 Collector
           |
           v
    Persistent JSONL spool
           |
           v
       FastAPI Backend <----> PostgreSQL
           ^                        |
           |                        |
           +-- Web Frontend (Chart.js) --+
```

Main Docker services are `frontend`, `backend`, `collector`, `postgres`, and `spool-guard` on the `simple-netflow` network.

The collector writes to a persistent JSONL spool. Crash-safe rotation and `spool-guard` protect against uncontrolled spool growth. Default limits are a **512 MB hard limit**, **384 MB resume threshold**, and **128 MiB rotation size**. The project includes configurable frontend and backend settings through `.env`. GoFlow2 uses the required `collector/mapping.yaml` configuration to decode supported NAT and firewall fields. Keep this file and its directory with the Compose project when installing or updating.

## Installation

### Requirements

- Linux server with Docker Engine and the Docker Compose plugin.
- UDP access from network devices to the collector: `2055` for NetFlow/IPFIX and `6343` for sFlow.

Clone the repository:

```bash
git clone https://github.com/RyVolodya/simple-netflow-server.git
cd simple-netflow-server
```

Optional: create your environment file before starting:

```bash
cp .env.example .env
```

Review passwords and network settings in `.env`, then run the published images:

```bash
docker compose up -d
```

For a local build from source, when the local-build Compose configuration is included:

```bash
docker compose -f docker-compose.yml -f compose.local.yml up -d --build
```

Check service status:

```bash
docker compose ps
```

### Web Interface

Default URL: `http://SERVER-IP:8080`

Change the published web port in `.env`, for example:

```dotenv
FRONTEND_PORT=3080
```

Apply changes by recreating the affected container:

```bash
docker compose up -d --force-recreate frontend
```

### First Login

Default initial credentials (only for a new installation):

```text
Username: admin
Password: netflow
```

> [!IMPORTANT]
> Change the default administrator password before exposing the application to untrusted networks. Set a strong `ADMIN_PASSWORD` before the first start; these initialization variables do not automatically replace existing user passwords.

### IPv4 / IPv6 DNS Configuration

Configure primary/secondary DNS upstream addresses independently by protocol in `.env`:

```dotenv
BACKEND_DNS_IPV4_PRIMARY=1.1.1.1
BACKEND_DNS_IPV4_SECONDARY=1.0.0.1
BACKEND_DNS_IPV6_PRIMARY=2606:4700:4700::1111
BACKEND_DNS_IPV6_SECONDARY=2606:4700:4700::1001
```

All four addresses are optional. Empty values are ignored; when no upstream DNS values are configured, Docker's standard DNS behavior is used. The legacy `BACKEND_DNS` setting is supported for backward compatibility when the new four fields are empty. IPv6 upstream DNS requires appropriate IPv6 connectivity from the container.

### Docker IPv6 Networking

For standard Docker Compose deployment, set:

```dotenv
DOCKER_IPV6_ENABLED=true
```

The Compose network declares `enable_ipv6` using this value; with `false` (the default), IPv6 is disabled on this project network. Docker must support creation of an IPv6-enabled bridge network. A working Docker IPv6 network does not automatically guarantee public IPv6 routing.

`DOCKER_IPV6_MODE=auto` is used by the optional `deploy.sh` deployment script; **plain `docker compose` does not use this detection setting**. If the `simple-netflow` network already exists without IPv6, recreate it to apply the change (this temporarily stops services):

```bash
docker compose down
docker compose up -d
```

Do **not** add `-v` to `docker compose down` if you want to retain the PostgreSQL and spool volumes.

Verify the network:

```bash
docker network inspect simple-netflow --format '{{.EnableIPv6}}'
docker network inspect simple-netflow --format '{{json .IPAM.Config}}'
```

## NetFlow Collector

Configure your router or switch to export NetFlow, IPFIX, or sFlow to:

```text
Collector host: SERVER-IP
NetFlow / IPFIX: 2055/UDP
sFlow: 6343/UDP
```

Open the firewall if necessary (prefer limiting access to trusted exporters):

```bash
sudo ufw allow 2055/udp
sudo ufw allow 6343/udp
```

### MikroTik RouterOS Example

```routeros
/ip traffic-flow
set enabled=yes

/ip traffic-flow target
add dst-address=SERVER-IP port=2055 version=9
```

Verify with `/ip traffic-flow print` and `/ip traffic-flow target print`. Enable the appropriate interfaces for traffic-flow collection in your RouterOS configuration.

### Cisco IOS Example

```cisco
ip flow-export destination SERVER-IP 2055
ip flow-export version 9
ip flow-export source GigabitEthernet0/0

interface GigabitEthernet0/0
 ip flow ingress
 ip flow egress
```

Verify with `show ip flow export` and `show ip cache flow`. Command support and interface names depend on the Cisco model and IOS version.

## Storage & Retention

Two traffic data tiers balance troubleshooting detail with database storage usage. Firewall events have a separate retention policy.

| Layer | Retention | Purpose |
| --- | --- | --- |
| **Detailed Conversations** | Configurable: 1 / 3 / 6 / 12 / 24 hours | Recent, service-oriented flow investigation |
| **Statistics** | 1–3650 days (30 days recommended) | Compact long-term historical traffic analysis |
| **Firewall events** | 1–3650 days (default: 30 days) | Independently retained firewall and forwarding events |

Statistics resolution is configurable: **5, 10, 20, 30, or 60 minutes**. Changes apply to new data only.

The historical Source → Destination tier uses aggregated time buckets. It retains exporter, source/destination IP, protocol, service, interfaces, traffic, packets, and flow count, while generally omitting ephemeral client ports and unnecessary per-flow metadata. From v0.9.0, supported NAT-bearing records retain original and translated endpoints separately; this can increase storage usage. Firewall event cleanup runs hourly under its own retention policy.

### Smart Custom Period

For the Flows and Conversations tabs:

- If the requested interval lies within the Detailed retention window, the application uses detailed data.
- If a boundary falls outside that window, it uses historical Statistics for the requested interval.

Example with 6-hour Detailed retention and the current time of 18:00:

```text
Detailed retention window: 12:00–18:00
13:00–17:30 → Detailed Conversations
11:00–17:30 → Historical Statistics
10:00–11:00 → Historical Statistics
```

Available presets also adapt to Detailed retention. Historical data is not recoverable once removed by an earlier retention policy.

### Approximate Database Size

Database storage depends on the number of exported flow records, unique conversations, network activity, exporter timeouts, sampling rate, retention periods, aggregation resolution, firewall event rates, NAT tuple cardinality, and PostgreSQL indexes — not simply on the amount of network traffic in GB.

Earlier development tests with two exporters measured approximately 13 MB of database growth in 10 minutes and 37 MB in one hour in separate observation windows. Normalizing these short observations gives the following illustrative estimates:

| Observation / projection | Approximate database growth |
| --- | ---: |
| 2 exporters — 10 minutes (measured) | 13 MB |
| 2 exporters — 1 hour (measured) | 37 MB |
| 1 exporter — 24 hours (extrapolated) | 0.44–0.94 GB |
| 1 exporter — 30 days (extrapolated, without retention or aggregation savings) | 13–28 GB |

The per-exporter estimates divide the observed growth by two and assume constant activity over the projected period (decimal MB/GB). They are **not** measured 24-hour or 30-day results for the current release. Another earlier synthetic test with 60,000 exported flows increased the database size from approximately 230 MB to 264 MB.

> [!IMPORTANT]
> These figures are approximate examples from earlier development tests, not guaranteed disk requirements. Actual database size may be substantially smaller or larger depending on your network, flow rate, traffic patterns, sampling, retention, and aggregation settings. The current two-tier storage model can reduce long-term storage compared with retaining detailed records continuously, but its 30-day footprint has not been established by these tests.

For realistic capacity planning, monitor the PostgreSQL database size and its data/index/aggregate breakdown in **Informational** during a representative 24-hour period and throughout the configured Statistics retention window. Allow additional disk space for PostgreSQL WAL, maintenance, Docker volumes, spool files, and backups.

## Updating

For an upgrade from v0.8.46 to v0.9.0, back up PostgreSQL and preserve your existing `.env`, Compose project name, and named volumes. The automatic PostgreSQL migration adds the NAT and Firewall storage structures without resetting existing data.

The new collector mapping must be present. Recreate the whole stack because the backend and spool guard share the collector PID namespace.

To update a Git-based deployment tracking `latest` images, after the new images have been published:

```bash
docker compose exec -T postgres pg_dump -U netflow -d netflow > netflow-backup.sql
docker compose down
git pull
docker compose pull
docker compose up -d --remove-orphans
```

For a deployment installed from a release ZIP, replace the project files after stopping the stack instead of using `git pull`. Make sure `collector/mapping.yaml` is included.

For local source builds, rebuild images with the matching local-build Compose configuration. To pin a published release, set `APP_IMAGE_TAG` to a release tag in `.env` (for example `v0.9.0`) and pull/recreate the services.

Upgrades are intended to preserve PostgreSQL and named Docker volumes. Older records without NAT metadata retain their stored original endpoints. **Do not remove volumes unless you intend to delete stored data.** Review the release notes for migration-specific instructions.

## Logs & Troubleshooting

```bash
docker compose logs -f
docker compose logs -f backend
docker compose logs -f collector
docker compose logs -f postgres
```

Check the application and collector status in the Dashboard. If NAT addresses or Firewall events do not appear, verify that the exporter sends supported NAT or firewall fields in NetFlow v9/IPFIX templates, and check the Collector logs and the presence of `collector/mapping.yaml`. For internal address display, also verify that NAT address resolution is enabled. For IPv6 issues, inspect Docker bridge/network settings and confirm IPv6 connectivity from the relevant container rather than relying only on the host's IPv6 address.

## Project Goals

Simple deployment, practical real-time traffic investigation, storage-efficient historical reporting, a clean responsive GUI, and useful flow analytics for everyday network engineering tasks.

## Roadmap

- Further IPFIX extensions, vendor-specific field support, and IPv6 flow-analysis improvements.
- Additional DNS, reverse-DNS, ASN, and GeoIP enrichment.
- Expanded reporting, alerts, and SNMP information.

## Contributing

Contributions, bug reports, and feature requests are welcome in [GitHub Issues](https://github.com/RyVolodya/simple-netflow-server/issues).

Include the Simple NetFlow Server version, Docker version, network-device vendor/model, flow protocol/version, relevant logs, and reproduction steps when reporting a bug.

## License

Licensed under [GPL-3.0](LICENSE).

Copyright © 2026 Volodymyr Rybak.

## Author

Created and maintained by **[RyVolodya](https://github.com/RyVolodya)**.

[Project repository](https://github.com/RyVolodya/simple-netflow-server) — if the project is useful, consider giving it a ⭐.
