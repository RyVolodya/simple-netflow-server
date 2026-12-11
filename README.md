<p align="center">
  <img src="docs/images/logo.svg" alt="Simple NetFlow Server logo" width="96" height="96">
</p>

<h1 align="center">Simple NetFlow Server</h1>

<p align="center">
  <strong>Lightweight NetFlow collection, network traffic monitoring, and historical analytics in one web interface.</strong>
</p>

<p align="center">
  <a href="https://github.com/RyVolodya/simple-netflow-server/releases/latest"><img src="https://img.shields.io/github/v/release/RyVolodya/simple-netflow-server?label=Latest%20Release&logo=github" alt="Latest release"></a>
  <a href="https://github.com/RyVolodya/simple-netflow-server#installation"><img src="https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white" alt="Docker Ready"></a>
  <a href="https://www.postgresql.org/"><img src="https://img.shields.io/badge/PostgreSQL-Database-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL"></a>
  <a href="https://react.dev/"><img src="https://img.shields.io/badge/React-Frontend-61DAFB?logo=react&logoColor=black" alt="React"></a>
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

**Simple NetFlow Server** is an open-source network traffic monitoring and analysis platform for routers, switches, firewalls, and other flow-exporting devices. It combines a GoFlow2 collector, a FastAPI backend, a PostgreSQL database, and a React frontend in Docker.

Designed for home labs, smaller networks, and network engineers, it offers traffic dashboards, detailed flow investigation, source-to-destination conversations, exporter and SNMP discovery, and historical traffic analysis without the complexity of large monitoring platforms.

The v0.8.x storage model keeps recent traffic in **Detailed Conversations** and older data as compact **5-minute historical statistics**. This supports short-term troubleshooting and longer-term analysis with reduced storage requirements.

**Latest release:** [GitHub Releases](https://github.com/RyVolodya/simple-netflow-server/releases/latest) (v0.8.43 at the time of this documentation update; the badge above tracks future releases automatically).

## Features

### Dashboard

The main monitoring overview provides:

- Total Traffic and Total Flows, exporters and interfaces, and database size.
- Collector, Backend, and Database status.
- Top source and destination traffic, devices, applications, and interfaces.
- Traffic history, selectable periods, and drill-down into filtered flows.
- Cached dashboard summaries to reduce repeated database queries.

### Flows

Explore collected traffic with filters for time period, custom `From` / `To`, exporter, interface, source/destination IP, protocol, and source/destination ports.

- **Detailed:** recent service-oriented conversation records, including time, exporter, endpoints, protocol, service, interfaces, traffic, packets, and represented flow count.
- **Summary:** aggregated traffic matching the selected filters.
- Pagination (10 / 25 / 50 / 100), sorting, Excel export, and print-friendly tables.
- Human-readable traffic sizes (KB, MB, GB, etc.) in exported and printed results.

Presets follow the configured Detailed Conversations retention. For custom periods, the application selects the available detailed or historical statistics layer as described under [Storage & Retention](#storage--retention).

### Conversations

Analyze communication between hosts, grouped by **Source IP → Destination IP**, with source/destination, traffic, packets, and flow count. Interface-based **Input Interface → Output Interface** grouping is also available.

- Table and chart views, with Top 10 / 25 / 50 / 100 selections.
- Filtering and custom time periods.
- Excel export and print-friendly tables.
- Automatic use of detailed or historical statistics for the selected time range.

### Traffic

The **Traffic** tab (formerly **Analysis**) provides interactive traffic analytics for:

- **Devices:** compare traffic by exporter/device.
- **Protocols:** inspect traffic by protocol/service.
- **Interfaces:** analyze traffic by network interface.

Choose preset periods such as 1, 6, 12, or 24 hours, 7 or 30 days, or specify a **Custom period**. Time limits are applied to the chart, including the exact selected starting boundary rather than shifting it to the next aggregation tick.

**Custom period behavior:**

| From | To | Result |
| --- | --- | --- |
| Set | Set | From the specified start to the specified end |
| Set | Empty | From the specified start until now |
| Empty | Set | From the earliest available retained data until the specified end |
| Empty | Empty | Last 24 hours |

Chart resolution and available data depend on the selected range and retention settings. Historical source-to-destination statistics retain 5-minute resolution.

### Exporters

- Automatic exporter discovery and active/idle status.
- Last flow received and device hostname discovery.
- SNMP configuration and network-interface discovery.
- Exporter deletion with associated traffic-data cleanup.

### Informational

The **Informational** tab provides a consolidated view of application and system information, including version/status details and configured DNS settings. The DNS section displays separate primary and secondary IPv4 and IPv6 server addresses, or **Not configured** when a field is empty.

### Settings & User Management

- Configure Detailed Conversations and Statistics retention, application preferences, and the browser title.
- Administrator and User access roles.
- **Administrator:** manage users, exporters, SNMP, retention, and application settings.
- **User:** view monitoring data, investigate traffic, and change their password.
- Release/version checks and interface refinements, including responsive filters and date/time controls.

### SNMP Enrichment

SNMP discovery resolves device hostnames, interface names, and ifIndex values, so interfaces can appear as `ether1`, `VLAN100`, or `GigabitEthernet0/1` instead of numeric identifiers.

## Screenshots

Screenshots are stored in [`docs/images/`](docs/images/). Existing images may be replaced with updated captures using the same filenames. **`traffic.png` and `informational.png` are reserved for the two new screenshots; upload them to this folder before publishing to avoid broken images.**

### Dashboard

![Dashboard](docs/images/dashboard.png)

### Flows

![Flows](docs/images/flows.png)

### Conversations

![Conversations](docs/images/conversations.png)

### Traffic

<!-- Add docs/images/traffic.png to the repository. -->
![Traffic tab — Devices, Protocols, and Interfaces](docs/images/traffic.png)

### Exporters

![Exporters](docs/images/exporters.png)

### Informational

<!-- Add docs/images/informational.png to the repository. -->
![Informational tab — application status and DNS configuration](docs/images/informational.png)

### Settings

![Settings](docs/images/settings.png)

## Architecture

```text
Network device (NetFlow export)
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
           +---- React Frontend ----+
```

Main Docker services are `frontend`, `backend`, `collector`, `postgres`, and `spool-guard` on the `simple-netflow` network.

The collector writes to a persistent JSONL spool. Crash-safe rotation and `spool-guard` protect against uncontrolled spool growth. Default limits are a **512 MB hard limit**, **384 MB resume threshold**, and **128 MiB rotation size**. The project includes configurable frontend and backend settings through `.env`.

## Installation

### Requirements

- Linux server with Docker Engine and the Docker Compose plugin.
- UDP access from network devices to the NetFlow collector port (default `2055`).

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

For a local build from source, use the repository's local-build Compose configuration when available. Check service status:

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

Configure your router or switch to export NetFlow to:

```text
Collector host: SERVER-IP
Collector port: 2055/UDP
```

Open the firewall if necessary:

```bash
sudo ufw allow 2055/udp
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

Two data tiers balance troubleshooting detail with database storage usage.

| Layer | Retention | Purpose |
| --- | --- | --- |
| **Detailed Conversations** | Configurable: 1 / 3 / 6 / 12 / 24 hours | Recent, service-oriented flow investigation |
| **Statistics** | Days (minimum 1; 30 recommended) | Compact long-term historical traffic analysis |

The historical Source → Destination tier uses fixed 5-minute buckets. It retains exporter, source/destination IP, protocol, service, interfaces, traffic, packets, and flow count, while omitting ephemeral client ports and unnecessary per-flow metadata.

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

## Updating

To update a deployment tracking `latest` images:

```bash
git pull
docker compose pull
docker compose up -d --remove-orphans
```

For local source builds, rebuild images with the matching local-build Compose configuration. To pin a published release, set `APP_IMAGE_TAG` to a release tag in `.env` (for example `v0.8.43`) and pull/recreate the services.

Upgrades within the current release series are intended to preserve PostgreSQL and named Docker volumes. **Do not remove volumes unless you intend to delete stored data.** Review the release notes for migration-specific instructions.

## Logs & Troubleshooting

```bash
docker compose logs -f
docker compose logs -f backend
docker compose logs -f collector
docker compose logs -f postgres
```

Check the application and collector status in the Dashboard. For IPv6 issues, inspect Docker bridge/network settings and confirm IPv6 connectivity from the relevant container rather than relying only on the host's IPv6 address.

## Project Goals

Simple deployment, practical real-time traffic investigation, storage-efficient historical reporting, a clean responsive GUI, and useful flow analytics for everyday network engineering tasks.

## Roadmap

- Extended IPFIX capabilities and IPv6 flow-analysis improvements.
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
