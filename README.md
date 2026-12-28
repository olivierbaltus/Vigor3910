# Vigor 3910 firewall dashboard

View live Syslog events from a DrayTek Vigor 3910, inspect firewall decisions and follow network flows over time. The dashboard runs on a computer or Raspberry Pi. You can also import a text export or explore simulated traffic in the browser.

The event log and flow analysis refresh independently every **two seconds** while the tab is visible. The collector keeps running when the browser is closed.

[Quick start](#quick-start) · [Flows and alerts](#flows-and-alerts) · [Flow and alert details](#flow-and-alert-details) · [Event log](#event-log) · [Event and IP details](#event-and-ip-details) · [Raspberry Pi setup](#run-on-a-raspberry-pi)

![Seven-day overview showing inbound and outbound traffic, blocked events and reported attacks](docs/screenshots/overview.png)

*All screenshots use simulated traffic.*

## Quick start

Use Node.js 24, or a release that provides [`node:sqlite` and statement iterators](https://nodejs.org/api/sqlite.html#statementiteratenamedparameters-anonymousparameters) by default (22.13+ on the 22.x line or 23.5+ on the 23.x line). The dashboard has no npm dependencies.

```sh
git clone https://github.com/olivierbaltus/Vigor3910.git
cd Vigor3910
node server.mjs
```

Open [the local dashboard](http://127.0.0.1:8765) and select **View demo**. Keep the console open while using the dashboard. On Windows, you can also double-click `Start dashboard.cmd`. The HTTP server listens on the loopback interface.

## Import a log

1. On the Vigor, open **Diagnostics → Syslog Explorer → Web Syslog**. Enable Web Syslog if you need to record new events.
2. Select **All** and then **Export**.
3. In the dashboard, select **Import log** and choose the exported text file. The limit is 10 MiB per file.

Reimporting a file preserves the number of occurrences of each line. Timestamps without a time zone use the server's local time zone. For a Syslog timestamp without a year, the parser chooses the most recent matching year compatible with the collection or import date. Events without a recognised date appear under **All time**.

## Collect live Syslog events

Find the IPv4 address the Vigor uses to send logs and the LAN address of the computer running the collector. Replace the example router address below with your own.

```sh
node server.mjs --router 192.0.2.1 --syslog-port 5514
```

1. On the Vigor, open **System Maintenance → SysLog / Mail Alert Setup → SysLog Access Setup**. Enable **Syslog Server** and enter the collector's LAN address and UDP port.
2. Select **VPN Log**, **Firewall Log** and **Router/DSL information**. Enable **User Access Log** if available. Some firmware versions group web interface logins under **Others**. Enable logging on the filter rules you want to monitor.
3. Allow inbound UDP on the chosen port from the Vigor's address in the host firewall. The collector ignores datagrams from other source addresses.
4. Sign in to the Vigor from the LAN. Check that the dashboard changes from **Waiting for the Vigor** to **Collecting** and that the time of the last message advances.

To keep these settings across restarts, save the following as `syslog.json` in the data directory. Command-line options take precedence. The default Syslog port is 514. Without a router address, you can still import logs.

```json
{"router":"192.0.2.1","port":5514}
```

### Configuration

| Setting | Purpose |
| --- | --- |
| `--port` | Local HTTP port, default 8765 |
| `--router` | Allowed Syslog sender's IPv4 address |
| `--syslog-port` | UDP port for incoming messages |
| `VIGOR_DATA_DIR` | Directory containing logs, configuration and indexes. Defaults to `%LOCALAPPDATA%\Vigor3910Dashboard` on Windows or `~/Vigor3910Dashboard` when `LOCALAPPDATA` is unset. |
| `VIGOR_SEGMENT_BYTES` | Size threshold for rotating the active log, default 32 MiB |
| `VIGOR_COUNTRY_DB` | Optional path to a DB-IP country CSV or CSV.GZ file |

Use one collector per data directory. Keep the machine and service running to receive events. UDP messages sent during downtime can be lost.

## Read the dashboard

**Overview** summarises the event log window, which holds up to 10,000 recent events.

### Flows and alerts

![Flow analysis showing SSH and HTTPS connections alongside brute force, SYN flood and port scan alerts](docs/screenshots/flows-and-alerts.png)

- **Inbound** and **Outbound** follow the direction reported by Vigor rules. The dashboard infers outbound traffic for `Local User` lines with a public destination. Port forwarding without an explicit direction stays unknown. Text-only DNS requests are excluded from flow counts.
- **Flow analysis** groups observations by source and destination IP addresses and ports, protocol and direction. It searches the recorded history and displays up to 100 flows. Flow details include first and last observations, firewall decisions, filter rules and reported closures. A flow can include several sessions. Session duration and byte counts require logs that provide those measurements.
- **Likely service** uses the destination port and protocol to suggest a name from the [IANA service registry](https://www.iana.org/assignments/service-names-port-numbers/). Search by service in both the event log and flow analysis. Applications can use ports other than their registered ones.
- **Alerts and signals** shows the 100 most recent results for the selected time range. Router alerts include DoS, port scans, brute force protection and IP reputation. Flow search and direction filters leave these results unchanged.

The dashboard marks two local patterns for investigation. A possible scan requires at least 12 distinct blocked destination ports from the same source to the same target over the same protocol within two minutes. It counts explicitly inbound TCP or UDP firewall blocks. Repeated authentication failures require at least eight failed logins from the same address to the same service and category within five minutes. Router detections remain separate from these patterns.

### Flow and alert details

Select **Details** on a flow to see when it was first and last observed and how the firewall handled it. Select an alert title to see who reported it, which endpoints were involved and what triggered the alert.

| Flow details | Alert details |
| --- | --- |
| ![Inbound TCP flow to port 443 with two blocked events and their first and last observation times](docs/screenshots/flow-details.png) | ![SYN flood alert reported by the Vigor, showing the source, destination and high rate of SYN packets](docs/screenshots/alert-details.png) |

Both examples use the same simulated source IP, `192.0.2.86`, but the blocked flow and the SYN flood target different destinations.

### Event log

Filter individual events by direction or outcome, or search for an IP address, port, account or service. Select **Details** to inspect the raw Syslog line, including web and VPN access messages.

![Event log showing a blocked brute force attempt, a successful web login and individual firewall decisions](docs/screenshots/event-log.png)

### Event and IP details

Select **Details** to see which rule blocked an inbound connection to TCP port 22. Select the source IP address in the same window to inspect its estimated location and network registration.

| Event details | Source IP details |
| --- | --- |
| ![Firewall rule 6:1 blocking inbound traffic to port 22, with the original Syslog entry](docs/screenshots/event-details.png) | ![Example IP record for 203.0.113.109 showing the estimated country, registered organisation and network range](docs/screenshots/ip-details.png) |

*The built-in demo skips IP lookups. These two screenshots use an imported sample event and simulated geolocation and registry data.*

## IP address details and privacy

Country flags use a local copy of [DB-IP IP to Country Lite](https://db-ip.com/db/lite.php), distributed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The database is optional and is not included. Place `dbip-country-lite-YYYY-MM.csv.gz` beside `events.jsonl` and restart the server. It selects the newest matching file unless you set `VIGOR_COUNTRY_DB`.

Selecting a public IP address can send that address to the responsible [RDAP registry](https://www.iana.org/numbers/registries) to retrieve network ranges, organisations and dates. The registered country can differ from the estimated location. Private and special-purpose addresses are handled locally. The flag sprite uses [FAMFAMFAM flags by Mark James, packaged by tkrotoff](https://tkrotoff.github.io/famfamfam_flags/).

## Run on a Raspberry Pi

The Pi receives Syslog on the LAN. You can view the dashboard through an SSH tunnel. The supplied systemd user unit uses port 8766 and the Pi's local time zone. Check `loginctl show-user "$USER" -p Linger` if you want the user service to start at boot without an interactive login.

1. Install a compatible Node.js build for your Pi under `~/.local/lib/vigor-node`. From the project directory on the Pi, run the following commands.

   ```sh
   ~/.local/lib/vigor-node/bin/node --version
   install -d -m 0700 ~/.local/lib/vigor-dashboard ~/.local/state/vigor-dashboard ~/.config/systemd/user
   cp -r server.mjs lib public ~/.local/lib/vigor-dashboard/
   install -m 0644 deploy/vigor-dashboard.service ~/.config/systemd/user/vigor-dashboard.service
   ```

2. Create `~/.local/state/vigor-dashboard/syslog.json` using the example above. For an initial migration to an empty data directory, copy the active log, archived JSONL files and optional country database before starting the service. Preserve any history the Pi has already collected.
3. Start the service and check the UDP listener. Adjust the port if necessary.

   ```sh
   systemctl --user daemon-reload
   systemctl --user enable --now vigor-dashboard
   systemctl --user status vigor-dashboard
   journalctl --user -u vigor-dashboard -n 25 --no-pager
   ss -lun 'sport = :5514'
   ```

4. Configure the Vigor's **Secondary Syslog Server** with the Pi's LAN address and the chosen UDP port to test reception. Allow that port from the router's IP address.
5. On your computer, replace `user@pi-host` with your SSH destination and open a tunnel.

   ```sh
   ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8766:127.0.0.1:8766 user@pi-host
   ```

   Open [the Pi dashboard](http://127.0.0.1:8766) and compare the latest message time across two refreshes. The Pi keeps collecting after you close the SSH session. A dashboard running directly on the computer can still use port 8765.

### Optional integration with a Pi journal

`deploy/vigor_proxy.py` provides a Flask application factory, `create_vigor_proxy(host, web_user, web_password)`, for an existing journal server. Mount it at `/vigor` with a WSGI dispatcher. The sign-in page uses the host application's stylesheet at `/journal/static/journal.css`. The proxy forwards requests to the local Node.js service on port 8766. Use a configured username and password for LAN access. Loopback requests bypass sign-in, and leaving both credentials empty disables authentication. Keep the service on a trusted network and use encrypted transport. For an SSH tunnel to a journal server on port 8080, forward the local port to `127.0.0.1:8080` on the Pi and open [the mounted dashboard](http://127.0.0.1:8766/vigor/).

The collector can start receiving Syslog as soon as the UDP port opens. Other services that require a specific LAN address or route can start independently using `deploy/wait-network.py` with Python 3.11 or later. For example, install it as `~/.local/libexec/wait-pi-network.py` and add a drop-in to the dependent user service. Replace the example peer with the actual destination.

```ini
[Service]
ExecStartPre=/usr/bin/python3 -I %h/.local/libexec/wait-pi-network.py --peer 192.0.2.2
```

For a camera journal, use `--camera /path/to/config.toml` to check the bind address in `[journal].host` and IPv4 routes to configured camera and FTP hosts. These checks require no Internet connection or reply from a remote device. After 60 seconds the helper exits with an error and systemd applies the service's restart policy. Run `systemctl --user daemon-reload` after changing drop-ins. The checks apply on the next service start.

## Storage, recovery and performance

The collector writes each recognised event to `events.jsonl`. Before exceeding the rotation threshold it moves the intact file to `archive/events-<UTC timestamp>-<sequence>.jsonl` and starts a new log. Larger files from earlier installations remain readable. Rotation never deletes history. On the Pi, monitor free space with `df -h ~/.local/state/vigor-dashboard`.

**Back up the active log and every archived JSONL file.** The SQLite index alone cannot restore the messages. Keep logs, configuration and indexes private.

### Background indexing

A worker reads logs in chunks while the UDP receiver continues to accept messages. Small logs without archives use an in-memory index. Larger histories use a rebuildable SQLite index at `archive/index-v1.sqlite`.

The worker resumes at its last saved position on startup. It updates the index when **100 events arrive or the oldest pending event reaches two seconds**, whichever happens first. New arrivals never extend that deadline. Reads can trigger an earlier update. While the worker is busy, requests are combined. A failed update is retried after two seconds, even if traffic stops. Idle collectors need no periodic indexing.

### Live reads

The first request loads up to 10,000 recent events. Subsequent requests to `/api/events?since=…` use the previous response's `cursor` to fetch counters, receiver status and newly visible events with their positions. Identical messages retain separate positions. The browser resumes from its last cursor after a network interruption. Responses without `positions` replace the whole window, for example after a restart, index rebuild or switch between preview and indexed results.

If an index read fails or takes over 1.5 seconds, a separate worker reads the last 8 MiB of the active log and recent archives. The preview shows up to 10,000 events sorted by timestamp. An older import can temporarily appear here. Full-history totals and ordering return on the next successful refresh.

Identical concurrent queries share work. During a long calculation, `/api/analysis` returns HTTP 202. The browser retains the last analysis for matching filters and retries on the next refresh.

### Flow and alert calculations

After the first calculation, the service adds new observations to cached flow statistics. It retains up to 300 summaries for each of 12 filter combinations and tracks events entering or leaving rolling time ranges. It recalculates when the top 100 ranking becomes uncertain, the index is rebuilt, a filter has no cached result or more than 10,000 new records arrive.

Queries for the same time range share alerts. New signals and signals crossing a time boundary trigger an update.

### Restart behaviour

On disk, `analysis_checkpoints` stores compressed summaries and alerts for time ranges without a search or direction filter. The service prepares **All time** at startup and saves progress in batches of 256 events, even without an open browser. Previously used rolling ranges are maintained in similar batches. Custom searches stay in memory.

The SQLite `by_flow` index includes outcomes, rules, direction inference and closures so cold reads can retrieve those fields directly. Older indexes are upgraded in a transaction. The first run after upgrading from a French release also updates searchable service labels so old and new observations share a flow. Historical display labels are translated on read. Original messages and timestamps remain intact.

Before reusing a checkpoint, the worker verifies its engine version, integrity and last processed record. It applies new events and reevaluates rolling time boundaries. Missing, damaged or incompatible checkpoints trigger a fresh calculation from the index. The first start after an upgrade can take longer. Collection and the log preview remain available.

## Tests

Run the test suite from the repository root.

```sh
node --test test/*.test.mjs
```

The tests cover parsing, import deduplication, UDP collection, log rotation, incremental updates, legacy data, restart recovery, alert rules, service names, geolocation and RDAP handling.

## DrayTek references

- [Configuring Vigor Syslog](https://www.draytek.co.uk/support/guides/kb-vigor-syslog)
- [Reading firewall logs](https://www.draytek.co.uk/support/guides/kb-vigor-syslog-firewall)
- [Vigor 3910 firmware notes on web events, page 16](https://fw.draytek.co.uk/Vigor%203910/Older%20Firmware/4.4.5.1/readme_v3910.pdf#page=16)
