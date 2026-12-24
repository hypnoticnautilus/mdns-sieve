# mdns-sieve

`mdns-sieve` is a lightweight Multicast DNS (mDNS) reflector and filtering daemon. It forwards mDNS queries and responses across multiple isolated network interfaces (subnets/VLANs) using glob-style rules to control which services and hostnames are visible across zones.

Designed for low-end hardware and resource-constrained environments (like OpenWrt routers and Raspberry Pis), the codebase is self-recovering and dependency-free.

---

## Why Deploy `mdns-sieve` on Your Network?

Traditional mDNS reflectors (like Avahi's reflector mode or `mdns-repeater`) operate as mirrors that repeat all mDNS packets across all interfaces. In segmented network environments containing IoT devices, this introduces security and performance issues.

`mdns-sieve` addresses these concerns by providing:

### 1. Prevention of Network Reconnaissance (Scanning)
A compromised IoT device (such as a smart plug, IP camera, or smart TV) can be used to scan the network using mDNS queries.
* **Without Filtering:** A query looking for servers, workstations, or file shares is reflected to other networks. Personal computers and NAS devices respond, providing a map of local devices and IPs.
* **With mdns-sieve:** You can define rules that prevent mDNS queries originating from the IoT network from reaching other interfaces.

### 2. Mitigation of Service Spoofing and Cache Poisoning
mDNS is unauthenticated, meaning clients trust any response they hear on the network.
* **Without Filtering:** A device on the IoT VLAN can broadcast responses claiming to be a local network printer or file share. Laptops on other VLANs may route print jobs or credentials to the device.
* **With mdns-sieve:** Unsolicited advertisements/answers from the IoT network are blocked from entering other zones unless explicitly allowed.

### 3. Reduced Attack Surface on Local Devices
Many operating systems run background services that respond to mDNS queries. Blocking incoming queries from other segments prevents local machines from leaking their presence or service versions.

### 4. Reduced Wi-Fi Multicast Noise
IoT devices often broadcast state advertisements. Since multicast Wi-Fi frames are transmitted at slow baseline rates, this consumes airtime. Blocking these unsolicited packets at the reflector prevents them from flooding the Wi-Fi, reducing CPU usage on connected devices.

---

## Quick Start

### 1. Install `mdns-sieve`

Prebuilt binaries and packages are published on the [Nightly Builds](https://github.com/hypnoticnautilus/mdns-sieve/releases/tag/nightly) and [Releases](https://github.com/hypnoticnautilus/mdns-sieve/releases) pages for `x86_64` and `aarch64`.

#### Option A: Automatic Installer Script (Recommended)
Run `install.sh` as `root` (or with `sudo`) to automatically detect your architecture (`x86_64` / `aarch64`) and OS (`.deb`, `.rpm`, `.apk`, or `.tar.gz` fallback), ensure a config file exists, and enable/start the service:

```sh
# With curl
curl -fsSL https://github.com/hypnoticnautilus/mdns-sieve/releases/download/nightly/install.sh | sudo sh

# With wget (e.g. Alpine Linux as root)
wget -qO- https://github.com/hypnoticnautilus/mdns-sieve/releases/download/nightly/install.sh | sh
```

*(For a tagged release, replace `nightly` with the release tag, e.g. `v1.0.0`.)*

#### Option B: Manual Package / Archive Install
Download the package for your distribution from the [Nightly Builds](https://github.com/hypnoticnautilus/mdns-sieve/releases/tag/nightly) or [Releases](https://github.com/hypnoticnautilus/mdns-sieve/releases) page:

* **Debian / Ubuntu (`.deb`):**
  ```sh
  sudo apt-get install ./mdns-sieve_*.deb
  ```
* **Fedora / CentOS / RHEL (`.rpm`):**
  ```sh
  sudo dnf install ./mdns-sieve-*.rpm
  ```
* **Alpine Linux (`.apk`):**
  ```sh
  cp *.rsa.pub /etc/apk/keys/
  apk add ./mdns-sieve-*.apk
  ```
* **OpenWrt 25.12+ (`.openwrt.<arch>.apk`):**
  ```sh
  cp *.rsa.pub /etc/apk/keys/
  apk add ./mdns-sieve-*.openwrt.aarch64.apk   # or x86_64
  ```
  *(Uses APKv3 with `arch: noarch` metadata so a single `aarch64` package installs on any `aarch64_*` sub-architecture such as `aarch64_cortex-a53`, `aarch64_cortex-a72`, or `aarch64_generic`.)*
* **Other Linux (`.tar.gz`):**
  ```sh
  ARCH=$(uname -m)   # x86_64 or aarch64
  wget -O- "https://github.com/hypnoticnautilus/mdns-sieve/releases/download/nightly/mdns-sieve-${ARCH}.tar.gz" \
    | sudo tar -xz -C /usr/local/bin
  sudo chmod 755 /usr/local/bin/mdns-sieve
  sudo touch /etc/mdns-sieve.yaml
  ```

---

### 2. Minimal Configuration

`mdns-sieve` starts with safe defaults (`default_action: drop`, Web UI enabled on `127.0.0.1:8080`), so an empty config file is enough to launch the daemon and configure interfaces and rules from the Web GUI.

Because the Web UI binds to localhost (`127.0.0.1`) by default for security, add `web_server` if you want to access it from another machine (e.g. a specific management IP or `0.0.0.0`) or use a non-default port:

```yaml
web_server:
  host: "192.168.1.1"
  port: 9090
```

> **Note:** `mdns-sieve` must be restarted after changing `web_server` settings (host, port, or `disabled`) for the new bind address to take effect.

---

### 3. Service Management

* **`install.sh`, `.deb`, and `.rpm`:** Automatically create the `mdns-sieve` user, place the configuration at `/etc/mdns-sieve/config.yaml`, and enable/start the `systemd` service (`sudo systemctl restart mdns-sieve` after editing `web_server` settings).
* **Alpine Linux (Manual `.apk` install):** The `mdns-sieve-openrc` package installs `/etc/init.d/mdns-sieve` and `/etc/mdns-sieve.yaml`:
  ```sh
  rc-update add mdns-sieve default
  rc-service mdns-sieve start
  ```
* **OpenWrt 25.12+ (`.openwrt.<arch>.apk`):** Automatically creates the `mdns-sieve` user/group (when available), preserves `/etc/mdns-sieve/` across `sysupgrade` via `/lib/upgrade/keep.d/mdns-sieve`, and enables/starts the `procd` service (`/etc/init.d/mdns-sieve`). Logs go to `logread -e mdns-sieve`, and the SQLite DB defaults to `/var/lib/mdns-sieve/responses.db` (RAM `/tmp` on OpenWrt to avoid flash wear):
  ```sh
  /etc/init.d/mdns-sieve restart
  ```
  If `procd-ujail` (`/sbin/ujail`) is installed, the service runs as the unprivileged `mdns-sieve` user retaining only `CAP_NET_RAW` via `/etc/capabilities/mdns-sieve.json`; otherwise it falls back to `root`.

<details>
<summary>Manual systemd / foreground setup (only needed for raw <code>.tar.gz</code> installs)</summary>

#### systemd (`Debian / Ubuntu / Fedora / CentOS / RHEL`)
```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin mdns-sieve
sudo mkdir -p /etc/mdns-sieve
sudo touch /etc/mdns-sieve/config.yaml
sudo chown -R mdns-sieve:mdns-sieve /etc/mdns-sieve
```

Create `/etc/systemd/system/mdns-sieve.service`:
```ini
[Unit]
Description=mDNS Sieve Reflector Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=mdns-sieve
Group=mdns-sieve
ExecStart=/usr/local/bin/mdns-sieve --config /etc/mdns-sieve/config.yaml
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
StateDirectory=mdns-sieve
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now mdns-sieve
```

> **Note for SELinux (Fedora / CentOS / RHEL):** If SELinux is enforcing, run `sudo restorecon -v /usr/local/bin/mdns-sieve` if `systemd` fails to execute it.

#### Foreground Run
```sh
sudo setcap cap_net_raw+ep /usr/local/bin/mdns-sieve
/usr/local/bin/mdns-sieve --config /etc/mdns-sieve.yaml
```

</details>

---

### 4. Access the Web GUI
By default, the Web GUI listens on `http://127.0.0.1:8080` (localhost only). Open `http://127.0.0.1:8080` locally (or via SSH port forwarding, e.g. `ssh -L 8080:127.0.0.1:8080 user@<your-server>`), or set `web_server.host` and restart `mdns-sieve` to connect directly at `http://<your-server>:<port>`.

---

## Web Dashboard

`mdns-sieve` provides a responsive web interface (with dark and light mode themes) to inspect network activity in real time.

### Features

#### Live Dashboard & Network Traffic Graph
Displays real-time KPI counters and trend lines showing total, forwarded, partially forwarded, and dropped mDNS messages.

#### Message History Explorer
Provides a detailed, paginated log of received mDNS queries and responses:
* **Granular Dispositions**: Color-coded indicator dots (Forwarded, Partially Forwarded, Dropped) at both the packet level and individual question/resource-record level, with tooltips showing ingress and routed destination interfaces.
* **Expandable Packet Inspection**: Expand any message to inspect its individual questions and resource records (`Answer`, `Authority`, `Additional`), including decoded record data (`A`, `AAAA`, `PTR`, `SRV`, `TXT`, `CNAME`, `NS`, `NSEC`), TTLs, and copy-to-clipboard actions.
* **One-Click Rule Creation (`+ Rule`)**: Draft a filtering rule directly from any question or resource record row in Message History, pre-populated with its source interface, record section, and service/host name.
* **Multi-Facet Filtering**: Filter messages by query name, record name or data, source IP, ingress interface, destination interface, disposition, packet type, and time range.

#### SSDP Reflector & History Explorer
Optionally reflects SSDP discovery (`M-SEARCH`, `NOTIFY`, and unicast `200 OK` / `RESPONSE` replies) on `239.255.255.250:1900` across configured interfaces:
* **Rule-Based Filtering**: Filter SSDP traffic by `action` (`allow`/`deny`), `method` (`M-SEARCH`, `NOTIFY`, `RESPONSE`), `from`/`to` interfaces, and wildcard `st` / `usn` patterns.
* **SSDP History View**: Paginated log of SSDP packets with expandable header inspection (`ST`/`NT`, `USN`, `Location`), multi-facet filtering, and one-click `+ Rule` creation.

#### Visual Configuration Manager & Live Hot-Reload
Manage the entire `mdns-sieve` configuration directly from the **Configuration** tab in the Web GUI:
* **System Interface Discovery**: Auto-detects host network interfaces from `/sys/class/net` with live `UP`/`DOWN` status badges, alongside support for custom VLAN/bridge interface names.
* **Visual Filtering Rule Builder**: Create, edit, duplicate, and reorder rules via drag-and-drop or arrow controls with tag/chip editors for `services` and `hosts` wildcard patterns.
* **Raw YAML Preview & Import**: Inspect generated commented YAML, download a copy, or paste/edit raw YAML directly.
* **Atomic Persistence & Hot-Reload**: Saving writes an atomic `.bak` backup of the previous configuration file and hot-reloads interfaces, global policies, filtering rules, and database tracking in memory without restarting the daemon.

#### Telemetry & SQLite Persistence
When tracking is enabled, the daemon persists traffic metrics to an SQLite database (default: `/var/lib/mdns-sieve/responses.db`).
* **In-Memory Buffering**: The system records metrics in-memory first to minimize disk writes, periodically flushing batch messages and records.
* **Automated Pruning**: Telemetry history is pruned based on configurable `retention_days` and `max_records` limits to bound database growth.
* **Shutdown Handling**: Catches termination signals (`SIGINT` and `SIGTERM`) to flush all pending memory buffers to disk before exiting.

#### Stats Reset & Database Purging
GUI controls allowing users to reset dashboard counters and purge SQLite tracking history.

---

## Project Structure

This repository is organized as follows:
* `rs/` — Rust package (Core reflector daemon, internal JSON API, and embedded Web GUI).
  * `cargo.sh` — Docker wrapper script for building and running tests.
  * `build.rs` — Embeds version (`<tag>-r<rev>`) and git commit metadata at compile time.
  * `src/mdns/` — Custom binary mDNS parser with recursion pointer protection.
  * `src/ssdp/` — HTTPMU SSDP packet parser and cross-interface reflector (`239.255.255.250:1900`).
  * `src/config.rs` — YAML configuration rule validation, matching engine, and write-access checks.
  * `src/reflector.rs` — Linux `SO_BINDTODEVICE` isolated sockets and recovery event loop.
  * `src/database.rs` — SQLite DatabaseManager for metrics persistence and automated pruning.
  * `src/server.rs` — `axum` HTTP server providing stats, message history queries, and the embedded Web GUI.
  * `src/main.rs` — CLI entrypoint, configuration loading, and signal handling.
  * `static/` — Embedded frontend assets (`index.html`, `app.js`, `style.css`, `favicon.svg`).
* `pkg/apk/` — Alpine Linux packaging scripts, OpenRC init script, and Docker build wrapper.
* `pkg/openwrt/` — OpenWrt 25.12+ APKv3 packaging scripts, `procd` init script, capabilities file, `sysupgrade` keep file, and Docker build wrapper.
* `pkg/nfpm/` — `nfpm` configuration, `systemd` service unit, and scripts for `.deb` and `.rpm` packages.
* `.github/` — CI, release, and nightly build workflows plus release asset/installer generators.

---

## Building from Source

If you have a local Rust toolchain installed, you can compile natively:
```sh
cd rs/
cargo build --release
```

For cross-compilation (e.g., to `aarch64` targets like Raspberry Pi) using Docker:
```sh
./rs/cargo.sh build --release --target aarch64-unknown-linux-musl
```
