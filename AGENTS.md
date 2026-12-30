# AI Agent Instructions for mDNS Sieve

This file contains important context and commands to help AI agents work effectively on the `mdns-sieve` project. When opening a worktree for this project, you should review this file to understand the architecture and workflows.

## Project Structure
- `rs/`: Contains the core backend reflector daemon, SQLite database telemetry logic, and the embedded `axum` web GUI (Rust, with static frontend assets in `rs/static/`).
- `pkg/apk/`: Contains Alpine Linux packaging scripts (`APKBUILD`, `mdns-sieve.initd`) and Docker build configuration.
- `pkg/openwrt/`: Contains OpenWrt 25.12+ APKv3 packaging scripts (`build.sh`, `docker_build.sh`, `mdns-sieve.initd` for `procd`, `mdns-sieve.capabilities.json`, `mdns-sieve.keep`, `default-config.yaml`, and lifecycle scripts).
- `pkg/nfpm/`: Contains `nfpm` configuration, `systemd` service unit, lifecycle scripts, and Docker build wrapper for `.deb` and `.rpm` packages.
- `.github/`: Contains CI/release workflows (`workflows/`) and release asset/installer scripts (`scripts/`).
- `.local/`: Used for local configurations, mock environments, and deployment scripts (e.g., `deploy.sh`). This is not checked in.

## Common Workflows

### Building, Testing & Packaging
Always use `./rs/cargo.sh` for Cargo commands rather than invoking `cargo` directly in `rs/`. Versions for both the daemon/GUI (`rs/build.rs` + `rs/cargo.sh`) and packages are derived from `git describe --tags --match 'v*' --long` (with a `0.0.0-r<commit_count>` fallback before any `v*` tag).
```bash
# Run unit tests
./rs/cargo.sh test

# Compile static Rust binary for target arch (using messense/rust-musl-cross)
./rs/cargo.sh build --release --target <target-triple>

# Package Alpine APKs using Docker (supports optional -k <private-key> for abuild signing)
./pkg/apk/docker_build.sh [-k <path-to-privkey>] -a <architecture> -o <output-dir> <path-to-binary>

# Package OpenWrt 25.12+ APKv3 using Docker (supports optional -k <private-key> for apk mkpkg signing)
./pkg/openwrt/docker_build.sh [-k <path-to-privkey>] -a <architecture> -o <output-dir> <path-to-binary>

# Package .deb and .rpm packages using Docker (goreleaser/nfpm)
./pkg/nfpm/docker_build.sh -a <architecture> -o <output-dir> <path-to-binary>
```

### GitHub Actions CI / Release
Automated testing, cross-compilation, and packaging workflows are defined in `.github/workflows/`:
- `_build.yml`: Reusable workflow (`workflow_call`, `fetch-depth: 0` for `git describe`) that runs `./rs/cargo.sh test` and builds/packages `x86_64` and `aarch64` `.tar.gz`, Alpine `.apk`, OpenWrt `.openwrt.<arch>.apk`, `.deb`, and `.rpm` artifacts plus the `.rsa.pub` signing key.
- `release.yml`: Triggered manually via `workflow_dispatch` or on version tags (`v*`); generates `install.sh`, a Markdown Downloads table, and Draft GitHub Releases when a tag is pushed.
- `nightly.yml`: Triggered daily at `02:00 UTC` (skipping if `main` has no new commits since the `nightly` tag) or manually via `workflow_dispatch`; removes stale assets, generates `install.sh` and the Downloads table, and updates the rolling `nightly` tag and prerelease (`make_latest: false`).
- Uses `PACKAGING_RSA_KEY` secret if configured in GitHub repository secrets, falling back to ephemeral keys if omitted.

## Architecture Notes

### Database Persistence & Telemetry Tracking
- The reflector acts as an mDNS repeater and filter, persisting metrics into an SQLite database (by default at `/var/lib/mdns-sieve/responses.db` containing `messages`, `message_items`, `ssdp_messages`, `global_stats`, and `hourly_stats` tables).
- `hourly_stats` stores clock-aligned hourly mDNS/SSDP disposition counters pruned strictly by `retention_days` (unaffected by `max_records`), with a bounded in-memory fallback when `tracking.enabled` is false.
- The system catches `SIGINT` and `SIGTERM` signals to cleanly flush databases and exit.
- Tracking logic is contained in `rs/src/database.rs`.
- Memory buffers are periodically flushed to the database and pruned based on `retention_days` and `max_records`. When writing unit tests with mock timestamps, always use current times rather than older epoch constants to prevent records from being immediately pruned by the retention manager.

### Command API & Embedded GUI
- The daemon features an embedded web server running on `axum` (`rs/src/server.rs`) which exposes both the JSON API and the dashboard GUI.
- `/api/stats`: Returns aggregated global packet counts for mDNS (`data`) and SSDP (`ssdp`, plus `ssdp_enabled`) (`total`, `forwarded`, `partially_forwarded`, `dropped`), `tracking_enabled`, `retention_days`, configured interfaces, daemon version, and commit information.
- `/api/stats/history`: Returns zero-filled historical mDNS and SSDP buckets from the earliest recorded hour within the requested `hours` window (capped by `retention_days * 24`), auto-rolled up to 1h / 6h / 24h using `tz_offset_minutes`, with the live current-hour/window overlay (`is_live: true`).
- `/api/history`: Returns paginated message history with per-question and per-resource-record items, supporting comma-separated multi-select filters for ingress interface, destination interface, disposition, and packet type, plus query/response/content search, source IP, and time range.
- `/api/ssdp/history`: Returns paginated SSDP message history (`items`, `total`, `page`, `limit`, `total_pages`, `interfaces`), supporting `content_search` (`st`/`usn`), `src_ip`, comma-separated multi-select filters for `src_interface`, `dst_interface`, `disposition`, and `method`, and time range.
- `/api/clear` (POST): Independently resets statistics and history using `clear_global` (default `true`), `clear_hourly` (default `true`), and `clear_tracking` (default `false`). Passing `{"clear_tracking": true}` purges message history database tables and active memory buffers.
- `/api/config` (GET / POST): Reads or updates the active daemon configuration (`AppConfigData` or raw YAML, returning `config_writable` and `bound_web_server`). When writable, writes an atomic `.bak` backup before saving to the YAML file; when read-only (`config_writable: false`), hot-reloads in memory without writing to disk. Updates are broadcast to `Reflector`, `SsdpReflector`, and `CommandServerManager` via a `tokio::sync::watch` channel.
- `/api/interfaces` (GET): Scans `/sys/class/net` for system network interfaces and operational states (`up`/`down`) alongside currently configured interfaces.
