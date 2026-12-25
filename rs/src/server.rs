use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use axum::{
    extract::{State, Query},
    routing::{get, post},
    Router, Json, response::{Html, IntoResponse},
    http::header,
};

use serde_json::{Value, json};
use crate::database::{
    DatabaseManager, Disposition, HourlyStatsCounts, HourlyStatsRow, MessageRecord,
    HistoryFilterParams, SsdpHistoryFilterParams,
};
use crate::config::{
    AppConfig, AppConfigData, WebServerConfig, TrackingConfig, discover_system_interfaces,
};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub(crate) fn floor_to_hour(unix_secs: i64) -> i64 {
    unix_secs.div_euclid(3600) * 3600
}

fn default_true() -> bool {
    true
}

pub struct FlushTask {
    db: DatabaseManager,
    messages: Vec<MessageRecord>,
    stats: (u64, u64, u64, u64),
    ssdp_stats: (u64, u64, u64, u64),
    hourly_buckets: Vec<HourlyStatsRow>,
    prune_params: Option<(u32, usize)>,
}

impl FlushTask {
    pub fn execute(self) {
        if !self.messages.is_empty() {
            self.db.batch_insert_messages(&self.messages);
        }
        let (total, forwarded, partially_forwarded, dropped) = self.stats;
        let (s_total, s_forwarded, s_partially_forwarded, s_dropped) = self.ssdp_stats;
        self.db.save_global_stats(
            total,
            forwarded,
            partially_forwarded,
            dropped,
            s_total,
            s_forwarded,
            s_partially_forwarded,
            s_dropped,
        );
        if !self.hourly_buckets.is_empty() {
            self.db.save_hourly_buckets(&self.hourly_buckets);
        }
        if let Some((retention_days, max_records)) = self.prune_params {
            self.db.prune_old_records(retention_days, max_records);
        }
    }
}

pub struct CommandServerManager {
    config_server: Option<WebServerConfig>,
    bound_web_server: Option<WebServerConfig>,
    tracking_config: Option<TrackingConfig>,
    configured_interfaces: Vec<String>,
    config_path: Option<String>,
    config_data: Option<AppConfigData>,
    config_tx: Option<tokio::sync::watch::Sender<Arc<AppConfig>>>,
    config_writable: bool,

    pub stats_total: u64,
    pub stats_forwarded: u64,
    pub stats_partially_forwarded: u64,
    pub stats_dropped: u64,

    pub ssdp_stats_total: u64,
    pub ssdp_stats_forwarded: u64,
    pub ssdp_stats_partially_forwarded: u64,
    pub ssdp_stats_dropped: u64,

    pub db_manager: Option<DatabaseManager>,
    db_buffer_messages: Vec<MessageRecord>,
    last_flush_time: f64,
    current_hour_ts: i64,
    current_hour_stats: HourlyStatsCounts,
    hourly_buckets: BTreeMap<i64, HourlyStatsCounts>,
}

impl CommandServerManager {
    pub fn new(
        config_server: Option<WebServerConfig>,
        tracking_config: Option<TrackingConfig>,
        configured_interfaces: Vec<String>,
    ) -> Self {
        let mut db_manager = None;
        let mut stats_total = 0;
        let mut stats_forwarded = 0;
        let mut stats_partially_forwarded = 0;
        let mut stats_dropped = 0;
        let mut ssdp_stats_total = 0;
        let mut ssdp_stats_forwarded = 0;
        let mut ssdp_stats_partially_forwarded = 0;
        let mut ssdp_stats_dropped = 0;
        let current_hour_ts = floor_to_hour(now_unix_secs());
        let mut current_hour_stats = HourlyStatsCounts::default();

        if let Some(ref tc) = tracking_config {
            if tc.enabled {
                let db = DatabaseManager::new(&tc.db_path);
                let ((t, f, pf, d), (st, sf, spf, sd)) = db.load_global_stats();
                stats_total = t;
                stats_forwarded = f;
                stats_partially_forwarded = pf;
                stats_dropped = d;
                ssdp_stats_total = st;
                ssdp_stats_forwarded = sf;
                ssdp_stats_partially_forwarded = spf;
                ssdp_stats_dropped = sd;
                current_hour_stats = db.load_hourly_bucket(current_hour_ts).unwrap_or_default();
                db_manager = Some(db);
            }
        }

        Self {
            bound_web_server: config_server.clone(),
            config_server,
            tracking_config,
            configured_interfaces,
            config_path: None,
            config_data: None,
            config_tx: None,
            config_writable: true,
            stats_total,
            stats_forwarded,
            stats_partially_forwarded,
            stats_dropped,
            ssdp_stats_total,
            ssdp_stats_forwarded,
            ssdp_stats_partially_forwarded,
            ssdp_stats_dropped,
            db_manager,
            db_buffer_messages: Vec::new(),
            last_flush_time: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64(),
            current_hour_ts,
            current_hour_stats,
            hourly_buckets: BTreeMap::new(),
        }
    }

    pub fn effective_retention_days(&self) -> u32 {
        self.tracking_config
            .as_ref()
            .map(|tc| tc.effective_retention_days().max(1))
            .unwrap_or(7)
    }

    pub fn is_tracking_enabled(&self) -> bool {
        self.tracking_config.as_ref().map(|tc| tc.enabled).unwrap_or(false) && self.db_manager.is_some()
    }

    fn prune_in_memory_hourly(&mut self) {
        let cutoff = self.current_hour_ts - (self.effective_retention_days() as i64 * 86400);
        self.hourly_buckets.retain(|&ts, _| ts >= cutoff);
    }

    pub fn rollover_hour_if_needed(&mut self, now_secs: i64) {
        let now_hour = floor_to_hour(now_secs);
        if now_hour > self.current_hour_ts {
            if !self.current_hour_stats.is_empty() {
                self.hourly_buckets.insert(self.current_hour_ts, self.current_hour_stats);
            }
            self.current_hour_ts = now_hour;
            self.current_hour_stats = HourlyStatsCounts::default();
            if self.db_manager.is_none() {
                self.prune_in_memory_hourly();
            }
        }
    }

    pub fn set_config_context(
        &mut self,
        config_path: String,
        config_data: AppConfigData,
        config_tx: tokio::sync::watch::Sender<Arc<AppConfig>>,
    ) {
        self.config_writable = crate::config::is_config_writable(&config_path);
        self.config_path = Some(config_path);
        self.config_data = Some(config_data);
        self.config_tx = Some(config_tx);
    }

    pub fn is_restart_required(&self) -> bool {
        match (&self.bound_web_server, &self.config_server) {
            (Some(bound), Some(current)) => bound.host != current.host || bound.port != current.port,
            _ => false,
        }
    }

    pub fn current_config_data(&self) -> AppConfigData {
        if let Some(ref data) = self.config_data {
            data.clone()
        } else {
            AppConfigData {
                interfaces: self.configured_interfaces.clone(),
                default_action: "drop".to_string(),
                rewrite_mixed_packets: false,
                forward_known_answers: false,
                web_server: self.config_server.clone(),
                tracking: self.tracking_config.clone(),
                rules: Vec::new(),
                ssdp: None,
            }
        }
    }

    pub fn apply_updated_config(
        &mut self,
        mut new_data: AppConfigData,
    ) -> Result<(AppConfigData, String, bool), String> {
        // Prevent locking out the Web GUI by ensuring web_server remains enabled
        match new_data.web_server {
            Some(ref mut ws) => {
                ws.disabled = false;
            }
            None => {
                if let Some(ref existing_ws) = self.config_server {
                    let mut ws = existing_ws.clone();
                    ws.disabled = false;
                    new_data.web_server = Some(ws);
                } else {
                    new_data.web_server = Some(WebServerConfig::default());
                }
            }
        }

        new_data.normalize();
        new_data.validate()?;

        let yaml_str = if let Some(ref path) = self.config_path {
            if self.config_writable {
                new_data.save_to_file(path)?
            } else {
                new_data.to_commented_yaml()?
            }
        } else {
            new_data.to_commented_yaml()?
        };

        // Flush existing buffer before reconfiguring database tracking
        self.rollover_hour_if_needed(now_unix_secs());
        self.flush_stats(true);

        let old_db_opt = self.db_manager.clone();
        let old_db_path = self.tracking_config.as_ref().map(|tc| tc.db_path.as_str());
        let old_retention_days = self.effective_retention_days();
        match &new_data.tracking {
            Some(tc) if tc.enabled => {
                let need_new_db = self.db_manager.is_none() || old_db_path != Some(tc.db_path.as_str());
                if need_new_db {
                    let db = DatabaseManager::new(&tc.db_path);
                    if old_db_opt.is_none() {
                        if let Some(existing) = db.load_hourly_bucket(self.current_hour_ts) {
                            self.current_hour_stats.add_assign(&existing);
                        }
                    } else {
                        self.hourly_buckets.clear();
                        self.current_hour_stats = db.load_hourly_bucket(self.current_hour_ts).unwrap_or_default();
                    }
                    self.db_manager = Some(db);
                }
            }
            _ => {
                if let Some(old_db) = old_db_opt {
                    let cutoff = self.current_hour_ts - (old_retention_days as i64 * 86400);
                    for row in old_db.query_hourly_stats(cutoff) {
                        if row.hour_ts < self.current_hour_ts {
                            self.hourly_buckets.insert(row.hour_ts, row.counts);
                        }
                    }
                }
                self.db_manager = None;
                self.db_buffer_messages.clear();
            }
        }

        self.tracking_config = new_data.tracking.clone();
        self.configured_interfaces = new_data.interfaces.clone();
        self.config_server = new_data.web_server.clone();
        self.config_data = Some(new_data.clone());
        if self.db_manager.is_none() {
            self.prune_in_memory_hourly();
        }

        if let Some(ref tx) = self.config_tx {
            let new_app_cfg = Arc::new(AppConfig::from_data(&new_data));
            let _ = tx.send(new_app_cfg);
        }

        // Trigger immediate prune if tracking is enabled with new limits
        self.flush_stats(true);

        let restart_required = self.is_restart_required();
        Ok((new_data, yaml_str, restart_required))
    }

    pub fn record_message_deferred(&mut self, record: MessageRecord) -> Option<FlushTask> {
        let web_enabled = self.config_server.as_ref().map(|c| !c.disabled).unwrap_or(true);
        let tracking_enabled = self.tracking_config.as_ref().map(|c| c.enabled).unwrap_or(false);

        if web_enabled || tracking_enabled {
            self.rollover_hour_if_needed(now_unix_secs());
            self.stats_total += 1;
            self.current_hour_stats.mdns_total += 1;
            if record.disposition == Disposition::Forwarded as u8 {
                self.stats_forwarded += 1;
                self.current_hour_stats.mdns_forwarded += 1;
            } else if record.disposition == Disposition::PartiallyForwarded as u8 {
                self.stats_partially_forwarded += 1;
                self.current_hour_stats.mdns_partially_forwarded += 1;
            } else {
                self.stats_dropped += 1;
                self.current_hour_stats.mdns_dropped += 1;
            }
        }

        if tracking_enabled && self.db_manager.is_some() {
            self.db_buffer_messages.push(record);
            let force_flush = self.db_buffer_messages.len() >= 200;
            return self.prepare_flush_task(force_flush, true);
        }
        None
    }

    pub fn record_ssdp_stats(&mut self, disposition: u8) -> Option<FlushTask> {
        let web_enabled = self.config_server.as_ref().map(|c| !c.disabled).unwrap_or(true);
        let tracking_enabled = self.tracking_config.as_ref().map(|c| c.enabled).unwrap_or(false);

        if web_enabled || tracking_enabled {
            self.rollover_hour_if_needed(now_unix_secs());
            self.ssdp_stats_total += 1;
            self.current_hour_stats.ssdp_total += 1;
            match disposition {
                0 => {
                    self.ssdp_stats_forwarded += 1;
                    self.current_hour_stats.ssdp_forwarded += 1;
                }
                1 => {
                    self.ssdp_stats_partially_forwarded += 1;
                    self.current_hour_stats.ssdp_partially_forwarded += 1;
                }
                _ => {
                    self.ssdp_stats_dropped += 1;
                    self.current_hour_stats.ssdp_dropped += 1;
                }
            }
        }

        if tracking_enabled && self.db_manager.is_some() {
            return self.prepare_flush_task(false, true);
        }
        None
    }

    pub fn prepare_flush_task(&mut self, force: bool, include_prune: bool) -> Option<FlushTask> {
        self.rollover_hour_if_needed(now_unix_secs());
        let (retention_days, max_records, flush_interval) = match &self.tracking_config {
            Some(c) if c.enabled => (c.effective_retention_days(), c.effective_max_records(), c.flush_interval_seconds),
            _ => return None,
        };
        let db = self.db_manager.as_ref()?.clone();

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        if !force && (now - self.last_flush_time) < (flush_interval as f64) {
            return None;
        }
        self.last_flush_time = now;

        let messages = std::mem::take(&mut self.db_buffer_messages);
        let mut hourly_buckets: Vec<HourlyStatsRow> = std::mem::take(&mut self.hourly_buckets)
            .into_iter()
            .map(|(hour_ts, counts)| HourlyStatsRow { hour_ts, counts })
            .collect();
        if !self.current_hour_stats.is_empty() {
            hourly_buckets.push(HourlyStatsRow {
                hour_ts: self.current_hour_ts,
                counts: self.current_hour_stats,
            });
        }

        let stats = (
            self.stats_total,
            self.stats_forwarded,
            self.stats_partially_forwarded,
            self.stats_dropped,
        );
        let ssdp_stats = (
            self.ssdp_stats_total,
            self.ssdp_stats_forwarded,
            self.ssdp_stats_partially_forwarded,
            self.ssdp_stats_dropped,
        );
        let prune_params = if include_prune {
            Some((retention_days, max_records))
        } else {
            None
        };

        Some(FlushTask {
            db,
            messages,
            stats,
            ssdp_stats,
            hourly_buckets,
            prune_params,
        })
    }

    pub fn flush_stats(&mut self, force: bool) {
        if let Some(task) = self.prepare_flush_task(force, true) {
            task.execute();
        }
    }

    pub fn process_command(&mut self, payload: &Value) -> Value {
        let cmd = match payload.get("command").and_then(|v| v.as_str()) {
            Some(c) => c,
            None => return json!({"status": "error", "error": "Missing 'command' key"}),
        };

        match cmd {
            "stats" => {
                self.rollover_hour_if_needed(now_unix_secs());
                let ssdp_enabled = self
                    .config_data
                    .as_ref()
                    .and_then(|c| c.ssdp.as_ref())
                    .map(|s| s.enabled)
                    .unwrap_or(false);
                json!({
                    "status": "ok",
                    "data": {
                        "total": self.stats_total,
                        "forwarded": self.stats_forwarded,
                        "partially_forwarded": self.stats_partially_forwarded,
                        "dropped": self.stats_dropped,
                    },
                    "ssdp": {
                        "total": self.ssdp_stats_total,
                        "forwarded": self.ssdp_stats_forwarded,
                        "partially_forwarded": self.ssdp_stats_partially_forwarded,
                        "dropped": self.ssdp_stats_dropped,
                    },
                    "ssdp_enabled": ssdp_enabled,
                    "tracking_enabled": self.is_tracking_enabled(),
                    "retention_days": self.effective_retention_days(),
                    "interfaces": self.configured_interfaces,
                    "version": env!("MDNS_SIEVE_FULL_VERSION"),
                    "commit": env!("MDNS_SIEVE_COMMIT")
                })
            }
            "clear" => {
                let clear_global = payload.get("clear_global").and_then(|v| v.as_bool()).unwrap_or(true);
                let clear_hourly = payload.get("clear_hourly").and_then(|v| v.as_bool()).unwrap_or(true);
                let clear_tracking = payload.get("clear_tracking").and_then(|v| v.as_bool()).unwrap_or(false);
                if clear_global {
                    self.stats_total = 0;
                    self.stats_forwarded = 0;
                    self.stats_partially_forwarded = 0;
                    self.stats_dropped = 0;
                    self.ssdp_stats_total = 0;
                    self.ssdp_stats_forwarded = 0;
                    self.ssdp_stats_partially_forwarded = 0;
                    self.ssdp_stats_dropped = 0;
                }
                if clear_hourly {
                    self.current_hour_stats = HourlyStatsCounts::default();
                    self.hourly_buckets.clear();
                }
                if clear_tracking {
                    self.db_buffer_messages.clear();
                }
                if let Some(db) = &self.db_manager {
                    if clear_global {
                        db.save_global_stats(0, 0, 0, 0, 0, 0, 0, 0);
                    }
                    if clear_hourly {
                        db.clear_hourly_stats();
                    }
                    if clear_tracking {
                        db.clear_tracking_data();
                    }
                }
                json!({"status": "ok"})
            }
            _ => json!({"status": "error", "error": "Unknown command"}),
        }
    }
}

pub fn build_router(manager: Arc<Mutex<CommandServerManager>>) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/index.html", get(serve_index))
        .route("/app.js", get(serve_app_js))
        .route("/style.css", get(serve_style_css))
        .route("/favicon.svg", get(serve_favicon))
        .route("/api/stats", get(api_stats))
        .route("/api/stats/history", get(api_stats_history))
        .route("/api/history", get(api_history))
        .route("/api/ssdp/history", get(api_ssdp_history))
        .route("/api/clear", post(api_clear))
        .route("/api/config", get(api_get_config).post(api_save_config))
        .route("/api/interfaces", get(api_get_interfaces))
        .with_state(manager)
}

pub async fn run_command_server(manager: Arc<Mutex<CommandServerManager>>, host: String, port: u16) {
    let app = build_router(manager);

    let addr = format!("{}:{}", host, port);
    let listener = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind Web Server: {}", e);
            return;
        }
    };
    
    println!("Web GUI listening on http://{}", addr);
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("Web server error: {}", e);
    }
}

async fn serve_index() -> impl IntoResponse {
    Html(include_str!("../static/index.html"))
}

async fn serve_app_js() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/javascript")], include_str!("../static/app.js"))
}

async fn serve_style_css() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css")], include_str!("../static/style.css"))
}

async fn serve_favicon() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/svg+xml")], include_str!("../static/favicon.svg"))
}

#[derive(serde::Deserialize)]
struct SsdpHistoryQuery {
    page: Option<usize>,
    limit: Option<usize>,
    content_search: Option<String>,
    src_ip: Option<String>,
    src_interface: Option<String>,
    dst_interface: Option<String>,
    disposition: Option<String>,
    method: Option<String>,
    from_time: Option<f64>,
    to_time: Option<f64>,
}

async fn api_ssdp_history(
    State(mgr): State<Arc<Mutex<CommandServerManager>>>,
    Query(params): Query<SsdpHistoryQuery>,
) -> Json<Value> {
    let page = params.page.unwrap_or(1).max(1);
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let (db_opt, interfaces) = {
        let mgr_guard = mgr.lock().await;
        let mut ifaces = mgr_guard.configured_interfaces.clone();
        if let Some(ref cfg) = mgr_guard.config_data {
            if let Some(ref ssdp) = cfg.ssdp {
                for iface in &ssdp.interfaces {
                    if !ifaces.contains(iface) {
                        ifaces.push(iface.clone());
                    }
                }
            }
        }
        (mgr_guard.db_manager.clone(), ifaces)
    };
    if let Some(db) = db_opt {
        let filters = SsdpHistoryFilterParams {
            page: Some(page),
            limit: Some(limit),
            content_search: params.content_search,
            src_ip: params.src_ip,
            src_interface: params.src_interface,
            dst_interface: params.dst_interface,
            disposition: params.disposition,
            method: params.method,
            from_time: params.from_time,
            to_time: params.to_time,
        };
        let (items, total) = tokio::task::spawn_blocking(move || db.get_ssdp_history(&filters))
            .await
            .unwrap_or_default();
        let total_pages = if total == 0 { 1 } else { (total + limit - 1) / limit };
        Json(serde_json::json!({
            "status": "ok",
            "data": {
                "items": items,
                "total": total,
                "page": page,
                "limit": limit,
                "total_pages": total_pages,
                "interfaces": interfaces
            }
        }))
    } else {
        Json(serde_json::json!({
            "status": "error",
            "error": "Database tracking is disabled"
        }))
    }
}

#[derive(serde::Deserialize)]
pub struct StatsHistoryQuery {
    pub hours: Option<u32>,
    pub tz_offset_minutes: Option<i32>,
}

fn build_stats_history_response(
    tracking_enabled: bool,
    retention_days: u32,
    current_hour_ts: i64,
    current_hour_stats: HourlyStatsCounts,
    in_memory_buckets: &BTreeMap<i64, HourlyStatsCounts>,
    db_rows: Vec<HourlyStatsRow>,
    earliest_db_ts: Option<i64>,
    requested_hours: Option<u32>,
    tz_offset_minutes: Option<i32>,
) -> Value {
    let max_hours = retention_days.saturating_mul(24).max(1);
    let effective_hours = requested_hours.unwrap_or(max_hours).clamp(1, max_hours);
    let window_start_hour = current_hour_ts - ((effective_hours as i64 - 1) * 3600);
    let tz_offset_secs = (tz_offset_minutes.unwrap_or(0).clamp(-840, 840) as i64) * 60;

    let mut merged: BTreeMap<i64, HourlyStatsCounts> = BTreeMap::new();
    for row in db_rows {
        if row.hour_ts >= window_start_hour && row.hour_ts <= current_hour_ts {
            merged.insert(row.hour_ts, row.counts);
        }
    }
    for (&ts, &counts) in in_memory_buckets {
        if ts >= window_start_hour && ts <= current_hour_ts {
            merged.insert(ts, counts);
        }
    }
    merged.insert(current_hour_ts, current_hour_stats);

    let mut first_recorded_hour = earliest_db_ts;
    for (&ts, counts) in in_memory_buckets {
        if !counts.is_empty() {
            first_recorded_hour = Some(first_recorded_hour.map_or(ts, |cur| cur.min(ts)));
            break;
        }
    }
    if !current_hour_stats.is_empty() {
        first_recorded_hour = Some(first_recorded_hour.map_or(current_hour_ts, |cur| cur.min(current_hour_ts)));
    }
    let first_recorded_hour = first_recorded_hour.unwrap_or(current_hour_ts);

    let span_start = first_recorded_hour.max(window_start_hour).min(current_hour_ts);
    let total_hourly_span = ((current_hour_ts - span_start) / 3600) + 1;
    let bucket_seconds: i64 = if total_hourly_span <= 168 {
        3600
    } else if total_hourly_span <= 720 {
        21600
    } else {
        86400
    };

    let mut rolled: BTreeMap<i64, HourlyStatsCounts> = BTreeMap::new();
    let mut range_totals = HourlyStatsCounts::default();

    let mut h = span_start;
    while h <= current_hour_ts {
        let counts = merged.get(&h).copied().unwrap_or_default();
        let bucket_start = if bucket_seconds == 3600 {
            h
        } else {
            let local_ts = h - tz_offset_secs;
            local_ts.div_euclid(bucket_seconds) * bucket_seconds + tz_offset_secs
        };
        rolled.entry(bucket_start).or_default().add_assign(&counts);
        range_totals.add_assign(&counts);
        h += 3600;
    }

    let buckets: Vec<Value> = rolled
        .into_iter()
        .map(|(bucket_start, c)| {
            let end_ts = bucket_start + bucket_seconds;
            let is_live = bucket_start <= current_hour_ts && current_hour_ts < end_ts;
            json!({
                "timestamp": bucket_start,
                "end_timestamp": end_ts,
                "is_live": is_live,
                "mdns": {
                    "total": c.mdns_total,
                    "forwarded": c.mdns_forwarded,
                    "partially_forwarded": c.mdns_partially_forwarded,
                    "dropped": c.mdns_dropped,
                },
                "ssdp": {
                    "total": c.ssdp_total,
                    "forwarded": c.ssdp_forwarded,
                    "partially_forwarded": c.ssdp_partially_forwarded,
                    "dropped": c.ssdp_dropped,
                }
            })
        })
        .collect();

    json!({
        "status": "ok",
        "data": {
            "tracking_enabled": tracking_enabled,
            "retention_days": retention_days,
            "effective_hours": effective_hours,
            "bucket_seconds": bucket_seconds,
            "current_hour_ts": current_hour_ts,
            "totals": {
                "mdns": {
                    "total": range_totals.mdns_total,
                    "forwarded": range_totals.mdns_forwarded,
                    "partially_forwarded": range_totals.mdns_partially_forwarded,
                    "dropped": range_totals.mdns_dropped,
                },
                "ssdp": {
                    "total": range_totals.ssdp_total,
                    "forwarded": range_totals.ssdp_forwarded,
                    "partially_forwarded": range_totals.ssdp_partially_forwarded,
                    "dropped": range_totals.ssdp_dropped,
                }
            },
            "buckets": buckets
        }
    })
}

async fn api_stats_history(
    State(manager): State<Arc<Mutex<CommandServerManager>>>,
    Query(query): Query<StatsHistoryQuery>,
) -> Json<Value> {
    let (tracking_enabled, retention_days, current_hour_ts, current_hour_stats, in_memory_buckets, db_opt) = {
        let mut mgr = manager.lock().await;
        mgr.rollover_hour_if_needed(now_unix_secs());
        (
            mgr.is_tracking_enabled(),
            mgr.effective_retention_days(),
            mgr.current_hour_ts,
            mgr.current_hour_stats,
            mgr.hourly_buckets.clone(),
            mgr.db_manager.clone(),
        )
    };

    let max_hours = retention_days.saturating_mul(24).max(1);
    let effective_hours = query.hours.unwrap_or(max_hours).clamp(1, max_hours);
    let window_start_hour = current_hour_ts - ((effective_hours as i64 - 1) * 3600);

    let resp = if let Some(db) = db_opt {
        tokio::task::spawn_blocking(move || {
            let earliest_db_ts = db.earliest_hourly_timestamp();
            let db_rows = db.query_hourly_stats(window_start_hour);
            build_stats_history_response(
                tracking_enabled,
                retention_days,
                current_hour_ts,
                current_hour_stats,
                &in_memory_buckets,
                db_rows,
                earliest_db_ts,
                query.hours,
                query.tz_offset_minutes,
            )
        })
        .await
        .unwrap_or_else(|e| json!({"status": "error", "error": format!("Failed to query hourly stats: {}", e)}))
    } else {
        build_stats_history_response(
            tracking_enabled,
            retention_days,
            current_hour_ts,
            current_hour_stats,
            &in_memory_buckets,
            Vec::new(),
            None,
            query.hours,
            query.tz_offset_minutes,
        )
    };

    Json(resp)
}

async fn api_stats(State(manager): State<Arc<Mutex<CommandServerManager>>>) -> Json<Value> {
    let mut mgr = manager.lock().await;
    Json(mgr.process_command(&json!({"command": "stats"})))
}

#[derive(serde::Deserialize)]
pub struct ClearCommandBody {
    #[serde(default = "default_true")]
    clear_global: bool,
    #[serde(default = "default_true")]
    clear_hourly: bool,
    #[serde(default)]
    clear_tracking: bool,
}

async fn api_clear(
    State(manager): State<Arc<Mutex<CommandServerManager>>>,
    axum::extract::Json(body): axum::extract::Json<ClearCommandBody>,
) -> Json<Value> {
    let clear_global = body.clear_global;
    let clear_hourly = body.clear_hourly;
    let clear_tracking = body.clear_tracking;
    let db_opt = {
        let mut mgr = manager.lock().await;
        if clear_global {
            mgr.stats_total = 0;
            mgr.stats_forwarded = 0;
            mgr.stats_partially_forwarded = 0;
            mgr.stats_dropped = 0;
            mgr.ssdp_stats_total = 0;
            mgr.ssdp_stats_forwarded = 0;
            mgr.ssdp_stats_partially_forwarded = 0;
            mgr.ssdp_stats_dropped = 0;
        }
        if clear_hourly {
            mgr.current_hour_stats = HourlyStatsCounts::default();
            mgr.hourly_buckets.clear();
        }
        if clear_tracking {
            mgr.db_buffer_messages.clear();
        }
        mgr.db_manager.clone()
    };

    if let Some(db) = db_opt {
        let _ = tokio::task::spawn_blocking(move || {
            if clear_global {
                db.save_global_stats(0, 0, 0, 0, 0, 0, 0, 0);
            }
            if clear_hourly {
                db.clear_hourly_stats();
            }
            if clear_tracking {
                db.clear_tracking_data();
            }
        }).await;
    }

    Json(json!({"status": "ok"}))
}

#[derive(serde::Deserialize)]
pub struct HistoryQueryRequest {
    pub page: Option<usize>,
    pub limit: Option<usize>,
    pub src_ip: Option<String>,
    pub src_interface: Option<String>,
    pub dst_interface: Option<String>,
    pub disposition: Option<String>,
    pub packet_type: Option<String>,
    pub query_search: Option<String>,
    pub response_search: Option<String>,
    pub content_search: Option<String>,
    pub from_time: Option<f64>,
    pub to_time: Option<f64>,
}

async fn api_history(
    State(manager): State<Arc<Mutex<CommandServerManager>>>,
    Query(query): Query<HistoryQueryRequest>,
) -> Json<Value> {
    let (db_opt, flush_task, interfaces) = {
        let mut mgr = manager.lock().await;
        let flush_task = mgr.prepare_flush_task(true, false);
        (mgr.db_manager.clone(), flush_task, mgr.configured_interfaces.clone())
    };

    if let Some(db) = db_opt {
        let filters = HistoryFilterParams {
            page: query.page,
            limit: query.limit,
            src_ip: query.src_ip,
            src_interface: query.src_interface,
            dst_interface: query.dst_interface,
            disposition: query.disposition,
            packet_type: query.packet_type,
            query_search: query.query_search,
            response_search: query.response_search,
            content_search: query.content_search,
            from_time: query.from_time,
            to_time: query.to_time,
        };
        let page = filters.page.unwrap_or(1).max(1);
        let limit = filters.limit.unwrap_or(50).clamp(1, 200);

        let query_res = tokio::task::spawn_blocking(move || {
            if let Some(task) = flush_task {
                task.execute();
            }
            db.query_messages(&filters)
        }).await;

        let (records, total) = query_res.unwrap_or_else(|_| (Vec::new(), 0));
        let total_pages = if total == 0 { 1 } else { (total + limit - 1) / limit };

        Json(json!({
            "status": "ok",
            "data": {
                "records": records,
                "total": total,
                "page": page,
                "limit": limit,
                "total_pages": total_pages,
                "interfaces": interfaces,
            }
        }))
    } else {
        Json(json!({
            "status": "error",
            "error": "Database tracking is disabled"
        }))
    }
}

async fn api_get_config(State(manager): State<Arc<Mutex<CommandServerManager>>>) -> Json<Value> {
    let mgr = manager.lock().await;
    let cfg_data = mgr.current_config_data();
    let yaml = cfg_data.to_commented_yaml().unwrap_or_default();
    let restart_required = mgr.is_restart_required();
    let config_path = mgr.config_path.clone().unwrap_or_else(|| "/etc/mdns-sieve.yaml".to_string());
    let bound_web_server = mgr.bound_web_server.clone();
    let config_writable = mgr.config_writable;

    Json(json!({
        "status": "ok",
        "data": {
            "config": cfg_data,
            "yaml": yaml,
            "config_path": config_path,
            "config_writable": config_writable,
            "restart_required": restart_required,
            "bound_web_server": bound_web_server,
        }
    }))
}

async fn api_save_config(
    State(manager): State<Arc<Mutex<CommandServerManager>>>,
    axum::extract::Json(payload): axum::extract::Json<Value>,
) -> Json<Value> {
    let parsed_config: Result<AppConfigData, String> = if let Some(yaml_str) = payload.get("yaml").and_then(|v| v.as_str()) {
        AppConfigData::from_yaml_str(yaml_str)
    } else if let Some(cfg_val) = payload.get("config") {
        serde_json::from_value::<AppConfigData>(cfg_val.clone())
            .map_err(|e| format!("Invalid configuration JSON: {}", e))
    } else {
        serde_json::from_value::<AppConfigData>(payload)
            .map_err(|e| format!("Invalid configuration payload: {}", e))
    };

    let new_data = match parsed_config {
        Ok(c) => c,
        Err(err) => {
            return Json(json!({
                "status": "error",
                "error": err,
            }));
        }
    };

    let mut mgr = manager.lock().await;
    match mgr.apply_updated_config(new_data) {
        Ok((updated_cfg, yaml, restart_required)) => {
            let config_path = mgr.config_path.clone().unwrap_or_else(|| "/etc/mdns-sieve.yaml".to_string());
            let bound_web_server = mgr.bound_web_server.clone();
            let config_writable = mgr.config_writable;
            Json(json!({
                "status": "ok",
                "data": {
                    "config": updated_cfg,
                    "yaml": yaml,
                    "config_path": config_path,
                    "config_writable": config_writable,
                    "restart_required": restart_required,
                    "bound_web_server": bound_web_server,
                }
            }))
        }
        Err(err) => Json(json!({
            "status": "error",
            "error": err,
        })),
    }
}

async fn api_get_interfaces(State(manager): State<Arc<Mutex<CommandServerManager>>>) -> Json<Value> {
    let configured = {
        let mgr = manager.lock().await;
        mgr.configured_interfaces.clone()
    };

    let detected = tokio::task::spawn_blocking(discover_system_interfaces)
        .await
        .unwrap_or_default();

    Json(json!({
        "status": "ok",
        "data": {
            "detected": detected,
            "configured": configured,
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FilterRuleConfig, RuleSection, StringOrList};

    #[tokio::test]
    async fn test_apply_updated_config_hot_reload_and_persistence() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let cfg_path = std::env::temp_dir().join(format!("mdns_srv_test_{}.yaml", nanos));
        let db_path = std::env::temp_dir().join(format!("mdns_srv_test_{}.db", nanos));

        let initial_data = AppConfigData {
            interfaces: vec!["eth0".to_string()],
            default_action: "forward".to_string(),
            rewrite_mixed_packets: false,
            forward_known_answers: false,
            web_server: Some(WebServerConfig {
                disabled: false,
                host: "0.0.0.0".to_string(),
                port: 8080,
            }),
            tracking: Some(TrackingConfig {
                enabled: true,
                max_records: 1000,
                db_path: db_path.to_string_lossy().to_string(),
                flush_interval_seconds: 60,
                retention_days: 7,
                history_retention_days: None,
                max_history_records: None,
            }),
            rules: vec![],
            ssdp: None,
        };

        initial_data.save_to_file(&cfg_path).unwrap();
        let initial_app_cfg = Arc::new(AppConfig::from_data(&initial_data));
        let (tx, mut rx) = tokio::sync::watch::channel(initial_app_cfg);

        let mut mgr = CommandServerManager::new(
            initial_data.web_server.clone(),
            initial_data.tracking.clone(),
            initial_data.interfaces.clone(),
        );
        mgr.set_config_context(
            cfg_path.to_string_lossy().to_string(),
            initial_data.clone(),
            tx,
        );

        let mut updated_data = initial_data.clone();
        updated_data.interfaces = vec!["eth0".to_string(), "wlan0".to_string()];
        updated_data.default_action = "drop".to_string();
        updated_data.web_server = Some(WebServerConfig {
            disabled: true, // should be forced back to false
            host: "127.0.0.1".to_string(), // changed host -> restart_required = true
            port: 9090,
        });
        updated_data.rules.push(FilterRuleConfig {
            action: "forward".to_string(),
            disabled: false,
            description: None,
            services: vec!["_airplay._tcp.local".to_string()],
            hosts: vec![],
            src: StringOrList::String("eth0".to_string()),
            dst: StringOrList::String("wlan0".to_string()),
            section: RuleSection::Any,
        });

        let (saved_cfg, _yaml, restart_required) = mgr.apply_updated_config(updated_data).unwrap();
        assert!(restart_required);
        assert!(!saved_cfg.web_server.as_ref().unwrap().disabled);
        assert_eq!(mgr.configured_interfaces, vec!["eth0".to_string(), "wlan0".to_string()]);

        // Verify watch channel received the hot-reloaded AppConfig
        assert!(rx.has_changed().unwrap());
        let hot_cfg = rx.borrow_and_update().clone();
        assert!(!hot_cfg.default_action_is_forward);
        assert_eq!(hot_cfg.interfaces, vec!["eth0".to_string(), "wlan0".to_string()]);
        assert_eq!(hot_cfg.rules.len(), 1);

        // Verify .bak file was created on disk
        let bak_path = cfg_path.with_extension("yaml.bak");
        assert!(bak_path.exists());

        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_file(&bak_path);
        let _ = std::fs::remove_file(&db_path);
    }

    #[tokio::test]
    async fn test_api_ssdp_history_response_shape() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let cfg_path = std::env::temp_dir().join(format!("mdns_ssdp_srv_{}.yaml", nanos));
        let db_path = std::env::temp_dir().join(format!("mdns_ssdp_srv_{}.db", nanos));

        let data = AppConfigData {
            interfaces: vec!["eth0".to_string()],
            default_action: "forward".to_string(),
            rewrite_mixed_packets: false,
            forward_known_answers: false,
            web_server: Some(WebServerConfig {
                disabled: false,
                host: "127.0.0.1".to_string(),
                port: 8080,
            }),
            tracking: Some(TrackingConfig {
                enabled: true,
                max_records: 1000,
                db_path: db_path.to_string_lossy().to_string(),
                flush_interval_seconds: 60,
                retention_days: 7,
                history_retention_days: None,
                max_history_records: None,
            }),
            rules: vec![],
            ssdp: Some(crate::config::SsdpConfig {
                enabled: true,
                interfaces: vec!["eth0".to_string(), "br-iot".to_string()],
                default_action: Some("forward".to_string()),
                rules: vec![],
            }),
        };

        let (tx, _rx) = tokio::sync::watch::channel(Arc::new(AppConfig::from_data(&data)));
        let mut mgr = CommandServerManager::new(
            data.web_server.clone(),
            data.tracking.clone(),
            data.interfaces.clone(),
        );
        mgr.set_config_context(cfg_path.to_string_lossy().to_string(), data, tx);
        mgr.db_manager.as_ref().unwrap().record_ssdp_message(
            "192.168.1.20",
            "br-iot",
            "RESPONSE",
            Some("upnp:rootdevice"),
            Some("uuid:abc::upnp:rootdevice"),
            None,
            0,
            &["eth0".to_string()],
            &[],
        );

        let mgr_arc = Arc::new(Mutex::new(mgr));
        let Json(resp) = api_ssdp_history(
            State(mgr_arc),
            Query(SsdpHistoryQuery {
                page: Some(1),
                limit: Some(50),
                content_search: None,
                src_ip: None,
                src_interface: None,
                dst_interface: None,
                disposition: None,
                method: Some("RESPONSE".to_string()),
                from_time: None,
                to_time: None,
            }),
        ).await;

        assert_eq!(resp["status"], "ok");
        assert_eq!(resp["data"]["total"], 1);
        assert_eq!(resp["data"]["items"][0]["method"], "RESPONSE");
        let ifaces = resp["data"]["interfaces"].as_array().unwrap();
        assert!(ifaces.iter().any(|v| v == "br-iot"));

        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn test_stats_reports_version_and_commit() {
        let mut mgr = CommandServerManager::new(None, None, vec!["eth0".to_string()]);
        let resp = mgr.process_command(&json!({"command": "stats"}));
        assert_eq!(resp["status"], "ok");
        let version = resp["version"].as_str().expect("version string");
        let commit = resp["commit"].as_str().expect("commit string");
        assert!(version.contains("-r"), "expected -r<rev> in version, got {version}");
        assert!(!commit.is_empty() && commit != "rust-port", "unexpected commit: {commit}");

        mgr.record_ssdp_stats(0);
        mgr.record_ssdp_stats(1);
        mgr.record_ssdp_stats(2);
        let after_ssdp = mgr.process_command(&json!({"command": "stats"}));
        assert_eq!(after_ssdp["ssdp"]["total"], 3);
        assert_eq!(after_ssdp["ssdp"]["forwarded"], 1);
        assert_eq!(after_ssdp["ssdp"]["partially_forwarded"], 1);
        assert_eq!(after_ssdp["ssdp"]["dropped"], 1);

        mgr.process_command(&json!({"command": "clear", "clear_tracking": false}));
        let after_clear = mgr.process_command(&json!({"command": "stats"}));
        assert_eq!(after_clear["ssdp"]["total"], 0);
    }

    #[test]
    fn test_apply_updated_config_read_only_hot_reloads_in_memory() {
        let mut mgr = CommandServerManager::new(None, None, vec!["eth0".to_string()]);
        let initial_data = AppConfigData::default();
        let initial_app_cfg = Arc::new(AppConfig::from_data(&initial_data));
        let (tx, rx) = tokio::sync::watch::channel(initial_app_cfg);
        mgr.set_config_context(
            "/nonexistent-readonly-dir/config.yaml".to_string(),
            initial_data,
            tx,
        );
        assert!(!mgr.config_writable);

        let mut updated = AppConfigData::default();
        updated.interfaces = vec!["eth0".to_string(), "wlan0".to_string()];
        let (saved_cfg, _yaml, _restart) = mgr
            .apply_updated_config(updated)
            .expect("read-only config should still hot-reload in memory");
        assert_eq!(saved_cfg.interfaces, vec!["eth0".to_string(), "wlan0".to_string()]);
        assert!(rx.has_changed().unwrap());
    }

    fn make_dummy_mdns_record(disposition: u8) -> MessageRecord {
        MessageRecord {
            id: None,
            timestamp: now_unix_secs() as f64,
            src_ip: "192.168.1.10".to_string(),
            src_interface: "eth0".to_string(),
            packet_type: 0,
            disposition,
            forwarded_interfaces: String::new(),
            dropped_interfaces: String::new(),
            items: Vec::new(),
        }
    }

    #[tokio::test]
    async fn test_hourly_rollover_flush_and_reload_without_double_count() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let db_path = std::env::temp_dir().join(format!("mdns_hourly_reload_{}.db", nanos));
        let tracking = Some(TrackingConfig {
            enabled: true,
            max_records: 1000,
            db_path: db_path.to_string_lossy().to_string(),
            flush_interval_seconds: 60,
            retention_days: 7,
            history_retention_days: None,
            max_history_records: None,
        });

        let mut mgr = CommandServerManager::new(None, tracking.clone(), vec!["eth0".to_string()]);
        let start_hour = mgr.current_hour_ts;

        // mDNS: 1 = Forwarded, 2 = PartiallyForwarded, 0 = Dropped
        mgr.record_message_deferred(make_dummy_mdns_record(1));
        mgr.record_message_deferred(make_dummy_mdns_record(2));
        mgr.record_message_deferred(make_dummy_mdns_record(0));
        // SSDP: 0 = Forwarded, 1 = PartiallyForwarded, 2 = Dropped
        mgr.record_ssdp_stats(0);
        mgr.record_ssdp_stats(1);
        mgr.record_ssdp_stats(2);

        mgr.flush_stats(true);

        // Simulate mid-hour restart reloading current hour
        let mut mgr2 = CommandServerManager::new(None, tracking, vec!["eth0".to_string()]);
        assert_eq!(mgr2.current_hour_ts, start_hour);
        assert_eq!(mgr2.current_hour_stats.mdns_total, 3);
        assert_eq!(mgr2.current_hour_stats.mdns_forwarded, 1);
        assert_eq!(mgr2.current_hour_stats.mdns_partially_forwarded, 1);
        assert_eq!(mgr2.current_hour_stats.mdns_dropped, 1);
        assert_eq!(mgr2.current_hour_stats.ssdp_total, 3);
        assert_eq!(mgr2.current_hour_stats.ssdp_forwarded, 1);
        assert_eq!(mgr2.current_hour_stats.ssdp_partially_forwarded, 1);
        assert_eq!(mgr2.current_hour_stats.ssdp_dropped, 1);

        // Add another packet after reload and verify overlay replaces DB row (no double counting)
        mgr2.record_message_deferred(make_dummy_mdns_record(1));
        let mgr_arc = Arc::new(Mutex::new(mgr2));
        let Json(resp) = api_stats_history(
            State(mgr_arc),
            Query(StatsHistoryQuery {
                hours: Some(24),
                tz_offset_minutes: Some(0),
            }),
        ).await;

        assert_eq!(resp["status"], "ok");
        assert_eq!(resp["data"]["tracking_enabled"], true);
        assert_eq!(resp["data"]["buckets"].as_array().unwrap().len(), 1);
        assert_eq!(resp["data"]["buckets"][0]["is_live"], true);
        assert_eq!(resp["data"]["totals"]["mdns"]["total"], 4);
        assert_eq!(resp["data"]["totals"]["mdns"]["forwarded"], 2);
        assert_eq!(resp["data"]["totals"]["ssdp"]["total"], 3);

        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn test_stats_history_zero_fill_and_auto_rollup() {
        let base_hour = floor_to_hour(now_unix_secs());

        // Fresh DB with no records yields 1 live bucket
        let fresh = build_stats_history_response(
            true,
            7,
            base_hour,
            HourlyStatsCounts::default(),
            &BTreeMap::new(),
            Vec::new(),
            None,
            None,
            Some(0),
        );
        assert_eq!(fresh["data"]["bucket_seconds"], 3600);
        assert_eq!(fresh["data"]["buckets"].as_array().unwrap().len(), 1);
        assert_eq!(fresh["data"]["buckets"][0]["is_live"], true);

        // 3-hour gap yields zero-filled intermediate hours (4 buckets total)
        let db_rows = vec![HourlyStatsRow {
            hour_ts: base_hour - 3 * 3600,
            counts: HourlyStatsCounts { mdns_total: 5, mdns_forwarded: 5, ..Default::default() },
        }];
        let gap_resp = build_stats_history_response(
            true,
            7,
            base_hour,
            HourlyStatsCounts { mdns_total: 2, mdns_dropped: 2, ..Default::default() },
            &BTreeMap::new(),
            db_rows,
            Some(base_hour - 3 * 3600),
            Some(24),
            Some(0),
        );
        let gap_buckets = gap_resp["data"]["buckets"].as_array().unwrap();
        assert_eq!(gap_resp["data"]["bucket_seconds"], 3600);
        assert_eq!(gap_buckets.len(), 4);
        assert_eq!(gap_buckets[0]["mdns"]["total"], 5);
        assert_eq!(gap_buckets[1]["mdns"]["total"], 0);
        assert_eq!(gap_buckets[2]["mdns"]["total"], 0);
        assert_eq!(gap_buckets[3]["mdns"]["total"], 2);
        assert_eq!(gap_buckets[3]["is_live"], true);
        assert_eq!(gap_buckets[0]["is_live"], false);
        assert_eq!(gap_resp["data"]["totals"]["mdns"]["total"], 7);

        // 200h span -> 6-hour rollup (21600s) with tz_offset alignment
        let earliest_6h = base_hour - 200 * 3600;
        let tz_offset_min = 300; // UTC-5
        let rolled_6h = build_stats_history_response(
            true,
            14,
            base_hour,
            HourlyStatsCounts { mdns_total: 1, mdns_forwarded: 1, ..Default::default() },
            &BTreeMap::new(),
            vec![HourlyStatsRow {
                hour_ts: earliest_6h,
                counts: HourlyStatsCounts { mdns_total: 4, mdns_forwarded: 4, ..Default::default() },
            }],
            Some(earliest_6h),
            None,
            Some(tz_offset_min),
        );
        assert_eq!(rolled_6h["data"]["bucket_seconds"], 21600);
        let b6 = rolled_6h["data"]["buckets"].as_array().unwrap();
        let tz_secs = (tz_offset_min as i64) * 60;
        for b in b6 {
            let ts = b["timestamp"].as_i64().unwrap();
            assert_eq!((ts - tz_secs).rem_euclid(21600), 0);
        }
        assert_eq!(b6.last().unwrap()["is_live"], true);
        assert!(b6[..b6.len() - 1].iter().all(|b| b["is_live"] == false));
        assert_eq!(rolled_6h["data"]["totals"]["mdns"]["total"], 5);

        // 800h span -> daily rollup (86400s)
        let earliest_day = base_hour - 800 * 3600;
        let rolled_day = build_stats_history_response(
            true,
            40,
            base_hour,
            HourlyStatsCounts { ssdp_total: 3, ssdp_forwarded: 3, ..Default::default() },
            &BTreeMap::new(),
            vec![HourlyStatsRow {
                hour_ts: earliest_day,
                counts: HourlyStatsCounts { ssdp_total: 7, ssdp_dropped: 7, ..Default::default() },
            }],
            Some(earliest_day),
            None,
            Some(0),
        );
        assert_eq!(rolled_day["data"]["bucket_seconds"], 86400);
        let bd = rolled_day["data"]["buckets"].as_array().unwrap();
        assert_eq!(bd.last().unwrap()["is_live"], true);
        assert_eq!(rolled_day["data"]["totals"]["ssdp"]["total"], 10);
    }

    #[tokio::test]
    async fn test_in_memory_hourly_fallback_when_tracking_disabled() {
        let mut mgr = CommandServerManager::new(None, None, vec!["eth0".to_string()]);
        assert!(!mgr.is_tracking_enabled());
        mgr.record_message_deferred(make_dummy_mdns_record(1));
        mgr.rollover_hour_if_needed(mgr.current_hour_ts + 3600);
        mgr.record_message_deferred(make_dummy_mdns_record(0));

        let stats_resp = mgr.process_command(&json!({"command": "stats"}));
        assert_eq!(stats_resp["tracking_enabled"], false);
        assert_eq!(stats_resp["retention_days"], 7);

        let mgr_arc = Arc::new(Mutex::new(mgr));
        let Json(hist_resp) = api_stats_history(
            State(mgr_arc),
            Query(StatsHistoryQuery {
                hours: None,
                tz_offset_minutes: Some(0),
            }),
        ).await;

        assert_eq!(hist_resp["data"]["tracking_enabled"], false);
        assert_eq!(hist_resp["data"]["retention_days"], 7);
        let buckets = hist_resp["data"]["buckets"].as_array().unwrap();
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0]["mdns"]["forwarded"], 1);
        assert_eq!(buckets[0]["is_live"], false);
        assert_eq!(buckets[1]["mdns"]["dropped"], 1);
        assert_eq!(buckets[1]["is_live"], true);
    }

    #[tokio::test]
    async fn test_api_clear_independent_flags() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let db_path = std::env::temp_dir().join(format!("mdns_clear_flags_{}.db", nanos));
        let tracking = Some(TrackingConfig {
            enabled: true,
            max_records: 1000,
            db_path: db_path.to_string_lossy().to_string(),
            flush_interval_seconds: 60,
            retention_days: 7,
            history_retention_days: None,
            max_history_records: None,
        });

        let mut mgr = CommandServerManager::new(None, tracking, vec!["eth0".to_string()]);
        mgr.record_message_deferred(make_dummy_mdns_record(1));
        mgr.flush_stats(true);
        let mgr_arc = Arc::new(Mutex::new(mgr));

        // 1. Clear global only
        let _ = api_clear(
            State(mgr_arc.clone()),
            axum::extract::Json(ClearCommandBody {
                clear_global: true,
                clear_hourly: false,
                clear_tracking: false,
            }),
        ).await;
        {
            let mgr = mgr_arc.lock().await;
            assert_eq!(mgr.stats_total, 0);
            assert_eq!(mgr.current_hour_stats.mdns_total, 1);
            let (_, total) = mgr.db_manager.as_ref().unwrap().query_messages(&HistoryFilterParams::default());
            assert_eq!(total, 1);
        }

        // 2. Clear hourly only
        {
            let mut mgr = mgr_arc.lock().await;
            mgr.record_message_deferred(make_dummy_mdns_record(1));
            mgr.flush_stats(true);
        }
        let _ = api_clear(
            State(mgr_arc.clone()),
            axum::extract::Json(ClearCommandBody {
                clear_global: false,
                clear_hourly: true,
                clear_tracking: false,
            }),
        ).await;
        {
            let mgr = mgr_arc.lock().await;
            assert_eq!(mgr.stats_total, 1);
            assert_eq!(mgr.current_hour_stats.mdns_total, 0);
            assert_eq!(mgr.db_manager.as_ref().unwrap().earliest_hourly_timestamp(), None);
            let (_, total) = mgr.db_manager.as_ref().unwrap().query_messages(&HistoryFilterParams::default());
            assert_eq!(total, 2);
        }

        // 3. Clear tracking only
        let _ = api_clear(
            State(mgr_arc.clone()),
            axum::extract::Json(ClearCommandBody {
                clear_global: false,
                clear_hourly: false,
                clear_tracking: true,
            }),
        ).await;
        {
            let mgr = mgr_arc.lock().await;
            assert_eq!(mgr.stats_total, 1);
            let (_, total) = mgr.db_manager.as_ref().unwrap().query_messages(&HistoryFilterParams::default());
            assert_eq!(total, 0);
        }

        // 4. Backwards-compatible payload {"clear_tracking": false} defaults global & hourly to true
        let compat_body: ClearCommandBody = serde_json::from_str(r#"{"clear_tracking": false}"#).unwrap();
        assert!(compat_body.clear_global);
        assert!(compat_body.clear_hourly);
        assert!(!compat_body.clear_tracking);

        let _ = std::fs::remove_file(&db_path);
    }
}
