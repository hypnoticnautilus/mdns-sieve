use rusqlite::{params, Connection, Result as RusqliteResult};
use rusqlite::types::Value as SqlValue;
use std::collections::HashMap;
use std::path::Path;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use serde::{Deserialize, Serialize};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketType {
    Query = 0,
    Response = 1,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Dropped = 0,
    Forwarded = 1,
    PartiallyForwarded = 2,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketSection {
    Question = 0,
    Answer = 1,
    Authority = 2,
    Additional = 3,
}

#[derive(Clone)]
pub struct DatabaseManager {
    db_path: String,
}

fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\\' || c == '%' || c == '_' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn split_csv(opt: &Option<String>) -> Vec<String> {
    match opt {
        Some(raw) => raw
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        None => Vec::new(),
    }
}

fn push_in_text_filter(
    col: &str,
    values: &[String],
    conditions: &mut Vec<String>,
    sql_params: &mut Vec<SqlValue>,
) {
    if values.is_empty() {
        return;
    }
    if values.len() == 1 {
        conditions.push(format!("{} = ?", col));
    } else {
        let placeholders: Vec<&str> = values.iter().map(|_| "?").collect();
        conditions.push(format!("{} IN ({})", col, placeholders.join(", ")));
    }
    for v in values {
        sql_params.push(SqlValue::Text(v.clone()));
    }
}

fn push_in_int_filter(
    col: &str,
    opt: &Option<String>,
    conditions: &mut Vec<String>,
    sql_params: &mut Vec<SqlValue>,
) {
    let vals: Vec<i64> = split_csv(opt)
        .into_iter()
        .filter_map(|s| s.parse::<i64>().ok())
        .collect();
    if vals.is_empty() {
        return;
    }
    if vals.len() == 1 {
        conditions.push(format!("{} = ?", col));
    } else {
        let placeholders: Vec<&str> = vals.iter().map(|_| "?").collect();
        conditions.push(format!("{} IN ({})", col, placeholders.join(", ")));
    }
    for v in vals {
        sql_params.push(SqlValue::Integer(v));
    }
}

fn push_dst_like_filter(
    expr: &str,
    values: &[String],
    wrap_format: impl Fn(&str) -> String,
    conditions: &mut Vec<String>,
    sql_params: &mut Vec<SqlValue>,
) {
    if values.is_empty() {
        return;
    }
    let clauses: Vec<String> = values
        .iter()
        .map(|_| format!("{} LIKE ? ESCAPE '\\'", expr))
        .collect();
    conditions.push(format!("({})", clauses.join(" OR ")));
    for v in values {
        sql_params.push(SqlValue::Text(wrap_format(&escape_like(v))));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MessageItemRecord {
    pub id: Option<i64>,
    pub message_id: Option<i64>,
    pub section: u8,
    pub name: String,
    pub rr_type: u16,
    pub rr_class: u16,
    pub ttl: Option<u32>,
    pub rdata_summary: Option<String>,
    pub disposition: u8,
    pub forwarded_interfaces: String,
    pub dropped_interfaces: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MessageRecord {
    pub id: Option<i64>,
    pub timestamp: f64,
    pub src_ip: String,
    pub src_interface: String,
    pub packet_type: u8,
    pub disposition: u8,
    pub forwarded_interfaces: String,
    pub dropped_interfaces: String,
    pub items: Vec<MessageItemRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SsdpHistoryItem {
    pub id: i64,
    pub timestamp: f64,
    pub src_ip: String,
    pub src_interface: String,
    pub method: String,
    pub st: Option<String>,
    pub usn: Option<String>,
    pub location: Option<String>,
    pub disposition: i32,
    pub forwarded_interfaces: Vec<String>,
    pub dropped_interfaces: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SsdpHistoryFilterParams {
    pub page: Option<usize>,
    pub limit: Option<usize>,
    pub content_search: Option<String>,
    pub src_ip: Option<String>,
    pub src_interface: Option<String>,
    pub dst_interface: Option<String>,
    pub disposition: Option<String>,
    pub method: Option<String>,
    pub from_time: Option<f64>,
    pub to_time: Option<f64>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HourlyStatsCounts {
    pub mdns_total: u64,
    pub mdns_forwarded: u64,
    pub mdns_partially_forwarded: u64,
    pub mdns_dropped: u64,
    pub ssdp_total: u64,
    pub ssdp_forwarded: u64,
    pub ssdp_partially_forwarded: u64,
    pub ssdp_dropped: u64,
}

impl HourlyStatsCounts {
    pub fn is_empty(&self) -> bool {
        self.mdns_total == 0 && self.ssdp_total == 0
    }

    pub fn add_assign(&mut self, other: &HourlyStatsCounts) {
        self.mdns_total += other.mdns_total;
        self.mdns_forwarded += other.mdns_forwarded;
        self.mdns_partially_forwarded += other.mdns_partially_forwarded;
        self.mdns_dropped += other.mdns_dropped;
        self.ssdp_total += other.ssdp_total;
        self.ssdp_forwarded += other.ssdp_forwarded;
        self.ssdp_partially_forwarded += other.ssdp_partially_forwarded;
        self.ssdp_dropped += other.ssdp_dropped;
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct HourlyStatsRow {
    pub hour_ts: i64,
    pub counts: HourlyStatsCounts,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct HistoryFilterParams {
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

impl DatabaseManager {
    pub fn new(db_path: &str) -> Self {
        let manager = Self {
            db_path: db_path.to_string(),
        };
        manager.initialize_db();
        manager
    }

    fn get_connection(&self) -> RusqliteResult<Connection> {
        let path = Path::new(&self.db_path);
        if let Some(dir) = path.parent() {
            if !dir.exists() {
                let _ = fs::create_dir_all(dir);
            }
        }
        let conn = Connection::open(&self.db_path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;")?;
        Ok(conn)
    }

    fn initialize_db(&self) {
        if let Ok(conn) = self.get_connection() {
            // Migrate global_stats column if older schema had 'rewritten' instead of 'partially_forwarded'
            let _ = conn.execute("ALTER TABLE global_stats RENAME COLUMN rewritten TO partially_forwarded", []);

            let schema = "
                DROP TABLE IF EXISTS responses;
                DROP TABLE IF EXISTS queries;
                DROP TABLE IF EXISTS message_history;

                CREATE TABLE IF NOT EXISTS global_stats (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    total INTEGER NOT NULL,
                    forwarded INTEGER NOT NULL,
                    partially_forwarded INTEGER NOT NULL,
                    dropped INTEGER NOT NULL,
                    ssdp_total INTEGER NOT NULL DEFAULT 0,
                    ssdp_forwarded INTEGER NOT NULL DEFAULT 0,
                    ssdp_partially_forwarded INTEGER NOT NULL DEFAULT 0,
                    ssdp_dropped INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    src_ip TEXT NOT NULL,
                    src_interface TEXT NOT NULL,
                    packet_type INTEGER NOT NULL,
                    disposition INTEGER NOT NULL,
                    forwarded_interfaces TEXT NOT NULL,
                    dropped_interfaces TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS message_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                    section INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    rr_type INTEGER NOT NULL,
                    rr_class INTEGER NOT NULL,
                    ttl INTEGER,
                    rdata_summary TEXT,
                    disposition INTEGER NOT NULL,
                    forwarded_interfaces TEXT NOT NULL,
                    dropped_interfaces TEXT NOT NULL
                );

                DROP INDEX IF EXISTS idx_messages_timestamp;
                CREATE INDEX IF NOT EXISTS idx_messages_timestamp_id ON messages (timestamp DESC, id DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_src_ip ON messages (src_ip);
                CREATE INDEX IF NOT EXISTS idx_messages_src_interface ON messages (src_interface);
                CREATE INDEX IF NOT EXISTS idx_messages_disposition ON messages (disposition);
                CREATE INDEX IF NOT EXISTS idx_messages_packet_type ON messages (packet_type);
                CREATE INDEX IF NOT EXISTS idx_message_items_message_id ON message_items (message_id);
                CREATE INDEX IF NOT EXISTS idx_message_items_section_name ON message_items (section, name);

                CREATE TABLE IF NOT EXISTS ssdp_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    src_ip TEXT NOT NULL,
                    src_interface TEXT NOT NULL,
                    method TEXT NOT NULL,
                    st TEXT,
                    usn TEXT,
                    location TEXT,
                    disposition INTEGER NOT NULL,
                    forwarded_interfaces TEXT NOT NULL,
                    dropped_interfaces TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ssdp_messages_timestamp_id ON ssdp_messages (timestamp DESC, id DESC);
                CREATE INDEX IF NOT EXISTS idx_ssdp_messages_method ON ssdp_messages (method);

                CREATE TABLE IF NOT EXISTS hourly_stats (
                    hour_ts INTEGER PRIMARY KEY,
                    mdns_total INTEGER NOT NULL DEFAULT 0,
                    mdns_forwarded INTEGER NOT NULL DEFAULT 0,
                    mdns_partially_forwarded INTEGER NOT NULL DEFAULT 0,
                    mdns_dropped INTEGER NOT NULL DEFAULT 0,
                    ssdp_total INTEGER NOT NULL DEFAULT 0,
                    ssdp_forwarded INTEGER NOT NULL DEFAULT 0,
                    ssdp_partially_forwarded INTEGER NOT NULL DEFAULT 0,
                    ssdp_dropped INTEGER NOT NULL DEFAULT 0
                );
            ";
            let _ = conn.execute_batch(schema);
            // Add SSDP counter columns to existing global_stats tables if missing
            for col in [
                "ssdp_total",
                "ssdp_forwarded",
                "ssdp_partially_forwarded",
                "ssdp_dropped",
            ] {
                let _ = conn.execute(
                    &format!("ALTER TABLE global_stats ADD COLUMN {} INTEGER NOT NULL DEFAULT 0", col),
                    [],
                );
            }
        }
    }

    pub fn batch_insert_messages(&self, messages: &[MessageRecord]) {
        if messages.is_empty() {
            return;
        }

        if let Ok(mut conn) = self.get_connection() {
            let tx = match conn.transaction() {
                Ok(tx) => tx,
                Err(_) => return,
            };

            {
                let mut msg_stmt = match tx.prepare(
                    "INSERT INTO messages (timestamp, src_ip, src_interface, packet_type, disposition, forwarded_interfaces, dropped_interfaces)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
                ) {
                    Ok(s) => s,
                    Err(_) => return,
                };

                let mut item_stmt = match tx.prepare(
                    "INSERT INTO message_items (message_id, section, name, rr_type, rr_class, ttl, rdata_summary, disposition, forwarded_interfaces, dropped_interfaces)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
                ) {
                    Ok(s) => s,
                    Err(_) => return,
                };

                for m in messages {
                    if msg_stmt.execute(params![
                        m.timestamp,
                        m.src_ip,
                        m.src_interface,
                        m.packet_type,
                        m.disposition,
                        m.forwarded_interfaces,
                        m.dropped_interfaces,
                    ]).is_ok() {
                        let msg_id = tx.last_insert_rowid();
                        for item in &m.items {
                            let _ = item_stmt.execute(params![
                                msg_id,
                                item.section,
                                item.name,
                                item.rr_type,
                                item.rr_class,
                                item.ttl,
                                item.rdata_summary,
                                item.disposition,
                                item.forwarded_interfaces,
                                item.dropped_interfaces,
                            ]);
                        }
                    }
                }
            }
            let _ = tx.commit();
        }
    }

    pub fn prune_old_records(&self, retention_days: u32, max_records: usize) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let threshold = now - (retention_days as f64 * 86400.0);

        if let Ok(conn) = self.get_connection() {
            let _ = conn.execute("DELETE FROM messages WHERE timestamp < ?1", params![threshold]);
            let _ = conn.execute("DELETE FROM ssdp_messages WHERE timestamp < ?1", params![threshold]);

            let now_secs = now as i64;
            let current_hour_ts = now_secs.div_euclid(3600) * 3600;
            let hourly_cutoff = current_hour_ts - (retention_days.max(1) as i64 * 86400);
            let _ = conn.execute("DELETE FROM hourly_stats WHERE hour_ts < ?1", params![hourly_cutoff]);

            if max_records > 0 {
                let count: usize = conn.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0)).unwrap_or(0);
                if count > max_records {
                    let excess = (count - max_records) as i64;
                    let _ = conn.execute(
                        "DELETE FROM messages WHERE id IN (SELECT id FROM messages ORDER BY timestamp ASC, id ASC LIMIT ?1)",
                        params![excess],
                    );
                }

                let ssdp_count: usize = conn.query_row("SELECT COUNT(*) FROM ssdp_messages", [], |r| r.get(0)).unwrap_or(0);
                if ssdp_count > max_records {
                    let excess = (ssdp_count - max_records) as i64;
                    let _ = conn.execute(
                        "DELETE FROM ssdp_messages WHERE id IN (SELECT id FROM ssdp_messages ORDER BY timestamp ASC, id ASC LIMIT ?1)",
                        params![excess],
                    );
                }
            }
        }
    }

    pub fn query_messages(&self, filters: &HistoryFilterParams) -> (Vec<MessageRecord>, usize) {
        let mut records = Vec::new();
        let mut total = 0;

        let conn = match self.get_connection() {
            Ok(c) => c,
            Err(_) => return (records, 0),
        };

        let mut conditions = Vec::new();
        let mut sql_params: Vec<SqlValue> = Vec::new();

        if let Some(ref ip) = filters.src_ip {
            let ip_trimmed = ip.trim();
            if !ip_trimmed.is_empty() {
                conditions.push("m.src_ip LIKE ? ESCAPE '\\'".to_string());
                sql_params.push(SqlValue::Text(format!("%{}%", escape_like(ip_trimmed))));
            }
        }
        let src_ifaces = split_csv(&filters.src_interface);
        push_in_text_filter("m.src_interface", &src_ifaces, &mut conditions, &mut sql_params);

        let dst_ifaces = split_csv(&filters.dst_interface);
        push_dst_like_filter(
            "(',' || m.forwarded_interfaces || ',')",
            &dst_ifaces,
            |escaped| format!("%,{},%", escaped),
            &mut conditions,
            &mut sql_params,
        );

        push_in_int_filter("m.disposition", &filters.disposition, &mut conditions, &mut sql_params);
        push_in_int_filter("m.packet_type", &filters.packet_type, &mut conditions, &mut sql_params);
        if let Some(from) = filters.from_time {
            conditions.push("m.timestamp >= ?".to_string());
            sql_params.push(SqlValue::Real(from));
        }
        if let Some(to) = filters.to_time {
            conditions.push("m.timestamp <= ?".to_string());
            sql_params.push(SqlValue::Real(to));
        }
        if let Some(ref q_search) = filters.query_search {
            let s = q_search.trim();
            if !s.is_empty() {
                let pattern = format!("%{}%", escape_like(s));
                conditions.push("EXISTS (SELECT 1 FROM message_items mi WHERE mi.message_id = m.id AND mi.section = 0 AND mi.name LIKE ? ESCAPE '\\')".to_string());
                sql_params.push(SqlValue::Text(pattern));
            }
        }
        if let Some(ref r_search) = filters.response_search {
            let s = r_search.trim();
            if !s.is_empty() {
                let pattern = format!("%{}%", escape_like(s));
                conditions.push("EXISTS (SELECT 1 FROM message_items mi WHERE mi.message_id = m.id AND mi.section IN (1, 2, 3) AND (mi.name LIKE ? ESCAPE '\\' OR mi.rdata_summary LIKE ? ESCAPE '\\'))".to_string());
                sql_params.push(SqlValue::Text(pattern.clone()));
                sql_params.push(SqlValue::Text(pattern));
            }
        }
        if let Some(ref c_search) = filters.content_search {
            let s = c_search.trim();
            if !s.is_empty() {
                let pattern = format!("%{}%", escape_like(s));
                conditions.push("EXISTS (SELECT 1 FROM message_items mi WHERE mi.message_id = m.id AND (mi.name LIKE ? ESCAPE '\\' OR COALESCE(mi.rdata_summary, '') LIKE ? ESCAPE '\\'))".to_string());
                sql_params.push(SqlValue::Text(pattern.clone()));
                sql_params.push(SqlValue::Text(pattern));
            }
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        let count_sql = format!("SELECT COUNT(*) FROM messages m {}", where_clause);
        if let Ok(mut count_stmt) = conn.prepare(&count_sql) {
            if let Ok(c) = count_stmt.query_row(rusqlite::params_from_iter(sql_params.iter()), |r| r.get(0)) {
                total = c;
            }
        }

        let limit = filters.limit.unwrap_or(50).clamp(1, 200);
        let page = filters.page.unwrap_or(1).max(1);
        let offset = (page - 1) * limit;

        let query_sql = format!(
            "SELECT m.id, m.timestamp, m.src_ip, m.src_interface, m.packet_type, m.disposition, m.forwarded_interfaces, m.dropped_interfaces
             FROM messages m {}
             ORDER BY m.timestamp DESC, m.id DESC
             LIMIT ? OFFSET ?",
            where_clause
        );

        let mut query_params = sql_params;
        query_params.push(SqlValue::Integer(limit as i64));
        query_params.push(SqlValue::Integer(offset as i64));

        let mut msg_ids = Vec::new();
        if let Ok(mut stmt) = conn.prepare(&query_sql) {
            if let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(query_params.iter()), |row| {
                let id: i64 = row.get(0)?;
                Ok((id, MessageRecord {
                    id: Some(id),
                    timestamp: row.get(1)?,
                    src_ip: row.get(2)?,
                    src_interface: row.get(3)?,
                    packet_type: row.get(4)?,
                    disposition: row.get(5)?,
                    forwarded_interfaces: row.get(6)?,
                    dropped_interfaces: row.get(7)?,
                    items: Vec::new(),
                }))
            }) {
                for r in rows.flatten() {
                    msg_ids.push(r.0);
                    records.push(r.1);
                }
            }
        }

        if !msg_ids.is_empty() {
            let placeholders: Vec<String> = msg_ids.iter().map(|_| "?".to_string()).collect();
            let items_sql = format!(
                "SELECT id, message_id, section, name, rr_type, rr_class, ttl, rdata_summary, disposition, forwarded_interfaces, dropped_interfaces
                 FROM message_items
                 WHERE message_id IN ({})
                 ORDER BY id ASC",
                placeholders.join(", ")
            );
            let id_params: Vec<SqlValue> = msg_ids.iter().map(|&id| SqlValue::Integer(id)).collect();
            let mut items_by_msg: HashMap<i64, Vec<MessageItemRecord>> = HashMap::new();

            if let Ok(mut item_stmt) = conn.prepare(&items_sql) {
                if let Ok(item_rows) = item_stmt.query_map(rusqlite::params_from_iter(id_params.iter()), |row| {
                    let message_id: i64 = row.get(1)?;
                    Ok((message_id, MessageItemRecord {
                        id: Some(row.get(0)?),
                        message_id: Some(message_id),
                        section: row.get(2)?,
                        name: row.get(3)?,
                        rr_type: row.get(4)?,
                        rr_class: row.get(5)?,
                        ttl: row.get(6)?,
                        rdata_summary: row.get(7)?,
                        disposition: row.get(8)?,
                        forwarded_interfaces: row.get(9)?,
                        dropped_interfaces: row.get(10)?,
                    }))
                }) {
                    for (mid, item) in item_rows.flatten() {
                        items_by_msg.entry(mid).or_default().push(item);
                    }
                }
            }

            for msg in &mut records {
                if let Some(mid) = msg.id {
                    if let Some(items) = items_by_msg.remove(&mid) {
                        msg.items = items;
                    }
                }
            }
        }

        (records, total)
    }

    pub fn save_global_stats(
        &self,
        total: u64,
        forwarded: u64,
        partially_forwarded: u64,
        dropped: u64,
        ssdp_total: u64,
        ssdp_forwarded: u64,
        ssdp_partially_forwarded: u64,
        ssdp_dropped: u64,
    ) {
        if let Ok(conn) = self.get_connection() {
            let _ = conn.execute(
                "INSERT INTO global_stats (id, total, forwarded, partially_forwarded, dropped, ssdp_total, ssdp_forwarded, ssdp_partially_forwarded, ssdp_dropped)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                     total = excluded.total,
                     forwarded = excluded.forwarded,
                     partially_forwarded = excluded.partially_forwarded,
                     dropped = excluded.dropped,
                     ssdp_total = excluded.ssdp_total,
                     ssdp_forwarded = excluded.ssdp_forwarded,
                     ssdp_partially_forwarded = excluded.ssdp_partially_forwarded,
                     ssdp_dropped = excluded.ssdp_dropped;",
                params![
                    total,
                    forwarded,
                    partially_forwarded,
                    dropped,
                    ssdp_total,
                    ssdp_forwarded,
                    ssdp_partially_forwarded,
                    ssdp_dropped
                ],
            );
        }
    }

    pub fn load_global_stats(&self) -> ((u64, u64, u64, u64), (u64, u64, u64, u64)) {
        if let Ok(conn) = self.get_connection() {
            let mut stmt = match conn.prepare(
                "SELECT total, forwarded, partially_forwarded, dropped, ssdp_total, ssdp_forwarded, ssdp_partially_forwarded, ssdp_dropped
                 FROM global_stats WHERE id = 1",
            ) {
                Ok(s) => s,
                Err(_) => return ((0, 0, 0, 0), (0, 0, 0, 0)),
            };

            let mut rows = match stmt.query([]) {
                Ok(r) => r,
                Err(_) => return ((0, 0, 0, 0), (0, 0, 0, 0)),
            };

            if let Ok(Some(row)) = rows.next() {
                let mdns = (
                    row.get(0).unwrap_or(0),
                    row.get(1).unwrap_or(0),
                    row.get(2).unwrap_or(0),
                    row.get(3).unwrap_or(0),
                );
                let ssdp = (
                    row.get(4).unwrap_or(0),
                    row.get(5).unwrap_or(0),
                    row.get(6).unwrap_or(0),
                    row.get(7).unwrap_or(0),
                );
                return (mdns, ssdp);
            }
        }
        ((0, 0, 0, 0), (0, 0, 0, 0))
    }

    pub fn clear_tracking_data(&self) {
        if let Ok(conn) = self.get_connection() {
            let _ = conn.execute("DELETE FROM message_items", []);
            let _ = conn.execute("DELETE FROM messages", []);
            let _ = conn.execute("DELETE FROM ssdp_messages", []);
        }
    }

    pub fn save_hourly_buckets(&self, buckets: &[HourlyStatsRow]) -> bool {
        if buckets.is_empty() {
            return true;
        }
        let mut conn = match self.get_connection() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[DB] Failed to open database to save hourly stats: {}", e);
                return false;
            }
        };
        let tx = match conn.transaction() {
            Ok(tx) => tx,
            Err(e) => {
                eprintln!("[DB] Failed to start transaction for hourly stats: {}", e);
                return false;
            }
        };
        {
            let mut stmt = match tx.prepare(
                "INSERT INTO hourly_stats (
                    hour_ts,
                    mdns_total, mdns_forwarded, mdns_partially_forwarded, mdns_dropped,
                    ssdp_total, ssdp_forwarded, ssdp_partially_forwarded, ssdp_dropped
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(hour_ts) DO UPDATE SET
                    mdns_total = excluded.mdns_total,
                    mdns_forwarded = excluded.mdns_forwarded,
                    mdns_partially_forwarded = excluded.mdns_partially_forwarded,
                    mdns_dropped = excluded.mdns_dropped,
                    ssdp_total = excluded.ssdp_total,
                    ssdp_forwarded = excluded.ssdp_forwarded,
                    ssdp_partially_forwarded = excluded.ssdp_partially_forwarded,
                    ssdp_dropped = excluded.ssdp_dropped"
            ) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[DB] Failed to prepare hourly stats upsert statement: {}", e);
                    return false;
                }
            };
            for row in buckets {
                let c = &row.counts;
                if let Err(e) = stmt.execute(params![
                    row.hour_ts,
                    c.mdns_total,
                    c.mdns_forwarded,
                    c.mdns_partially_forwarded,
                    c.mdns_dropped,
                    c.ssdp_total,
                    c.ssdp_forwarded,
                    c.ssdp_partially_forwarded,
                    c.ssdp_dropped,
                ]) {
                    eprintln!("[DB] Failed to upsert hourly stats for hour_ts {}: {}", row.hour_ts, e);
                    return false;
                }
            }
        }
        if let Err(e) = tx.commit() {
            eprintln!("[DB] Failed to commit hourly stats transaction: {}", e);
            return false;
        }
        true
    }

    pub fn load_hourly_bucket(&self, hour_ts: i64) -> Option<HourlyStatsCounts> {
        let conn = self.get_connection().ok()?;
        conn.query_row(
            "SELECT mdns_total, mdns_forwarded, mdns_partially_forwarded, mdns_dropped,
                    ssdp_total, ssdp_forwarded, ssdp_partially_forwarded, ssdp_dropped
             FROM hourly_stats WHERE hour_ts = ?1",
            params![hour_ts],
            |row| {
                Ok(HourlyStatsCounts {
                    mdns_total: row.get(0)?,
                    mdns_forwarded: row.get(1)?,
                    mdns_partially_forwarded: row.get(2)?,
                    mdns_dropped: row.get(3)?,
                    ssdp_total: row.get(4)?,
                    ssdp_forwarded: row.get(5)?,
                    ssdp_partially_forwarded: row.get(6)?,
                    ssdp_dropped: row.get(7)?,
                })
            },
        )
        .ok()
    }

    pub fn query_hourly_stats(&self, from_hour_ts: i64) -> Vec<HourlyStatsRow> {
        let mut results = Vec::new();
        if let Ok(conn) = self.get_connection() {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT hour_ts,
                        mdns_total, mdns_forwarded, mdns_partially_forwarded, mdns_dropped,
                        ssdp_total, ssdp_forwarded, ssdp_partially_forwarded, ssdp_dropped
                 FROM hourly_stats
                 WHERE hour_ts >= ?1
                 ORDER BY hour_ts ASC",
            ) {
                if let Ok(rows) = stmt.query_map(params![from_hour_ts], |row| {
                    Ok(HourlyStatsRow {
                        hour_ts: row.get(0)?,
                        counts: HourlyStatsCounts {
                            mdns_total: row.get(1)?,
                            mdns_forwarded: row.get(2)?,
                            mdns_partially_forwarded: row.get(3)?,
                            mdns_dropped: row.get(4)?,
                            ssdp_total: row.get(5)?,
                            ssdp_forwarded: row.get(6)?,
                            ssdp_partially_forwarded: row.get(7)?,
                            ssdp_dropped: row.get(8)?,
                        },
                    })
                }) {
                    for r in rows.flatten() {
                        results.push(r);
                    }
                }
            }
        }
        results
    }

    pub fn earliest_hourly_timestamp(&self) -> Option<i64> {
        let conn = self.get_connection().ok()?;
        conn.query_row("SELECT MIN(hour_ts) FROM hourly_stats", [], |r| r.get::<_, Option<i64>>(0))
            .ok()
            .flatten()
    }

    pub fn clear_hourly_stats(&self) {
        if let Ok(conn) = self.get_connection() {
            let _ = conn.execute("DELETE FROM hourly_stats", []);
        }
    }

    pub fn record_ssdp_message(
        &self,
        src_ip: &str,
        src_interface: &str,
        method: &str,
        st: Option<&str>,
        usn: Option<&str>,
        location: Option<&str>,
        disposition: u8,
        forwarded_interfaces: &[String],
        dropped_interfaces: &[String],
    ) {
        if let Ok(conn) = self.get_connection() {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64();
            let fwd_json = serde_json::to_string(forwarded_interfaces).unwrap_or_else(|_| "[]".to_string());
            let drp_json = serde_json::to_string(dropped_interfaces).unwrap_or_else(|_| "[]".to_string());
            let _ = conn.execute(
                "INSERT INTO ssdp_messages (timestamp, src_ip, src_interface, method, st, usn, location, disposition, forwarded_interfaces, dropped_interfaces)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![ts, src_ip, src_interface, method, st, usn, location, disposition as i32, fwd_json, drp_json],
            );
        }
    }

    pub fn get_ssdp_history(&self, filters: &SsdpHistoryFilterParams) -> (Vec<SsdpHistoryItem>, usize) {
        let mut items = Vec::new();
        let mut total = 0usize;
        if let Ok(conn) = self.get_connection() {
            let mut conditions = Vec::new();
            let mut sql_params: Vec<SqlValue> = Vec::new();

            if let Some(ref content) = filters.content_search {
                let s = content.trim();
                if !s.is_empty() {
                    let pattern = format!("%{}%", escape_like(s));
                    conditions.push("(COALESCE(st, '') LIKE ? ESCAPE '\\' OR COALESCE(usn, '') LIKE ? ESCAPE '\\')".to_string());
                    sql_params.push(SqlValue::Text(pattern.clone()));
                    sql_params.push(SqlValue::Text(pattern));
                }
            }
            if let Some(ref ip) = filters.src_ip {
                let ip_trimmed = ip.trim();
                if !ip_trimmed.is_empty() {
                    conditions.push("src_ip LIKE ? ESCAPE '\\'".to_string());
                    sql_params.push(SqlValue::Text(format!("%{}%", escape_like(ip_trimmed))));
                }
            }
            let src_ifaces = split_csv(&filters.src_interface);
            push_in_text_filter("src_interface", &src_ifaces, &mut conditions, &mut sql_params);

            let dst_ifaces = split_csv(&filters.dst_interface);
            push_dst_like_filter(
                "forwarded_interfaces",
                &dst_ifaces,
                |escaped| format!("%\"{}\"%", escaped),
                &mut conditions,
                &mut sql_params,
            );

            push_in_int_filter("disposition", &filters.disposition, &mut conditions, &mut sql_params);

            let methods = split_csv(&filters.method);
            push_in_text_filter("method", &methods, &mut conditions, &mut sql_params);
            if let Some(from) = filters.from_time {
                conditions.push("timestamp >= ?".to_string());
                sql_params.push(SqlValue::Real(from));
            }
            if let Some(to) = filters.to_time {
                conditions.push("timestamp <= ?".to_string());
                sql_params.push(SqlValue::Real(to));
            }

            let where_clause = if conditions.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", conditions.join(" AND "))
            };

            let count_sql = format!("SELECT COUNT(*) FROM ssdp_messages {}", where_clause);
            if let Ok(mut count_stmt) = conn.prepare(&count_sql) {
                if let Ok(cnt) = count_stmt.query_row(rusqlite::params_from_iter(sql_params.iter()), |row| row.get::<_, i64>(0)) {
                    total = cnt.max(0) as usize;
                }
            }

            let limit = filters.limit.unwrap_or(50).clamp(1, 200);
            let page = filters.page.unwrap_or(1).max(1);
            let offset = page.saturating_sub(1) * limit;

            let query_sql = format!(
                "SELECT id, timestamp, src_ip, src_interface, method, st, usn, location, disposition, forwarded_interfaces, dropped_interfaces
                 FROM ssdp_messages {}
                 ORDER BY timestamp DESC, id DESC
                 LIMIT ? OFFSET ?",
                where_clause
            );
            sql_params.push(SqlValue::Integer(limit as i64));
            sql_params.push(SqlValue::Integer(offset as i64));

            if let Ok(mut stmt) = conn.prepare(&query_sql) {
                if let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(sql_params.iter()), |row| {
                    let fwd_str: String = row.get(9)?;
                    let drp_str: String = row.get(10)?;
                    Ok(SsdpHistoryItem {
                        id: row.get(0)?,
                        timestamp: row.get(1)?,
                        src_ip: row.get(2)?,
                        src_interface: row.get(3)?,
                        method: row.get(4)?,
                        st: row.get(5)?,
                        usn: row.get(6)?,
                        location: row.get(7)?,
                        disposition: row.get(8)?,
                        forwarded_interfaces: serde_json::from_str(&fwd_str).unwrap_or_default(),
                        dropped_interfaces: serde_json::from_str(&drp_str).unwrap_or_default(),
                    })
                }) {
                    for r in rows.flatten() {
                        items.push(r);
                    }
                }
            }
        }
        (items, total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> (DatabaseManager, String) {
        let temp_dir = std::env::temp_dir();
        let file_name = format!("test_mdns_{}.db", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos());
        let path = temp_dir.join(file_name).to_string_lossy().to_string();
        let db = DatabaseManager::new(&path);
        (db, path)
    }

    #[test]
    fn test_messages_insert_and_query() {
        let (db, path) = temp_db();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();

        let records = vec![
            MessageRecord {
                id: None,
                timestamp: now - 10.0,
                src_ip: "192.168.1.100".to_string(),
                src_interface: "eth0".to_string(),
                packet_type: PacketType::Query as u8,
                disposition: Disposition::PartiallyForwarded as u8,
                forwarded_interfaces: "wlan0".to_string(),
                dropped_interfaces: "iot0,wlan0".to_string(),
                items: vec![
                    MessageItemRecord {
                        id: None,
                        message_id: None,
                        section: PacketSection::Question as u8,
                        name: "_printer._tcp.local".to_string(),
                        rr_type: 12,
                        rr_class: 1,
                        ttl: None,
                        rdata_summary: None,
                        disposition: Disposition::PartiallyForwarded as u8,
                        forwarded_interfaces: "wlan0".to_string(),
                        dropped_interfaces: "iot0".to_string(),
                    },
                    MessageItemRecord {
                        id: None,
                        message_id: None,
                        section: PacketSection::Question as u8,
                        name: "_ssh._tcp.local".to_string(),
                        rr_type: 12,
                        rr_class: 1,
                        ttl: None,
                        rdata_summary: None,
                        disposition: Disposition::Dropped as u8,
                        forwarded_interfaces: "".to_string(),
                        dropped_interfaces: "iot0,wlan0".to_string(),
                    },
                ],
            },
            MessageRecord {
                id: None,
                timestamp: now - 5.0,
                src_ip: "192.168.1.200".to_string(),
                src_interface: "wlan0".to_string(),
                packet_type: PacketType::Response as u8,
                disposition: Disposition::Forwarded as u8,
                forwarded_interfaces: "eth0,iot0".to_string(),
                dropped_interfaces: "".to_string(),
                items: vec![
                    MessageItemRecord {
                        id: None,
                        message_id: None,
                        section: PacketSection::Answer as u8,
                        name: "printer.local".to_string(),
                        rr_type: 1,
                        rr_class: 1,
                        ttl: Some(120),
                        rdata_summary: Some("192.168.1.200".to_string()),
                        disposition: Disposition::Forwarded as u8,
                        forwarded_interfaces: "eth0,iot0".to_string(),
                        dropped_interfaces: "".to_string(),
                    },
                ],
            },
        ];

        db.batch_insert_messages(&records);

        // Query all
        let (res, total) = db.query_messages(&HistoryFilterParams::default());
        assert_eq!(total, 2);
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].src_ip, "192.168.1.200");
        assert_eq!(res[0].items.len(), 1);
        assert_eq!(res[1].src_ip, "192.168.1.100");
        assert_eq!(res[1].items.len(), 2);

        // Filter by disposition (single & multi-select)
        let (res_part, total_part) = db.query_messages(&HistoryFilterParams {
            disposition: Some((Disposition::PartiallyForwarded as u8).to_string()),
            ..Default::default()
        });
        assert_eq!(total_part, 1);
        assert_eq!(res_part[0].src_ip, "192.168.1.100");

        let (_, total_multi_disp) = db.query_messages(&HistoryFilterParams {
            disposition: Some("1,2".to_string()),
            ..Default::default()
        });
        assert_eq!(total_multi_disp, 2);

        // Filter by query_search
        let (res_q, total_q) = db.query_messages(&HistoryFilterParams {
            query_search: Some("_ssh._tcp".to_string()),
            ..Default::default()
        });
        assert_eq!(total_q, 1);
        assert_eq!(res_q[0].src_ip, "192.168.1.100");

        // Filter by response_search (matching rdata_summary or name)
        let (res_r, total_r) = db.query_messages(&HistoryFilterParams {
            response_search: Some("192.168.1.200".to_string()),
            ..Default::default()
        });
        assert_eq!(total_r, 1);
        assert_eq!(res_r[0].src_ip, "192.168.1.200");

        // Filter by dst_interface
        let (res_dst, total_dst) = db.query_messages(&HistoryFilterParams {
            dst_interface: Some("iot0".to_string()),
            ..Default::default()
        });
        assert_eq!(total_dst, 1);
        assert_eq!(res_dst[0].src_ip, "192.168.1.200");

        let _ = fs::remove_file(path);
    }

    #[test]
    fn test_retention_and_cascade_delete() {
        let (db, path) = temp_db();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();

        let make_msg = |ts: f64, ip: &str| MessageRecord {
            id: None,
            timestamp: ts,
            src_ip: ip.to_string(),
            src_interface: "eth0".to_string(),
            packet_type: PacketType::Query as u8,
            disposition: Disposition::Forwarded as u8,
            forwarded_interfaces: "wlan0".to_string(),
            dropped_interfaces: "".to_string(),
            items: vec![MessageItemRecord {
                id: None,
                message_id: None,
                section: PacketSection::Question as u8,
                name: "_http._tcp.local".to_string(),
                rr_type: 12,
                rr_class: 1,
                ttl: None,
                rdata_summary: None,
                disposition: Disposition::Forwarded as u8,
                forwarded_interfaces: "wlan0".to_string(),
                dropped_interfaces: "".to_string(),
            }],
        };

        let records = vec![
            make_msg(now - (8.0 * 86400.0), "10.0.0.1"),
            make_msg(now - 30.0, "10.0.0.2"),
            make_msg(now - 20.0, "10.0.0.3"),
            make_msg(now - 10.0, "10.0.0.4"),
        ];

        db.batch_insert_messages(&records);
        db.prune_old_records(7, 2);

        let (res, total) = db.query_messages(&HistoryFilterParams::default());
        assert_eq!(total, 2);
        assert_eq!(res[0].src_ip, "10.0.0.4");
        assert_eq!(res[1].src_ip, "10.0.0.3");

        // Ensure message_items were cascaded and only 2 remain
        let conn = db.get_connection().unwrap();
        let item_count: usize = conn.query_row("SELECT COUNT(*) FROM message_items", [], |r| r.get(0)).unwrap();
        assert_eq!(item_count, 2);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn test_clear_tracking_data() {
        let (db, path) = temp_db();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();

        db.batch_insert_messages(&[MessageRecord {
            id: None,
            timestamp: now,
            src_ip: "1.2.3.4".to_string(),
            src_interface: "eth0".to_string(),
            packet_type: PacketType::Query as u8,
            disposition: Disposition::Dropped as u8,
            forwarded_interfaces: "".to_string(),
            dropped_interfaces: "wlan0".to_string(),
            items: vec![MessageItemRecord {
                id: None,
                message_id: None,
                section: PacketSection::Question as u8,
                name: "_test._tcp.local".to_string(),
                rr_type: 12,
                rr_class: 1,
                ttl: None,
                rdata_summary: None,
                disposition: Disposition::Dropped as u8,
                forwarded_interfaces: "".to_string(),
                dropped_interfaces: "wlan0".to_string(),
            }],
        }]);

        let (_, total_before) = db.query_messages(&HistoryFilterParams::default());
        assert_eq!(total_before, 1);

        db.clear_tracking_data();

        let (_, total_after) = db.query_messages(&HistoryFilterParams::default());
        assert_eq!(total_after, 0);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn test_ssdp_history_filters() {
        let (db, path) = temp_db();

        db.record_ssdp_message(
            "192.168.1.50",
            "eth0",
            "M-SEARCH",
            Some("urn:schemas-upnp-org:device:MediaServer:1"),
            None,
            None,
            0,
            &["eth1".to_string()],
            &[],
        );
        db.record_ssdp_message(
            "10.0.0.25",
            "eth1",
            "NOTIFY",
            Some("upnp:rootdevice"),
            Some("uuid:12345-roku-device::upnp:rootdevice"),
            Some("http://10.0.0.25:8060/"),
            2,
            &[],
            &["eth0".to_string()],
        );

        let (all_items, all_total) = db.get_ssdp_history(&SsdpHistoryFilterParams::default());
        assert_eq!(all_total, 2);
        assert_eq!(all_items.len(), 2);

        let (ip_items, ip_total) = db.get_ssdp_history(&SsdpHistoryFilterParams {
            src_ip: Some("192.168.1".to_string()),
            ..Default::default()
        });
        assert_eq!(ip_total, 1);
        assert_eq!(ip_items[0].src_ip, "192.168.1.50");

        let (st_items, st_total) = db.get_ssdp_history(&SsdpHistoryFilterParams {
            content_search: Some("MediaServer".to_string()),
            ..Default::default()
        });
        assert_eq!(st_total, 1);
        assert_eq!(st_items[0].method, "M-SEARCH");

        let (usn_items, usn_total) = db.get_ssdp_history(&SsdpHistoryFilterParams {
            content_search: Some("roku-device".to_string()),
            ..Default::default()
        });
        assert_eq!(usn_total, 1);
        assert_eq!(usn_items[0].method, "NOTIFY");

        let (dst_items, dst_total) = db.get_ssdp_history(&SsdpHistoryFilterParams {
            dst_interface: Some("eth1".to_string()),
            ..Default::default()
        });
        assert_eq!(dst_total, 1);
        assert_eq!(dst_items[0].src_interface, "eth0");

        let (disp_items, disp_total) = db.get_ssdp_history(&SsdpHistoryFilterParams {
            disposition: Some("2".to_string()),
            ..Default::default()
        });
        assert_eq!(disp_total, 1);
        assert_eq!(disp_items[0].src_ip, "10.0.0.25");

        let (_, multi_method_total) = db.get_ssdp_history(&SsdpHistoryFilterParams {
            method: Some("M-SEARCH,NOTIFY".to_string()),
            ..Default::default()
        });
        assert_eq!(multi_method_total, 2);

        // Verify prune_old_records trims ssdp_messages by max_records
        db.prune_old_records(7, 1);
        let (pruned_items, pruned_total) = db.get_ssdp_history(&SsdpHistoryFilterParams::default());
        assert_eq!(pruned_total, 1);
        assert_eq!(pruned_items.len(), 1);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn test_hourly_stats_upsert_query_and_clear() {
        let (db, path) = temp_db();
        let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let current_hour = now_secs.div_euclid(3600) * 3600;
        let prev_hour = current_hour - 3600;

        assert_eq!(db.earliest_hourly_timestamp(), None);
        assert_eq!(db.load_hourly_bucket(current_hour), None);

        let initial_rows = vec![
            HourlyStatsRow {
                hour_ts: prev_hour,
                counts: HourlyStatsCounts {
                    mdns_total: 10,
                    mdns_forwarded: 6,
                    mdns_partially_forwarded: 1,
                    mdns_dropped: 3,
                    ssdp_total: 4,
                    ssdp_forwarded: 2,
                    ssdp_partially_forwarded: 1,
                    ssdp_dropped: 1,
                },
            },
            HourlyStatsRow {
                hour_ts: current_hour,
                counts: HourlyStatsCounts {
                    mdns_total: 5,
                    mdns_forwarded: 5,
                    ..Default::default()
                },
            },
        ];
        db.save_hourly_buckets(&initial_rows);

        assert_eq!(db.earliest_hourly_timestamp(), Some(prev_hour));
        assert_eq!(db.load_hourly_bucket(prev_hour), Some(initial_rows[0].counts));

        // Upsert overwrites cleanly
        let updated_current = HourlyStatsCounts {
            mdns_total: 12,
            mdns_forwarded: 9,
            mdns_partially_forwarded: 1,
            mdns_dropped: 2,
            ssdp_total: 3,
            ssdp_forwarded: 3,
            ssdp_partially_forwarded: 0,
            ssdp_dropped: 0,
        };
        db.save_hourly_buckets(&[HourlyStatsRow {
            hour_ts: current_hour,
            counts: updated_current,
        }]);
        assert_eq!(db.load_hourly_bucket(current_hour), Some(updated_current));

        let queried = db.query_hourly_stats(prev_hour);
        assert_eq!(queried.len(), 2);
        assert_eq!(queried[0].hour_ts, prev_hour);
        assert_eq!(queried[1].counts, updated_current);

        let queried_only_current = db.query_hourly_stats(current_hour);
        assert_eq!(queried_only_current.len(), 1);
        assert_eq!(queried_only_current[0].hour_ts, current_hour);

        db.clear_hourly_stats();
        assert_eq!(db.earliest_hourly_timestamp(), None);
        assert!(db.query_hourly_stats(0).is_empty());

        let _ = fs::remove_file(path);
    }

    #[test]
    fn test_hourly_stats_pruned_by_retention_not_max_records() {
        let (db, path) = temp_db();
        let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let current_hour = now_secs.div_euclid(3600) * 3600;

        let expired_hour = current_hour - (8 * 86400);
        let boundary_hour = current_hour - (7 * 86400);
        let recent_hour = current_hour - 3600;

        db.save_hourly_buckets(&[
            HourlyStatsRow {
                hour_ts: expired_hour,
                counts: HourlyStatsCounts { mdns_total: 1, mdns_forwarded: 1, ..Default::default() },
            },
            HourlyStatsRow {
                hour_ts: boundary_hour,
                counts: HourlyStatsCounts { mdns_total: 2, mdns_forwarded: 2, ..Default::default() },
            },
            HourlyStatsRow {
                hour_ts: recent_hour,
                counts: HourlyStatsCounts { mdns_total: 3, mdns_forwarded: 3, ..Default::default() },
            },
            HourlyStatsRow {
                hour_ts: current_hour,
                counts: HourlyStatsCounts { mdns_total: 4, mdns_forwarded: 4, ..Default::default() },
            },
        ]);

        // max_records = 1 must NOT cap hourly_stats
        db.prune_old_records(7, 1);

        let remaining = db.query_hourly_stats(0);
        assert_eq!(remaining.len(), 3);
        assert_eq!(remaining[0].hour_ts, boundary_hour);
        assert_eq!(remaining[1].hour_ts, recent_hour);
        assert_eq!(remaining[2].hour_ts, current_hour);

        let _ = fs::remove_file(path);
    }
}
