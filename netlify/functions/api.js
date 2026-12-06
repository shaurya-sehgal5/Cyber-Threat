import express from "express";
import serverless from "serverless-http";
import cors from "cors";
import multer from "multer";
import net from "node:net";
import { parse } from "csv-parse/sync";
import pg from "pg";
const { Pool } = pg;

const pool = new Pool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 5432),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  max: 10,
  idleTimeoutMillis: 10000,
  connectionTimeoutMillis: 10000,
  ...(process.env.DB_SSL === "true" ? { ssl: { rejectUnauthorized: false } } : {})
});
pool.on("error", (error) => console.error("Unexpected PostgreSQL error:", error.message));

const app = express();
app.use(cors());
app.use(express.json({ limit: "2mb" }));

// Original rule-based detection engine. Thresholds and SQL detection rules are unchanged.
const RULES = [
  {
    type: "BRUTE_FORCE", name: "Brute Force Attack", severity: "high",
    threshold: 5, windowMinutes: 10,
    query: `
      WITH attempts AS (
        SELECT source_ip, username, event_time,
          COUNT(*) OVER (
            PARTITION BY source_ip, username
            ORDER BY event_time
            RANGE BETWEEN INTERVAL '10 minutes' PRECEDING AND CURRENT ROW
          ) AS attempt_count
        FROM authentication_logs
        WHERE status = 'failed' AND event_time >= NOW() - INTERVAL '24 hours'
      )
      SELECT source_ip, username, MAX(attempt_count) AS attempts,
        MIN(event_time) AS first_seen, MAX(event_time) AS last_seen
      FROM attempts WHERE attempt_count >= $1
      GROUP BY source_ip, username`
  },
  {
    type: "ACCOUNT_ENUMERATION", name: "Account Enumeration", severity: "high",
    threshold: 3, windowMinutes: 15,
    query: `
      SELECT source_ip, NULL AS username, COUNT(DISTINCT username) AS attempts,
        MIN(event_time) AS first_seen, MAX(event_time) AS last_seen
      FROM authentication_logs
      WHERE status = 'failed' AND event_time >= NOW() - INTERVAL '15 minutes'
      GROUP BY source_ip HAVING COUNT(DISTINCT username) >= $1`
  },
  {
    type: "SUSPICIOUS_IP", name: "Suspicious IP Activity", severity: "critical",
    threshold: 10, windowMinutes: 15,
    query: `
      SELECT source_ip, NULL AS username, COUNT(*) AS attempts,
        MIN(event_time) AS first_seen, MAX(event_time) AS last_seen
      FROM authentication_logs
      WHERE status = 'failed' AND event_time >= NOW() - INTERVAL '15 minutes'
      GROUP BY source_ip HAVING COUNT(*) >= $1`
  }
];

async function createOrUpdateAlert(client, rule, row) {
  const existing = await client.query(
    `SELECT id FROM threat_alerts
     WHERE alert_type = $1 AND source_ip IS NOT DISTINCT FROM $2
       AND username IS NOT DISTINCT FROM $3
       AND status IN ('open', 'investigating')
     ORDER BY created_at DESC LIMIT 1`,
    [rule.type, row.source_ip, row.username]
  );
  const metadata = {
    rule: rule.type, threshold: rule.threshold,
    window_minutes: rule.windowMinutes, attempts: Number(row.attempts)
  };
  if (existing.rowCount) {
    await client.query(
      `UPDATE threat_alerts
       SET occurrences = GREATEST(occurrences, $1),
           last_seen = GREATEST(last_seen, $2), metadata = $3
       WHERE id = $4`,
      [Number(row.attempts), row.last_seen, JSON.stringify(metadata), existing.rows[0].id]
    );
    return false;
  }
  await client.query(
    `INSERT INTO threat_alerts (
      alert_type, severity, title, description, source_ip, username,
      occurrences, first_seen, last_seen, metadata
    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [
      rule.type, rule.severity, rule.name,
      `${row.attempts} failed authentication attempts detected from ${row.source_ip}${row.username ? ` against ${row.username}` : ""}.`,
      row.source_ip, row.username, Number(row.attempts),
      row.first_seen, row.last_seen, JSON.stringify(metadata)
    ]
  );
  return true;
}

async function runDetection() {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    let recordsScanned = 0;
    let alertsCreated = 0;
    const detectedRules = [];
    for (const rule of RULES) {
      const result = await client.query(rule.query, [rule.threshold]);
      recordsScanned += result.rowCount;
      for (const row of result.rows) {
        const inserted = await createOrUpdateAlert(client, rule, row);
        if (inserted) alertsCreated++;
        if (!detectedRules.includes(rule.type)) detectedRules.push(rule.type);
      }
    }
    const history = await client.query(
      `INSERT INTO detection_history (
        rule_name, records_scanned, alerts_created, execution_status, details
      ) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
      ["Authentication Threat Detection", recordsScanned, alertsCreated, "completed",
        JSON.stringify({ rules_evaluated: RULES.length, detected_rules: detectedRules })]
    );
    await client.query("COMMIT");
    return {
      success: true, execution_id: history.rows[0].id,
      records_scanned: recordsScanned, alerts_created: alertsCreated,
      rules_evaluated: RULES.length, detected_rules: detectedRules
    };
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

// Health and dashboard endpoints
app.get("/health", async (req, res) => {
  try {
    const result = await pool.query("SELECT NOW() AS database_time");
    res.json({ status: "healthy", service: "Cyber Threat Trace API",
      database: "connected", database_time: result.rows[0].database_time });
  } catch (error) {
    res.status(503).json({ status: "unhealthy", database: "disconnected",
      error: "Database connection failed" });
  }
});
app.get("/dashboard/stats", async (req, res) => {
  try {
    const [logs, alerts, severity, recentActivity] = await Promise.all([
      pool.query(`SELECT COUNT(*) AS total,
        COUNT(*) FILTER (WHERE status = 'failed') AS failed,
        COUNT(*) FILTER (WHERE status = 'success') AS successful FROM authentication_logs`),
      pool.query(`SELECT COUNT(*) AS total,
        COUNT(*) FILTER (WHERE status = 'open') AS open,
        COUNT(*) FILTER (WHERE status = 'investigating') AS investigating FROM threat_alerts`),
      pool.query(`SELECT severity, COUNT(*) AS count FROM threat_alerts GROUP BY severity`),
      pool.query(`SELECT COUNT(*) AS total FROM authentication_logs
        WHERE event_time >= NOW() - INTERVAL '24 hours'`)
    ]);
    const severityBreakdown = { low: 0, medium: 0, high: 0, critical: 0 };
    severity.rows.forEach(row => { severityBreakdown[row.severity] = Number(row.count); });
    res.json({ success: true, data: {
      authentication: { total: Number(logs.rows[0].total),
        failed: Number(logs.rows[0].failed), successful: Number(logs.rows[0].successful) },
      alerts: { total: Number(alerts.rows[0].total), open: Number(alerts.rows[0].open),
        investigating: Number(alerts.rows[0].investigating) },
      severity: severityBreakdown, eventsLast24Hours: Number(recentActivity.rows[0].total)
    }});
  } catch (error) {
    console.error("Dashboard statistics error:", error.message);
    res.status(500).json({ success: false, message: "Unable to retrieve dashboard statistics" });
  }
});

// Authentication logs and CSV/JSON upload
app.get("/logs", async (req, res) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 100);
    const result = await pool.query(
      `SELECT * FROM authentication_logs ORDER BY event_time DESC LIMIT $1`, [limit]);
    res.json({ success: true, count: result.rowCount, data: result.rows });
  } catch (error) {
    console.error("Logs error:", error.message);
    res.status(500).json({ success: false, message: "Unable to retrieve authentication logs" });
  }
});

const upload = multer({ storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024, files: 1 } });

function normalizeLog(row) {
  const username = String(row.username || "").trim();
  const source_ip = String(row.source_ip || row.ip || "").trim();
  const status = String(row.status || "").trim().toLowerCase();
  const event_time = new Date(row.event_time || row.timestamp);
  const event_type = String(row.event_type || "login").trim();
  if (!username || username.length > 255) throw new Error("Invalid username");
  if (!net.isIP(source_ip)) throw new Error(`Invalid IP address: ${source_ip}`);
  if (!["success", "failed"].includes(status)) throw new Error(`Invalid status for ${username}`);
  if (Number.isNaN(event_time.getTime())) throw new Error(`Invalid event timestamp for ${username}`);
  if (event_type.length > 50) throw new Error("Event type is too long");
  return { username, source_ip, status, event_time, event_type,
    user_agent: row.user_agent || null, raw_event: row };
}

app.post("/logs/upload", upload.single("file"), async (req, res) => {
  const client = await pool.connect();
  try {
    let rows;
    if (req.file) {
      const content = req.file.buffer.toString("utf8");
      if (req.file.originalname.toLowerCase().endsWith(".csv")) {
        rows = parse(content, { columns: true, skip_empty_lines: true, trim: true });
      } else if (req.file.originalname.toLowerCase().endsWith(".json")) {
        const parsed = JSON.parse(content);
        rows = Array.isArray(parsed) ? parsed : parsed.logs;
      } else {
        return res.status(400).json({ success: false, message: "Only CSV and JSON files are supported" });
      }
    } else {
      rows = Array.isArray(req.body) ? req.body : req.body.logs;
    }
    if (!Array.isArray(rows) || rows.length === 0)
      return res.status(400).json({ success: false, message: "No authentication log records provided" });
    if (rows.length > 10000)
      return res.status(400).json({ success: false, message: "Maximum upload size is 10,000 records" });
    const normalized = rows.map(normalizeLog);
    await client.query("BEGIN");
    const insertQuery = `INSERT INTO authentication_logs (
      username, source_ip, status, event_time, event_type, user_agent, raw_event
    ) VALUES ($1,$2,$3,$4,$5,$6,$7)`;
    for (const log of normalized) {
      await client.query(insertQuery, [log.username, log.source_ip, log.status,
        log.event_time, log.event_type, log.user_agent, JSON.stringify(log.raw_event)]);
    }
    await client.query("COMMIT");
    const detection = await runDetection();
    res.status(201).json({ success: true,
      message: "Authentication logs imported successfully",
      imported: normalized.length, detection });
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Log upload error:", error.message);
    res.status(400).json({ success: false, message: error.message || "Log import failed" });
  } finally { client.release(); }
});

// Threat alerts and incident status history
app.get("/alerts", async (req, res) => {
  try {
    const { severity, status } = req.query;
    const conditions = []; const values = [];
    if (severity) { values.push(severity.toLowerCase()); conditions.push(`severity = $${values.length}`); }
    if (status) { values.push(status.toLowerCase()); conditions.push(`status = $${values.length}`); }
    const whereClause = conditions.length ? `WHERE ${conditions.join(" AND ")}` : "";
    const result = await pool.query(
      `SELECT * FROM threat_alerts ${whereClause} ORDER BY created_at DESC LIMIT 100`, values);
    res.json({ success: true, count: result.rowCount, data: result.rows });
  } catch (error) {
    console.error("Alerts error:", error.message);
    res.status(500).json({ success: false, message: "Unable to retrieve threat alerts" });
  }
});
app.get("/alerts/:id", async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id <= 0)
      return res.status(400).json({ success: false, message: "Invalid alert ID" });
    const alert = await pool.query("SELECT * FROM threat_alerts WHERE id = $1", [id]);
    if (!alert.rowCount) return res.status(404).json({ success: false, message: "Alert not found" });
    const history = await pool.query(
      `SELECT * FROM alert_events WHERE alert_id = $1 ORDER BY changed_at DESC`, [id]);
    res.json({ success: true, data: { ...alert.rows[0], history: history.rows } });
  } catch (error) {
    console.error("Alert detail error:", error.message);
    res.status(500).json({ success: false, message: "Unable to retrieve alert" });
  }
});
app.patch("/alerts/:id/status", async (req, res) => {
  const client = await pool.connect();
  try {
    const id = Number(req.params.id);
    const { status, note } = req.body;
    const valid = ["open", "investigating", "resolved", "false_positive"];
    if (!Number.isSafeInteger(id) || id <= 0)
      return res.status(400).json({ success: false, message: "Invalid alert ID" });
    if (!valid.includes(status))
      return res.status(400).json({ success: false, message: "Invalid alert status", allowed: valid });
    if (note !== undefined && (typeof note !== "string" || note.length > 1000))
      return res.status(400).json({ success: false, message: "Note must be a string of at most 1000 characters" });
    await client.query("BEGIN");
    const current = await client.query(
      `SELECT id, status FROM threat_alerts WHERE id = $1 FOR UPDATE`, [id]);
    if (!current.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ success: false, message: "Alert not found" });
    }
    const previousStatus = current.rows[0].status;
    const updated = await client.query(
      `UPDATE threat_alerts SET status = $1 WHERE id = $2 RETURNING *`, [status, id]);
    if (previousStatus !== status || note) {
      await client.query(`INSERT INTO alert_events (
        alert_id, previous_status, new_status, note
      ) VALUES ($1, $2, $3, $4)`, [id, previousStatus, status, note || null]);
    }
    await client.query("COMMIT");
    res.json({ success: true, message: "Alert status updated successfully", data: updated.rows[0] });
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Alert update error:", error.message);
    res.status(500).json({ success: false, message: "Unable to update alert status" });
  } finally { client.release(); }
});

// Analytics
app.get("/analytics/activity", async (req, res) => {
  try {
    const hours = Math.min(Math.max(parseInt(req.query.hours, 10) || 24, 1), 168);
    const result = await pool.query(`
      WITH hourly AS (
        SELECT date_trunc('hour', event_time) AS hour, COUNT(*) AS total_events,
          COUNT(*) FILTER (WHERE status = 'failed') AS failed_logins,
          COUNT(*) FILTER (WHERE status = 'success') AS successful_logins
        FROM authentication_logs
        WHERE event_time >= NOW() - ($1 * INTERVAL '1 hour')
        GROUP BY date_trunc('hour', event_time)
      ),
      timeline AS (
        SELECT generate_series(date_trunc('hour', NOW()) - (($1 - 1) * INTERVAL '1 hour'),
          date_trunc('hour', NOW()), INTERVAL '1 hour') AS hour
      )
      SELECT timeline.hour, COALESCE(hourly.total_events, 0)::int AS total_events,
        COALESCE(hourly.failed_logins, 0)::int AS failed_logins,
        COALESCE(hourly.successful_logins, 0)::int AS successful_logins
      FROM timeline LEFT JOIN hourly ON timeline.hour = hourly.hour ORDER BY timeline.hour ASC
    `, [hours]);
    res.json({ success: true, period_hours: hours, count: result.rowCount, data: result.rows });
  } catch (error) {
    console.error("Activity analytics error:", error.message);
    res.status(500).json({ success: false, message: "Unable to retrieve activity analytics" });
  }
});
app.get("/analytics/top-ips", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT source_ip, COUNT(*) AS total_attempts,
        COUNT(*) FILTER (WHERE status = 'failed') AS failed_attempts,
        COUNT(DISTINCT username) AS targeted_accounts
      FROM authentication_logs
      WHERE event_time >= NOW() - INTERVAL '24 hours'
      GROUP BY source_ip ORDER BY failed_attempts DESC, total_attempts DESC LIMIT 10`);
    res.json({ success: true, data: result.rows });
  } catch (error) {
    console.error("Top IP analytics error:", error.message);
    res.status(500).json({ success: false, message: "Unable to retrieve IP analytics" });
  }
});
app.get("/analytics/authentication-summary", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT COUNT(*) AS total,
        COUNT(*) FILTER (WHERE status = 'success') AS successful,
        COUNT(*) FILTER (WHERE status = 'failed') AS failed,
        COUNT(DISTINCT source_ip) AS unique_ips,
        COUNT(DISTINCT username) AS unique_users
      FROM authentication_logs WHERE event_time >= NOW() - INTERVAL '24 hours'`);
    res.json({ success: true, data: result.rows[0] });
  } catch (error) {
    console.error("Authentication summary error:", error.message);
    res.status(500).json({ success: false, message: "Unable to retrieve authentication summary" });
  }
});

// Detection execution and history
app.post("/detections/run", async (req, res) => {
  try { res.json(await runDetection()); }
  catch (error) {
    console.error("Detection execution failed:", error.message);
    res.status(500).json({ success: false, message: "Detection execution failed" });
  }
});
app.get("/detections/history", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM detection_history ORDER BY executed_at DESC LIMIT 50`);
    res.json({ success: true, count: result.rowCount, data: result.rows });
  } catch (error) {
    console.error("Detection history error:", error.message);
    res.status(500).json({ success: false, message: "Unable to retrieve detection history" });
  }
});

app.get("/", (req, res) => res.json({
  name: "Cyber Threat Trace API", version: "1.0.0", status: "running"
}));
app.use((req, res) => res.status(404).json({ success: false, message: "API endpoint not found" }));
app.use((error, req, res, next) => {
  console.error("Unhandled error:", error.message);
  res.status(500).json({ success: false, message: "Internal server error" });
});

export const handler = serverless(app);
