const express = require('express');
const multer = require('multer');
const { parse } = require('csv-parse/sync');
const net = require('node:net');
const path = require('node:path');
const fs = require('node:fs');

const app = express();
const PORT = Number(process.env.PORT || 5000);
app.use(express.json({ limit: '2mb' }));

// Demo mode: data is held in memory and resets when the server restarts.
let logs = [];
let alerts = [];
let history = [];
let nextAlertId = 1;
let nextLogId = 1;
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024, files: 1 } });

function normalizeLog(row) {
  const username = String(row.username || '').trim();
  const source_ip = String(row.source_ip || row.ip || '').trim();
  const status = String(row.status || '').trim().toLowerCase();
  const event_time = new Date(row.event_time || row.timestamp);
  const event_type = String(row.event_type || 'login').trim();
  if (!username || username.length > 255) throw new Error('Invalid username');
  if (!net.isIP(source_ip)) throw new Error(`Invalid IP address: ${source_ip}`);
  if (!['success', 'failed'].includes(status)) throw new Error(`Invalid status for ${username}`);
  if (Number.isNaN(event_time.getTime())) throw new Error(`Invalid event timestamp for ${username}`);
  if (event_type.length > 50) throw new Error('Event type is too long');
  return { id: nextLogId++, username, source_ip, status, event_time: event_time.toISOString(), event_type, user_agent: row.user_agent || null, raw_event: row };
}

const RULES = [
  { type: 'BRUTE_FORCE', name: 'Brute Force Attack', severity: 'high', threshold: 5, windowMinutes: 10 },
  { type: 'ACCOUNT_ENUMERATION', name: 'Account Enumeration', severity: 'high', threshold: 3, windowMinutes: 15 },
  { type: 'SUSPICIOUS_IP', name: 'Suspicious IP Activity', severity: 'critical', threshold: 10, windowMinutes: 15 }
];

function runDetection() {
  const failed = logs.filter(x => x.status === 'failed');
  const newest = logs.reduce((m, x) => Math.max(m, new Date(x.event_time).getTime()), 0);
  const found = [];
  const inWindow = (row, minutes) => newest - new Date(row.event_time).getTime() <= minutes * 60000;
  const addAlert = (rule, ip, username, rows, occurrences) => {
    const existing = alerts.find(a => a.alert_type === rule.type && a.source_ip === ip && (a.username || null) === (username || null) && ['open', 'investigating'].includes(a.status));
    if (existing) {
      existing.occurrences = Math.max(existing.occurrences, occurrences);
      existing.last_seen = rows.reduce((m, x) => new Date(x.event_time) > new Date(m) ? x.event_time : m, rows[0].event_time);
      return;
    }
    const first = rows.reduce((m, x) => new Date(x.event_time) < new Date(m) ? x.event_time : m, rows[0].event_time);
    const last = rows.reduce((m, x) => new Date(x.event_time) > new Date(m) ? x.event_time : m, rows[0].event_time);
    const alert = { id: nextAlertId++, alert_type: rule.type, severity: rule.severity, title: rule.name, description: `${occurrences} failed authentication attempts detected from ${ip}${username ? ` against ${username}` : ''}.`, source_ip: ip, username: username || null, occurrences, first_seen: first, last_seen: last, status: 'open', created_at: new Date().toISOString() };
    alerts.unshift(alert); found.push(rule.type);
  };

  // Rule 1: >=5 failed attempts for the same IP and account within 10 minutes.
  const byIpUser = new Map();
  for (const row of failed.filter(x => inWindow(x, 10))) {
    const key = `${row.source_ip}|${row.username}`;
    if (!byIpUser.has(key)) byIpUser.set(key, []);
    byIpUser.get(key).push(row);
  }
  for (const [key, rows] of byIpUser) if (rows.length >= 5) {
    const [ip, username] = key.split('|');
    addAlert(RULES[0], ip, username, rows, rows.length);
  }

  // Rule 2: >=3 distinct usernames targeted from one IP within 15 minutes.
  const byIp = new Map();
  for (const row of failed.filter(x => inWindow(x, 15))) {
    if (!byIp.has(row.source_ip)) byIp.set(row.source_ip, []);
    byIp.get(row.source_ip).push(row);
  }
  for (const [ip, rows] of byIp) if (new Set(rows.map(x => x.username)).size >= 3) {
    addAlert(RULES[1], ip, null, rows, new Set(rows.map(x => x.username)).size);
  }
  // Rule 3: >=10 failed attempts from one IP within 15 minutes.
  for (const [ip, rows] of byIp) if (rows.length >= 10) addAlert(RULES[2], ip, null, rows, rows.length);

  const recordsScanned = failed.length;
  history.unshift({ id: Date.now(), rule_name: 'Authentication Threat Detection', records_scanned: recordsScanned, alerts_created: found.length, execution_status: 'completed', executed_at: new Date().toISOString() });
  return { success: true, records_scanned: recordsScanned, alerts_created: found.length, rules_evaluated: RULES.length, detected_rules: [...new Set(found)] };
}

function dashboardStats() {
  const severity = { low: 0, medium: 0, high: 0, critical: 0 };
  alerts.forEach(a => { severity[a.severity] = (severity[a.severity] || 0) + 1; });
  return {
    success: true, data: {
      authentication: { total: logs.length, failed: logs.filter(x => x.status === 'failed').length, successful: logs.filter(x => x.status === 'success').length },
      alerts: { total: alerts.length, open: alerts.filter(x => x.status === 'open').length, investigating: alerts.filter(x => x.status === 'investigating').length },
      severity,
      eventsLast24Hours: logs.length
    }
  };
}

app.get('/api/health', (_req, res) => res.json({ status: 'healthy', service: 'Cyber Threat Trace Demo API', mode: 'in-memory', database: 'not-required' }));
app.get('/api/dashboard/stats', (_req, res) => res.json(dashboardStats()));
app.get('/api/logs', (req, res) => {
  const limit = Math.min(Math.max(Number(req.query.limit) || 50, 1), 100);
  res.json({ success: true, count: Math.min(logs.length, limit), data: [...logs].sort((a, b) => new Date(b.event_time) - new Date(a.event_time)).slice(0, limit) });
});
app.get('/api/alerts', (req, res) => {
  let data = [...alerts];
  if (req.query.severity) data = data.filter(a => a.severity === String(req.query.severity).toLowerCase());
  if (req.query.status) data = data.filter(a => a.status === String(req.query.status).toLowerCase());
  res.json({ success: true, count: data.length, data: data.slice(0, 100) });
});
app.get('/api/alerts/:id', (req, res) => {
  const item = alerts.find(a => a.id === Number(req.params.id));
  if (!item) return res.status(404).json({ success: false, message: 'Alert not found' });
  res.json({ success: true, data: item });
});
app.patch('/api/alerts/:id/status', (req, res) => {
  const item = alerts.find(a => a.id === Number(req.params.id));
  const allowed = ['open', 'investigating', 'resolved', 'false_positive'];
  if (!item) return res.status(404).json({ success: false, message: 'Alert not found' });
  if (!allowed.includes(req.body.status)) return res.status(400).json({ success: false, message: 'Invalid alert status', allowed });
  item.status = req.body.status;
  res.json({ success: true, message: 'Alert status updated successfully', data: item });
});
app.get('/api/detections/history', (_req, res) => res.json({ success: true, count: history.length, data: history.slice(0, 50) }));
app.post('/api/detections/run', (_req, res) => res.json(runDetection()));
app.get('/api/analytics/activity', (_req, res) => {
  const groups = new Map();

  if (logs.length === 0) {
    return res.json({ success: true, data: [] });
  }

  const timestamps = logs.map(row => new Date(row.event_time).getTime());
  const latest = new Date(Math.max(...timestamps));

  // Create 24 hourly buckets ending at the latest uploaded event.
  const endHour = new Date(latest);
  endHour.setMinutes(0, 0, 0);

  for (let i = 23; i >= 0; i--) {
    const hour = new Date(endHour);
    hour.setHours(hour.getHours() - i);

    const key = hour.toISOString();

    groups.set(key, {
      hour: key,
      total_events: 0,
      failed_logins: 0,
      successful_logins: 0
    });
  }

  // Populate buckets with actual uploaded events.
  for (const row of logs) {
    const hour = new Date(row.event_time);
    hour.setMinutes(0, 0, 0);

    const key = hour.toISOString();
    const group = groups.get(key);

    if (!group) continue;

    group.total_events++;

    if (row.status === 'failed') {
      group.failed_logins++;
    } else {
      group.successful_logins++;
    }
  }

  res.json({
    success: true,
    data: [...groups.values()]
  });
});
app.get('/api/analytics/top-ips', (_req, res) => {
  const groups = new Map();
  for (const row of logs) {
    if (!groups.has(row.source_ip)) groups.set(row.source_ip, { source_ip: row.source_ip, total_attempts: 0, failed_attempts: 0, targeted_accounts: 0, users: new Set() });
    const g = groups.get(row.source_ip); g.total_attempts++; g.users.add(row.username); if (row.status === 'failed') g.failed_attempts++;
  }
  const data = [...groups.values()].map(({ users, ...x }) => ({ ...x, targeted_accounts: users.size })).sort((a, b) => b.failed_attempts - a.failed_attempts).slice(0, 10);
  res.json({ success: true, data });
});
app.get('/api/analytics/authentication-summary', (_req, res) => res.json({ success: true, data: { total: logs.length, successful: logs.filter(x => x.status === 'success').length, failed: logs.filter(x => x.status === 'failed').length, unique_ips: new Set(logs.map(x => x.source_ip)).size, unique_users: new Set(logs.map(x => x.username)).size } }));

app.post('/api/logs/upload', upload.single('file'), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ success: false, message: 'Please select a CSV or JSON file.' });
    const filename = req.file.originalname.toLowerCase();
    let rows;
    if (filename.endsWith('.csv')) rows = parse(req.file.buffer.toString('utf8').replace(/^\uFEFF/, ''), { columns: true, skip_empty_lines: true, trim: true });
    else if (filename.endsWith('.json')) {
      const jsonContent = req.file.buffer
        .toString('utf8')
        .replace(/^\uFEFF/, '')
        .trim();

      const parsed = JSON.parse(jsonContent);
      rows = Array.isArray(parsed) ? parsed : parsed.logs;
    } else return res.status(400).json({ success: false, message: 'Only CSV and JSON files are supported' });
    if (!Array.isArray(rows) || !rows.length) return res.status(400).json({ success: false, message: 'No authentication log records provided' });
    if (rows.length > 10000) return res.status(400).json({ success: false, message: 'Maximum upload size is 10,000 records' });
    const normalized = rows.map(normalizeLog);
    logs.push(...normalized);
    const detection = runDetection();
    res.status(201).json({ success: true, message: 'Authentication logs imported and analyzed successfully', imported: normalized.length, detection });
  } catch (error) {
    res.status(400).json({ success: false, message: error.message || 'Log import failed' });
  }
});

// Serve the production frontend after `npm run build`.
const dist = path.join(__dirname, 'dist');
if (fs.existsSync(dist)) {
  app.use(express.static(dist));
  app.get('*', (req, res) => res.sendFile(path.join(dist, 'index.html')));
}
app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ success: false, message: 'Internal server error' });
});
app.listen(PORT, () => console.log(`Cyber Threat Trace API running at http://localhost:${PORT}`));
