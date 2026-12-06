# Cyber Threat Trace — Database-Free Demo

This version keeps the existing React UI and adds a lightweight Express API in one backend file. It does not use PostgreSQL, database credentials, migrations, Netlify Functions, or a separate client/server folder.

## Run locally (Windows / VS Code)

1. Install Node.js 18 or newer.
2. Extract this ZIP and open the extracted `cyber-threat-trace-demo` folder in VS Code.
3. Open Terminal → New Terminal and run:

   ```powershell
   npm install
   npm run dev
   ```

4. Open **http://localhost:5173**.
5. Upload `sample-data/demo-logs.json` (or `sample-data/attack-simulation.json`).

The API health endpoint is **http://localhost:5000/api/health**.

## Build and run as one local server

```powershell
npm install
npm run build
npm start
```

Then open **http://localhost:5000**.

## What works

- CSV and JSON log uploads (5 MB maximum, up to 10,000 records).
- Log validation and display in the existing UI.
- Brute-force detection: 5 failed attempts for the same IP/account within 10 minutes.
- Account-enumeration detection: 3 distinct usernames targeted from one IP within 15 minutes.
- Suspicious-IP detection: 10 failed attempts from one IP within 15 minutes.
- Dashboard statistics, severity breakdown, activity chart, top IPs, alerts, and detection history.

The detection thresholds are retained from the original project's detection engine. For predictable sample-data demonstrations, the time windows are evaluated relative to the newest event in the uploaded dataset.

## Demo limitation

This is intentionally database-free. Uploaded logs, alerts, and history live in server memory and are cleared when the backend restarts. It is suitable for a local demonstration, not persistent production monitoring.
