# EOL & Driver Health Lifecycle Engine

Automated end-of-life visibility for managed client environments. Ingests RMM software/driver inventory data, cross-references against the [endoflife.date](https://endoflife.date) API, and generates an interactive branded dashboard with device-level drill-down and case creation.

## Quick Start (Local)

```bash
# With live API (requires internet)
python eol_engine.py data/inventory.csv -o report.html

# Offline mode (uses built-in EOL database)
python eol_engine.py data/inventory.csv -o report.html --no-api
```

Open `report.html` in any browser. No dependencies beyond Python 3.8+ standard library.

## GitHub Pages Deployment

1. Create a **private** GitHub repo
2. Push this folder to it
3. Go to **Settings → Pages → Source → GitHub Actions**
4. Go to **Actions** tab → click **"Build EOL Report & Deploy"** → **Run workflow**
5. Your dashboard will be live at `https://<org>.github.io/<repo>/`

The workflow runs automatically every Monday at 7am CT, or whenever you push updated inventory data to `data/`.

## Updating Inventory Data

Replace `data/inventory.csv` with a fresh RMM export. The engine auto-detects these column layouts:

**Full format:** `Client ID, Branch Name, Endpoint ID, Device Name, Application Name, Vendor, Version, Install Date`

**Simple format:** `Application Name, Vendor, Version`

Push to main — GitHub Actions rebuilds and redeploys automatically.

## Multiple Inventory Files

To process multiple CSVs (e.g., one per client), concatenate them:

```bash
# Combine multiple exports (skip headers on subsequent files)
head -1 client1.csv > data/inventory.csv
for f in client*.csv; do tail -n +2 "$f" >> data/inventory.csv; done
```

## Dashboard Features

- **Software EOL tab** — urgency-tiered view of all EOL-trackable software
- **Driver Health tab** — age-based risk scoring with known-issue flagging
- **Unmatched Review tab** — major vendor software not yet in the EOL database
- **Client selector** — filter everything by client (designed for 500+)
- **Device drill-down** — click any row to see every affected endpoint ID, device name, branch
- **Create Case** — generates structured JSON payloads for ticketing integration
- **Bulk case export** — one-click case creation for all critical + high items
- **CSV export** — from any filtered view or device drill-down

## EOL Data Sources

1. **endoflife.date API** (primary) — 300+ products, community-maintained
2. **Built-in database** (fallback) — ~60 critical products hardcoded with known EOL dates

The engine tries the API first and falls back to built-in data if unreachable.
