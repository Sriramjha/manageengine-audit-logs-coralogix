# ManageEngine Endpoint Central Audit Logs → Coralogix

Poll **ManageEngine Endpoint Central** SIEM audit logs every **5 minutes** and forward them to **Coralogix**.

Each run fetches events from the **last 5 minutes** (`interval=5`, `unit=M`) via the [ManageEngine SIEM Audit Logs API](https://www.manageengine.com/) (`GET /emsapi/server/auditLogs`), then ingests them using the [Coralogix REST API](https://coralogix.com/docs/developer-portal/apis/log-ingestion/coralogix-rest-api-singles/).

---

## Architecture

```text
┌─────────────────────┐     every 5 min (cron)     ┌──────────────────────────┐
│  cron + run_poll.sh │ ─────────────────────────► │ manageengine_audit_      │
└─────────────────────┘                            │ to_coralogix.py          │
                                                   └────────────┬─────────────┘
                                                                │
                    ┌───────────────────────────────────────────┴───────────────────────────┐
                    ▼                                                                       ▼
     GET /emsapi/server/auditLogs?interval=5&unit=M                          POST ingress.../logs/v1/singles
     (Zoho OAuth, Endpoint Central)                                          (Coralogix Send-Your-Data key)
```

---

## Prerequisites

| Component | Requirement |
|-----------|-------------|
| **Endpoint Central** | Cloud instance; admin access to create OAuth credentials |
| **Zoho API Console** | Self Client with **Admin** scope (per ManageEngine SIEM API doc) |
| **Coralogix** | Send-Your-Data API key + cluster domain (e.g. `ap3.coralogix.com`) |
| **Runtime** | Python 3.10+, Linux/macOS host or VM for cron |
| **Network** | Outbound HTTPS to Endpoint Central, Zoho Accounts, and Coralogix ingress |

---

## Implementation steps (for clients)

### Step 1 — Clone and install

```bash
git clone https://github.com/Sriramjha/manageengine-audit-logs-coralogix.git
cd manageengine-audit-logs-coralogix

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

chmod +x scripts/run_poll.sh
mkdir -p logs
```

### Step 2 — Create Zoho OAuth credentials (one-time)

1. Sign in to [Zoho API Console](https://api-console.zoho.com).
2. **Add Client** → type **Self Client**.
3. Open **Client Secret** tab → copy **Client ID** and **Client Secret**.
   - Client ID often looks like `1000.ABC123...` (see [Zoho OAuth docs](https://www.zoho.com/accounts/protocol/oauth.html)).
4. Open **Generate Code** tab:
   - Scope: use the **Admin** scope required by your ManageEngine SIEM integration (confirm with ManageEngine support/docs).
   - Time duration: 10 minutes.
   - Click **Create** and keep the code handy (used in Step 4).

Use the Zoho **accounts URL** for your region:

| Region | `ME_OAUTH_ACCOUNTS_URL` |
|--------|-------------------------|
| US (default) | `https://accounts.zoho.com` |
| EU | `https://accounts.zoho.eu` |
| India | `https://accounts.zoho.in` |
| Australia | `https://accounts.zoho.com.au` |

### Step 3 — Configure environment (secrets stay local)

```bash
cp .env.example .env
```

Edit `.env` — **never commit this file**:

| Variable | Example / notes |
|----------|-----------------|
| `ME_BASE_URL` | `https://endpointcentral.manageengine.com` (host only, no `/webclient#...`) |
| `ME_OAUTH_CLIENT_ID` | From Zoho console |
| `ME_OAUTH_CLIENT_SECRET` | From Zoho console |
| `ME_OAUTH_ACCOUNTS_URL` | See table above |
| `ME_AUDIT_INTERVAL` | `5` (default) |
| `ME_AUDIT_UNIT` | `M` = minutes (default) |
| `CORALOGIX_DOMAIN` | Your Coralogix domain, e.g. `ap3.coralogix.com` |
| `CORALOGIX_API_KEY` | DataFlow → API Keys → **Send Your Data** |
| `CORALOGIX_APPLICATION_NAME` | Logical app name in Coralogix |
| `CORALOGIX_SUBSYSTEM_NAME` | Logical subsystem name |

### Step 4 — First run (OAuth bootstrap)

```bash
source .venv/bin/activate
python manageengine_audit_to_coralogix.py
```

When prompted, paste the **authorization code** from Step 2. The script saves a refresh token to `.me_oauth_tokens.json` (gitignored). Cron runs will not prompt again.

**Non-interactive first run** (optional):

```bash
ME_OAUTH_AUTH_CODE='1000.xxx.yyy' python manageengine_audit_to_coralogix.py
```

Verify logs show events fetched and shipped with exit code `0`.

### Step 5 — Schedule cron (every 5 minutes)

Edit `crontab.example` and replace `/opt/manageengine-audit-coralogix` with your install path, then:

```bash
crontab -e
```

Add:

```cron
SHELL=/bin/bash
*/5 * * * * /path/to/manageengine-audit-logs-coralogix/scripts/run_poll.sh >> /path/to/manageengine-audit-logs-coralogix/logs/audit_sync.log 2>&1
```

Or install from the example file after editing paths:

```bash
# Review paths first, then:
crontab crontab.example
```

Confirm:

```bash
crontab -l
tail -f logs/audit_sync.log
```

### Step 6 — Validate in Coralogix

In **Logs**, query (adjust names to match `.env`):

```text
source logs
| filter $l.applicationname == 'manageengine-endpoint-central'
| filter $l.subsystemname == 'audit-logs'
```

You should see new events within a few minutes of cron starting.

---

## Configuration reference

| Variable | Default | Description |
|----------|---------|-------------|
| `ME_AUDIT_INTERVAL` | `5` | Relative lookback amount |
| `ME_AUDIT_UNIT` | `M` | `M` minutes, `H` hours, `D` days, etc. |
| `ME_PAGE_LIMIT` | `5000` | Max records per API page (100–5000) |
| `ME_REQUEST_DELAY_SECONDS` | `1` | Delay between pages (rate limit: 30 req / 5 min) |
| `ME_EVENT_MODULE` | (empty) | Optional comma-separated module filter |
| `CORALOGIX_BATCH_SIZE` | `500` | Records per Coralogix POST |

To run a **one-off backfill** (e.g. last 24 hours), temporarily set:

```env
ME_AUDIT_INTERVAL=24
ME_AUDIT_UNIT=H
```

Run manually once, then restore `5` / `M` for cron.

---

## Security

- `.env`, `.me_oauth_tokens.json`, and `logs/` are **gitignored** — do not force-add them.
- Restrict file permissions: `chmod 600 .env .me_oauth_tokens.json`
- Rotate Coralogix and OAuth credentials per your security policy.
- Use a dedicated service account / OAuth client per customer deployment.

---

## Troubleshooting

| Symptom | Likely cause | Action |
|---------|--------------|--------|
| Prompt for authorization code on every run | Missing `.me_oauth_tokens.json` | Re-run Step 4; check file permissions |
| `401` from ManageEngine | Expired/revoked token | Delete `.me_oauth_tokens.json`, re-authorize |
| `429` from ManageEngine | Rate limit (30 req / 5 min) | Increase `ME_REQUEST_DELAY_SECONDS`; avoid overlapping manual runs |
| HTML login page in error | Wrong `ME_BASE_URL` | Use `https://endpointcentral.manageengine.com` only |
| Coralogix `401/403` | Wrong API key type | Use **Send Your Data** key, not query API key |
| Duplicate events | Overlapping time windows | Expected at boundaries; use Coralogix queries/filters if needed |

---

## Manual run

```bash
source .venv/bin/activate
./scripts/run_poll.sh
```

---

## License

MIT — see [LICENSE](LICENSE).
