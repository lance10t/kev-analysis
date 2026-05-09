# KEV time-to-exploit dashboard

Tracks the gap between CVE publication and known exploitation, framed against the
post-Mythos / GPT-5.5-Cyber threat environment that's drawing regulatory attention.

## Architecture

```
                     ┌──────────────┐         ┌──────────────┐
   reverse proxy ───▶│  web (Next)  │────────▶│  api (FastAPI)│
   (TLS terminator)  │   :3000      │  /api   │   :8000       │
                     └──────────────┘         └──────┬────────┘
                                                     │ httpx
                                          ┌──────────┼───────────┐
                                          ▼          ▼           ▼
                                       CISA KEV    NVD     VulnCheck KEV
                                                     │
                                                     ▼
                                              SQLite (./data)
```

Two containers, one network, one volume for the SQLite file. Web is exposed only on
`127.0.0.1:3000` so the reverse proxy on the host can target it directly.

## Data sources

- **CISA KEV** — `dateAdded`, vendor, product, ransomware-use flag. Free, no auth.
- **NVD CVE 2.0** — `published`, CVSS v3 score/severity. Free; **use an API key** —
  unauthenticated rate-limit (~5 req/30s) makes a full enrichment of 1500 CVEs take
  ~2 hours. With a key, ~15 minutes.
- **VulnCheck KEV** — richer first-known-exploit dates. Optional, requires API key.
- **EPSS** (FIRST.org) — daily exploit-prediction scores from
  [`epss.cyentia.com`](https://epss.cyentia.com/). Free, no auth, single ~30 MB CSV
  download. Lets you see how well the prediction model ranked CVEs that ended up on
  KEV.

## Cohort methodology

Trend cohorts use **CVE publication quarter, ≥ 2022-01-01**. KEV launched in Nov 2021
and CISA back-filled hundreds of pre-2022 CVEs, which makes naive trends meaningless
unless filtered. An "all-time" toggle is provided for context.

Recent quarters are right-censored: a CVE published last week that will eventually be
exploited may not be on KEV yet, so very recent medians are biased low. The dashboard
is honest about this in the methodology footer.

## Quick start (local dev)

### API

```bash
cd api
python3 -m venv .venv && source .venv/bin/activate
pip install -e .  # or: pip install fastapi uvicorn sqlalchemy pydantic pydantic-settings httpx apscheduler numpy

# One-shot refresh from the CLI (recommended for the first run)
python -m app.cli refresh

# Or start the server (it will run an initial refresh in the background if DB is empty)
uvicorn app.main:app --reload
```

API docs at `http://localhost:8000/docs`.

### Web

```bash
cd web
npm install
NEXT_PUBLIC_API_BASE=http://localhost:8000 npm run dev
```

Dashboard at `http://localhost:3000`.

## Production (Docker Compose)

```bash
cp .env.example .env
# edit .env to add KEV_NVD_API_KEY (strongly recommended)

docker compose up -d --build

# tail logs
docker compose logs -f api
```

The web container binds to `127.0.0.1:3000`. Point your reverse proxy (Caddy / Nginx /
Traefik) at it. Caddy example:

```caddy
kev.example.com {
  encode gzip zstd
  reverse_proxy 127.0.0.1:3000
}
```

## Endpoints

| Method | Path                                            | Purpose                                     |
| ------ | ----------------------------------------------- | ------------------------------------------- |
| GET    | `/api/snapshot`                                 | Headline KPIs (now incl. median EPSS)       |
| GET    | `/api/trend?bucket=quarter`                     | Cohort trend with median + 95% CI + IQR     |
| GET    | `/api/alerts`                                   | QoQ alert cards with significance flag      |
| GET    | `/api/vulnerabilities?sort=&vendor=&cwe=`       | CVE drilldown (filterable, sortable)        |
| GET    | `/api/breakdown/cwe?top_n=20`                   | Top CWE categories with median time-to-KEV  |
| GET    | `/api/breakdown/leaderboard?group=vendor`       | Vendor or product leaderboard               |
| GET    | `/api/breakdown/movers`                         | Vendors with biggest time-to-KEV regression |
| POST   | `/api/refresh`                                  | Trigger a refresh now                       |
| GET    | `/api/refresh/last`                             | Status of the most recent run               |
| GET    | `/healthz`                                      | Liveness                                    |

## Refresh schedule

APScheduler runs in-process inside the API container. Default: day 1 of each month at
03:00 UTC. Tune via `KEV_REFRESH_CRON_DAY` and `KEV_REFRESH_CRON_HOUR` env vars.

## Important caveats

- **"Time-to-KEV" is not "time-to-exploitation".** It measures the gap from CVE
  publication to CISA cataloging. Real exploitation typically precedes the listing.
  VulnCheck's `first_exploited` field, when available, is closer to the truth.
- **Sample sizes are small.** KEV adds 10–40 CVEs/month. Quarterly aggregation is the
  natural unit; alerts use a bootstrap p-value to flag whether deltas are real.
- **Back-fill bias.** Pre-2022 CVEs are excluded from trend views by default for the
  reasons above.
