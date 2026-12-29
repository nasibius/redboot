<div align="center">
  <img src="logo.jpg" width="112" alt="RedBoot wolf">
  <h1>RedBoot</h1>
  <p>A Telegram security assistant for checking messages, protecting accounts and prioritizing security fixes.</p>
  <p><a href="https://t.me/redboot7_bot">Open RedBoot in Telegram</a> · English by default · Русский в настройках</p>
</div>

## Try it in a private chat

| Send | What happens |
| --- | --- |
| A forwarded message or a link | Local checks flag mismatched destinations, urgency, requests for codes, shortened links and other warning signs. The bot never visits the supplied URL. |
| <code>/check example.com</code> | Review the exact domain, public IP or file hash before requesting its VirusTotal report. No files are submitted to VirusTotal. |
| A screenshot or QR code | Read web addresses from QR codes or scan English and Russian text for signs of deception. Crop out personal details. |
| “I shared my Telegram code” | Get all three recovery steps at once. Short incident statements also work for Google accounts, other passwords, payments, remote access, downloads and opened links. Use <code>/incident</code> for a starting point. |
| “I ended that session. How do I check it worked?” | Continue a conversation without selecting a tool. Use <code>/clear</code> to start fresh. |
| “What should I check after fixing CVE-2021-44228?” | Ask about a specific CVE with the public report in context. |
| <code>/radar Chrome</code> | Search CISA KEV by product, vendor, CVE or advisory text. Description-only matches are labeled. Filter for reported ransomware use. Open a result for CISA guidance and opt in to product alerts. |
| <code>/watch</code> | Follow a vendor or browse recent additions to the CISA catalog. From a CVE report, watch for that specific ID. |
| <code>/cve CVE-2021-44228 CVE-2023-23397</code> | Compare up to five CVEs. Review known exploitation first, then EPSS and CVSS where available. |
| <code>CVE-2021-44228</code> | See a sourced CVE record, severity, exploitation signals when available and an optional AI explanation. Save up to ten CVEs. Use <code>/saved</code> to compare the five most recently saved. |
| <code>/news</code> | Read five recent headlines from The Hacker News and BleepingComputer. Use <code>/digest</code> to choose a delivery time in UTC. |

Choose **Brief** for immediate next steps, **Learn** for examples, or **Pro** for technical context and verification. Change language in **Settings** or with /language. News headlines and source excerpts retain their original language.

## What the checks mean

Local checks use heuristics. The bundled [Public Suffix List](https://publicsuffix.org/learn/) helps distinguish a site domain from a subdomain, including common hosting services. RedBoot flags some mixed alphabets, lookalike spellings, misleading link labels and cross-site redirect parameters. It never follows those parameters or adds the nested destination to a VirusTotal request. A quiet report cannot establish that a link is safe. [VirusTotal](https://docs.virustotal.com/reference/domain-info) may share queried indicators publicly. Only submit public indicators. RedBoot strips URL credentials, paths, parameters and fragments before asking you to confirm a host lookup.

The primary source is [NVD](https://nvd.nist.gov/), with [CVE.org](https://www.cve.org/) as a fallback. CVSS measures severity. [FIRST EPSS](https://www.first.org/epss/) estimates exploitation probability over the next 30 days. The [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) flag uses the catalog, its [official mirror](https://github.com/cisagov/kev-data) or the NVD listing date. Missing fields are omitted. Confirm applicability with your software vendor before acting.

Alerts are opt-in and separate from the daily news digest. Select among twelve preset filters, up to ten products and up to ten individual CVEs. Product alerts use the catalog’s vendor and product labels, ignoring case. Mentions in advisory text expand search results only. A vendor renaming a product may affect coverage. Searching and filtering never subscribes you. Vendor filters use the catalog’s vendor name, with an additional product match for Android. The first check records existing matches without sending them. Hourly checks send up to four new matches per user per run. A failed delivery can be retried. Alerts are best effort and do not establish which products you run.

Recovery guidance draws on the [Telegram FAQ](https://telegram.org/faq#q-my-phone-was-stolen-what-do-i-do), [Google Account Help](https://support.google.com/accounts/answer/6294825) and the [FTC](https://consumer.ftc.gov/articles/what-do-if-you-were-scammed). RedBoot cannot inspect your device or confirm that a session was terminated.

## Run your own instance

Use Python 3.11 or newer. Create a bot via [BotFather](https://t.me/BotFather). Use a separate token for development.

```sh
git clone https://github.com/nasibius/redboot.git
cd redboot
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp -n .env.example .env
# Set TELEGRAM_TOKEN and any optional keys in .env
.venv/bin/python -m redboot
```

| Variable | Purpose |
| --- | --- |
| TELEGRAM_TOKEN | Required Telegram bot credential |
| GEMINI_API_KEY | Optional key for a dedicated, unbilled Google AI Studio project |
| GEMINI_FREE_KEY_SHA256 | Lowercase SHA-256 hex digest of the independently verified free key. AI stays off if missing or mismatched. |
| VIRUSTOTAL_API_KEY | Enables reputation lookups for public domains, IPs, MD5, SHA-1 and SHA-256 |
| NVD_API_KEY | Optional NVD key |
| OWNER_ID | Optional numeric Telegram user ID for /stats and /testdigest. The preview goes only to the owner. |
| DB_PATH | SQLite file, defaults to subscribers.db |
| REDBOOT_VISION_SOCKET | Optional Unix socket for the [sandboxed image worker](ops/README.md). Otherwise the worker runs as a local subprocess under the bot account. |
| PORT | Optional HTTP liveness probe at /healthz for web-service hosts |

### Free-tier chat

Verify the exact key's **Free tier** project in [Google AI Studio](https://aistudio.google.com/api-keys). Leave billing disconnected. After verification, set the key in the private environment file. For local setup with a blank pin, this command writes the pin without printing the secret.

```sh
.venv/bin/python -c 'from dotenv import dotenv_values, set_key; import hashlib; key=dotenv_values(".env")["GEMINI_API_KEY"]; assert key; set_key(".env","GEMINI_FREE_KEY_SHA256",hashlib.sha256(key.encode()).hexdigest(),quote_mode="never")'
```

Only `gemini-3.5-flash-lite` is used, with no paid fallback, search tools or automatic generation retries. The bot reserves at most 12 attempts per rolling minute and 450 per rolling 24 hours across users. Only timestamps are stored for quota enforcement. Provider limits can be lower. A billing or authorization error disables generation for the rest of the process. Inspections, incident guides and public CVE cards still work. The pin detects key replacement, **not changes to cloud billing**. Disable chat by unsetting the key before changing billing. See [Google billing](https://ai.google.dev/gemini-api/docs/billing).

For screenshot text recognition, install Tesseract with English and Russian language data. QR decoding works without it. The bot accepts JPEG and PNG up to 4 MiB, 6 megapixels and 6000 pixels per side. QR detection takes precedence over OCR. Only HTTP(S) links from the first eight codes are considered. Check the spelling of extracted addresses before requesting a report.

Run **one polling process per token**. The worker command is `python -m redboot`. Existing `python bot_ai.py` deployments also work. Stop any old instance before starting a replacement. A Telegram 409 usually indicates another poller or a webhook. Use /version to verify the running release.

For Render, use an always-on worker and keep DB_PATH on a [persistent disk](https://render.com/docs/disks), e.g. /var/data/subscribers.db with a disk mounted at /var/data. An ephemeral filesystem loses changes on redeploy. To upgrade, back up the old SQLite file while the worker is stopped, place it at DB_PATH and start the worker. The existing subscribers table is imported in place. The default delivery hour is 07:00 UTC. The scheduler checks every five minutes within the selected hour and skips identical editions.

## Production updates

The Oracle Cloud worker checks GitHub main every minute. Each new revision must pass the test suite and signal readiness after startup. Send /version to see the running commit. See the [deployment guide](ops/README.md) for monitoring and recovery.

## Privacy and limits

- Gemini receives ordinary questions plus a bounded context of up to eight exchanges (initial problem and recent turns), with a 12,000-character conversation budget. Raw scans, forwarded text and /check input stay local. Follow-up questions can include fixed signal labels, incident categories, reputation counts or public CVE reports. The [unpaid service terms](https://ai.google.dev/gemini-api/terms) allow Google to use content for product improvement. Do not send secrets or private records. Filtering is best effort.
- Catalog search terms stay in memory for up to ten minutes of inactivity. Only the public catalog is downloaded. Selected vendor and product names are saved when you choose to follow them.
- SQLite stores user IDs, preferences, saved CVEs, alert topics, seen CVE IDs and delivery state. Existing quiz and plan data remains deletable through /privacy. Images are processed in memory. /clear and /start reset temporary chat, search and pending check state. Telegram history and external provider records are separate.
- Chat context expires after 30 minutes of inactivity and may be evicted earlier under memory pressure. Confirmation buttons expire in 10 minutes. Public reports are cached for 15 minutes. Chat, scans and lookups share a budget of eight units per minute per user. Each CVE in a comparison uses one unit. Owner-only /stats shows aggregate handler time, cache use and AI fallback counts since startup. The p95 calculation uses the last 500 handler durations.
- Keep .env, logs, backups and databases outside version control. Never rely on removing a file from the current tree to erase earlier revisions.

## Test without credentials

```sh
.venv/bin/python -m unittest discover -v
```

The suite uses synthetic Telegram messages, mocked HTTP providers and temporary databases. It never sends a broadcast. See the [load tests and capacity limits](ops/performance.md) for reproducible burst, steady traffic and provider simulations.
