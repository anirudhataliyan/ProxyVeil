# ProxyVeil

**Expose what your API hides.**

ProxyVeil is a Python/FastAPI API security assessment workspace with a responsive dashboard, OpenAPI inventory, persistent scan history, passive checks, and sanitized HTML/JSON reports.

## Run locally

Python 3.12+ is recommended. From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
# Add your exact authorized API hostname to PROXYVEIL_ALLOWED_TARGET_HOSTS in .env.
uvicorn app.main:app --env-file .env --host 127.0.0.1 --port 8000 --reload
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) for the dashboard, `/docs` for the API, or `/health` for liveness. The dashboard and API bind to loopback in this development command; avoid exposing the unauthenticated development dashboard to a network.

Uvicorn loads `.env` because the run command includes `--env-file .env` (requires `python-dotenv`, included in the requirements). Set `PROXYVEIL_*` values there. For external API targets, put only the exact hostname in `PROXYVEIL_ALLOWED_TARGET_HOSTS` (no scheme, path, wildcard, or port), for example `api.example.com,staging.example.com`, then restart the app. The default SQLite database is `proxyveil.db` in the current directory. Generated reports are kept separately in `reports/generated/`.

Loopback targets are always allowed. To register an external API, configure its exact hostname in `PROXYVEIL_ALLOWED_TARGET_HOSTS`, a comma-separated allowlist (for example `api.example.com,staging.example.com`). External targets must use HTTPS and resolve only to public IP addresses when registered and when inspected. Arbitrary hostnames, private-network IPs, credentials in URLs, and redirects are not accepted/followed. Configure only systems you own or are explicitly authorized to assess.

## First assessment

1. Add a target using `http://127.0.0.1:<port>` or `http://localhost:<port>`. ProxyVeil seeds the inventory with common health, documentation, authentication, user, and profile route suggestions.
2. Treat those routes as **suggestions**, not as routes confirmed to exist. Use **Common endpoints** to restore missing suggestions, **Add endpoint** for a custom method/path, or upload an OpenAPI 3.x JSON/YAML file to inventory documented operations and parameters.
3. Use **Inspect** for one passive `GET` request to the registered target's base URL, or **Crawl** for bounded, same-origin discovery.
4. Review findings, the endpoint inventory, and the crawl coverage summary; download the generated JSON or HTML report.

### Bounded crawl

The dashboard's **Crawl** action (or `POST /api/targets/{target_id}/crawl`) is deliberately **loopback-only** and starts at the registered base URL. It makes sequential, same-origin GET requests and extracts HTML links, script assets, SPA route literals, form/input names (without submitting forms), query/path parameter names, robots.txt paths, sitemap locations, and conventional OpenAPI/Swagger documents. Concrete GET routes found in a parsed OpenAPI document may be requested; documented write methods are inventoried only. Each URL is deduplicated and DNS-pinned to a loopback address before request. Redirects are not followed.

The default caps are 100 attempted requests, depth 3, and 120 seconds. Configure `PROXYVEIL_CRAWL_MAX_URLS` (1–500), `PROXYVEIL_CRAWL_MAX_DEPTH` (0–10), and `PROXYVEIL_CRAWL_MAX_SECONDS` (1–3600); the API can also take `max_urls` and `max_depth` query parameters within their hard limits. Requests are sequential (concurrency 1), have no automatic retries, use `PROXYVEIL_REQUEST_TIMEOUT`, and abort responses larger than the default 2 MiB limit (`PROXYVEIL_MAX_RESPONSE_BODY_BYTES`, clamped to 1 KiB–16 MiB). URL query values are discarded before requests; secret-like query parameter names are omitted from the inventory. Reports distinguish URL coverage from passive-check coverage and include successful requests, auth-required status responses, parameters, inputs/forms examined, errors, truncation, checks run, and checks skipped. A scan is marked incomplete when any active test family remains skipped or discovery fails/truncates.

The passive assessment checks HTML security headers, sensitive-looking response property names (never values), CORS response configuration, cookie security flags (values discarded), verbose server-error signatures, and rate-limit headers. A missing CSRF-like form field is only a low-confidence review prompt. One GET cannot establish SQL injection, XSS, IDOR/BOLA, authorization, rate-limit enforcement, path traversal, upload behavior, or redirect exploitability, so those checks are explicitly reported as skipped rather than guessed.

For a local app that requires a pre-existing session, you may set `PROXYVEIL_SCAN_AUTHORIZATION` (for example a locally obtained `Bearer ...` value) or `PROXYVEIL_SCAN_COOKIE` in the ignored `.env`. These headers are only sent by the loopback-only crawl, are not logged or persisted, and are not used to perform login. Never commit `.env` or include credentials in a report. Current support does not compare multiple accounts or test session expiry.

To crawl the local Juice Shop from the dashboard, register `http://127.0.0.1:3000`, then click **Crawl** on that target. The API equivalent is:

```bash
curl -sS -X POST http://127.0.0.1:8000/api/targets \
  -H 'Content-Type: application/json' \
  -d '{"name":"Local OWASP Juice Shop","base_url":"http://127.0.0.1:3000"}'
# Use the returned target id:
curl -sS -X POST 'http://127.0.0.1:8000/api/targets/<TARGET_ID>/crawl?max_urls=100&max_depth=3'
```

The crawler is discovery plus passive response inspection, not a complete DAST engine. It does not submit forms, test authentication/authorization with accounts, mutate data, brute-force, or send injection/SSRF/command payloads. A GET request can still have side effects on a badly designed application; only use it on a lab or explicitly authorized target. Browser-only routes, computed JavaScript routes, parameterized spec paths, and endpoints blocked by the application may remain undiscovered or untested.

For richer evidence, open the target in your browser, exercise only the normal workflows you want to review, export a HAR archive from DevTools, then use **Analyze HAR**. The archive is analyzed locally (no replay); entries for other hosts are ignored. Captured values, cookies, authorization headers, and query values are discarded. The report retains normalized routes, status codes, header names/limited rate-limit metadata, and sensitive/privileged field names only. Review and sanitize HAR files before uploading because the upload is processed in memory by the local app.

The inspection request does not follow redirects, uses no environment-configured HTTP proxy, and never invokes imported endpoints. It records status/header metadata, observes rate-limit headers if present, and checks for missing browser security headers or secret-like response field names. Full response bodies and secret values are not stored.

### Deliberate safety boundaries

- `localhost`, `127.0.0.1`, and `::1` are accepted for target registration. External targets require an exact `PROXYVEIL_ALLOWED_TARGET_HOSTS` entry, HTTPS, and public DNS resolution; private-network addresses are rejected. The **Crawl** operation itself rejects every non-loopback target, even if registered.
- **Inspect** sends exactly one GET to the registered base URL. **Crawl** uses sequential same-origin GETs within explicit request/depth caps; redirects are not followed and form submissions or non-GET methods are never sent. There is no fuzzing, brute force, or exploit payload testing.
- OpenAPI imports build inventory only; operations are not automatically called.
- Inventory entries identify whether they are **Suggested**, **OpenAPI**, or **Custom**. Importing a spec updates its matching suggestions and leaves custom entries intact.
- HAR analysis can find evidence in traffic generated by ordinary use, including sensitive response properties, verbose server errors, submitted privileged-looking fields, URL-like inputs, and observed 429 responses. It is not proof of exploitability and never replays requests.
- Passive observations and crawled field names are leads for manual validation, not proof of exploitability. BOLA/IDOR requires two controlled accounts and object-level verification; mass-assignment, login workflows, account comparison, injection, and authorization checks are not automated in this build.
- Do not add credentials to target URLs or uploaded specifications. Secret-like fields are redacted before persistence/reporting.

## Features

- OpenAPI 3.x JSON/YAML parsing with methods, operations, tags, query/header parameters, request-body requirements, and declared security.
- Persistent SQLite targets, endpoint inventory, scan history, and findings.
- Loopback-only passive response inspection and rate-limit header observations.
- OpenAPI-only OWASP review prompts for object IDs, auth flows, write operations, pagination limits, privileged routes, suspicious path names, URL-like parameters, and operations documented without auth. These are low-confidence manual review leads; this feature sends zero target requests.
- Dashboard search, method/target filtering, severity filtering, activity history, and report downloads.
- Plugin registry foundation with explicit plugin registration; plugins analyze the captured response and must not issue additional requests.
- CI test workflow and a Docker image.

## Run tests

```bash
python -m pytest -q
```

Most tests are isolated and offline. To run the local Juice Shop integration test, start your deliberately vulnerable lab at `http://127.0.0.1:3000`, then run:

```bash
PROXYVEIL_JUICESHOP_INTEGRATION=1 \
PROXYVEIL_DATABASE_URL=sqlite:////tmp/proxyveil-juiceshop-test.db \
python -m pytest -q tests/integration/test_local_juiceshop.py
```

That integration check makes one root inspection and a bounded (50-request maximum) same-origin GET crawl, then verifies discovery and coverage reports under `reports/generated/`. It does not run exploit or fuzzing tests.

The test suite also imports three Apache-2.0-licensed OpenAPI JSON examples from APIs.guru (Authentiq, Apache Qakka, and NASA APOD). These are stored in `tests/fixtures/apisguru/` with their source URLs and checksums; parser and upload-route tests use them offline and do not call the documented APIs.

## Docker

```bash
docker build -t proxyveil .
docker run --rm -p 127.0.0.1:8000:8000 \
  -e PROXYVEIL_DATABASE_URL=sqlite:////app/proxyveil.db \
  proxyveil
```

The dashboard has no user authentication yet. Keep the port bound to loopback and use the container only for local development.

## Version roadmap status

The Day 1–7 MVP foundation is implemented for inventory, passive checks, bounded discovery, storage, dashboard, reports, tests, and packaging. The v0.2/v0.3/v1.0 extensibility and CI foundations are present. Active BOLA, mass-assignment, authentication-profile, and API-fuzzing workflows are intentionally not included: they need explicit authorization, controlled test accounts, and safeguards beyond this bounded read-only crawler. v0.4 AI analysis is not enabled; reports currently use deterministic remediation guidance.
