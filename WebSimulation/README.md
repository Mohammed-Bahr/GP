# Mini Enterprise API

A lightweight FastAPI asset in an isolated Cyber Range. It simulates business endpoints and authentication activity, writes one structured raw request event per HTTP request, and applies small in-process rules that write separate security alerts. It is a telemetry source, not a SIEM or production authentication system.

## Run

```bash
docker compose up -d --build
curl http://localhost:8000/health
```

API docs are at <http://localhost:8000/docs>. Stop with `docker compose down`.

## Activity and endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Application information |
| GET | `/health` | Health check |
| POST | `/auth/login` | Simulated demo login |
| GET | `/api/products`, `/api/users`, `/api/search` | Sample business APIs |
| GET | `/api/admin` | Lab-only role-header gate |
| GET | `/logs?limit=50` | Recent raw request events |
| GET | `/alerts?limit=50` | Recent generated alerts |

Demo accounts are `alice/password123`, `bob/hunter2`, and `admin/admin123`. These are intentionally fake. `/api/admin` accepts a caller controlled `X-Demo-Role: admin`; it demonstrates telemetry around an access gate and is not authentication. `/logs` and `/alerts` are also unauthenticated lab inspection endpoints. Keep the service isolated.

## Traffic generation

Install the generator dependency with `pip install httpx`, then run:

```bash
python -m traffic.generator --scenario normal
python -m traffic.generator --scenario failed_logins --attempts 6 --username alice --delay 0.05
python -m traffic.generator --scenario account_targeting
python -m traffic.generator --scenario login_after_failures --attempts 4 --username alice
python -m traffic.generator --scenario unauthorized_access
python -m traffic.generator --scenario api_enumeration
python -m traffic.generator --scenario mixed
```

Scenarios are deterministic. `--attempts` accepts 1–100, `--delay` accepts 0–10 seconds, `--username` selects a target for login scenarios, `--target-accounts` configures account-targeting attempts, and `--source-id` adds a simulation label. Source ID is not used as a client IP. Requests arrive from the actual generator host/container peer address. `X-Forwarded-For` is ignored by default.

## Telemetry

The Compose bind mount stores `logs/events.jsonl` and `logs/alerts.jsonl` on the host. Set `LOG_FILE` and `ALERT_LOG_FILE` to change their paths. Both files are append-only JSON Lines. Raw events include a UTC timestamp, unique event ID, request and correlation IDs, method, path only, direct peer IP, user agent, status, duration, scenario, safe username/user ID context when available, and safe details. Credentials, request bodies, query strings, and tokens are not logged. `X-Request-ID` is returned to the client; a valid `X-Correlation-ID` may associate related requests.

Current rules use in-memory 60-second windows (five minutes for successful login after failures):

| Rule | Trigger |
|---|---|
| `AUTH-001` | 5 failed logins from one source in 60 seconds |
| `AUTH-002` | Failures against 5 distinct usernames from one source in 60 seconds |
| `AUTH-003` | Successful login after 3 failures for that username in 5 minutes |
| `ACCESS-001` | 4 denied admin requests from one source in 60 seconds |
| `API-001` | 6 distinct `/api/` paths or 4 missing `/api/` paths from one source in 60 seconds |

An alert has a unique alert ID, rule/type/severity, source, description, evidence, status, and `related_event_ids` referencing raw event records. Repeated alerts for the same rule and source are suppressed for 60 seconds. Rules intentionally require patterns; one 401, 403, or 404 does not by itself generate an alert. Detector history and deduplication state reset when the process restarts, so this is suitable for a single local simulation process only.

Thresholds can be overridden with `DETECT_BRUTE_FORCE_THRESHOLD`, `DETECT_ACCOUNT_TARGETING_THRESHOLD`, `DETECT_SUCCESS_AFTER_FAILURES_THRESHOLD`, `DETECT_ADMIN_DENIALS_THRESHOLD`, `DETECT_ENUMERATION_PATHS_THRESHOLD`, and `DETECT_ENUMERATION_404_THRESHOLD`.

The request logger writes raw event then evaluates detections and writes matching alerts. File writes are locked within a process. There is no rotation or retention policy yet, so periodically clear/archive the host `logs/` files during long runs. Do not share the same files among multiple worker processes.

## Event examples

Normal request:

```json
{"timestamp":"2026-12-14T08:00:00.123Z","event_id":"e1","event_type":"health_check","request_id":"r1","correlation_id":"r1","method":"GET","endpoint":"/health","source_ip":"172.20.0.5","user_agent":"curl/8.0","status_code":200,"duration_ms":1.2,"scenario":"normal","username":null,"user_id":null,"details":{},"simulation_source_id":"generator-1"}
```

Failed login raw event (the password is absent):

```json
{"timestamp":"2026-12-14T08:00:01.123Z","event_id":"e2","event_type":"login_failure","request_id":"r2","correlation_id":"r2","method":"POST","endpoint":"/auth/login","source_ip":"172.20.0.5","user_agent":"cyber-range-traffic-generator/1.0","status_code":401,"duration_ms":1.4,"scenario":"failed_logins","username":"alice","user_id":1,"details":{"authentication_result":"failure","account_known":true},"simulation_source_id":"generator-1"}
```

Alert excerpt:

```json
{"alert_id":"a1","timestamp":"2026-12-14T08:00:05.123Z","rule_id":"AUTH-001","alert_type":"brute_force","severity":"high","source_ip":"172.20.0.5","username":"alice","description":"Repeated failed logins from one source","evidence":{"failed_attempts":5,"time_window_seconds":60},"related_event_ids":["e2","e3","e4","e5","e6"],"status":"new"}
```

## Integration notes and limits

JSONL is easy to tail, retain, and parse as a local Wazuh input later. Raw events and alerts are separate so an ingestion pipeline can normalize/deduplicate each stream and link alert evidence by event ID. Configure Wazuh to read the files only after choosing rotation and permissions. No Wazuh, Suricata, database, queue, incident grouping, or AI investigation integration is included.

Current limitations include fake header-based authorization, process-local detector state, cooldown-based alert deduplication, unbounded files without rotation, and limited detector coverage. The simulator treats direct peer IP as the source. If deployed behind a proxy, configure trusted proxy handling before using forwarded client addresses.
