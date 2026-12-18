Objective
- Build a minimal Dockerized FastAPI "Mini Enterprise API" that simulates normal and suspicious traffic and writes structured JSONL security telemetry.
- Verify the application end-to-end, including Docker Compose startup, traffic generation, log access, duplicate prevention, and persistence.
Requirements
- Stack: Python 3.12+, FastAPI, Uvicorn, Docker, Docker Compose, JSON Lines; no database, Redis, auth framework, frontend, LLM/ML, Wazuh, Suricata, or SIEM.
- Endpoints: GET /, GET /health, POST /auth/login, GET /api/products, GET /api/users, GET /api/admin, GET /api/search, GET /logs.
- Traffic generator scenarios: normal, failed_logins, unauthorized_access, api_enumeration, mixed; print a short summary.
- Log fields: timestamp, event_id, event_type, method, endpoint, source_ip, user_agent, status_code, duration_ms, scenario.
- Store one JSON object per line in logs/events.jsonl, persist through Docker, log normal and suspicious requests, and never log passwords, tokens, or sensitive bodies.
- /logs must have a reasonable default limit and a maximum limit.
- Keep code beginner-friendly, minimal, and readable; do not over-engineer.
- Verify actual behavior, fix runtime issues, and only claim executed tests.
…/agents       Switch agent
…/btw         - Port 8000 and Swagger at /docs; include Dockerfile, compose file, README, and .gitignore. One-shot answer from the session's context without adding to the conversation
…/cd           Change working directory
Decisions
- BuildImplemented the project directly in the current WebSimulation/ directory instead of nesting a mini-enterprise-api/ folder.·DeepSeek V4.1 Flash FreeDefault / OpenCode
…/GraduationProj…/WebSimulation:BahrMain- Used a small custom JSONL logger with one module-level threading.Lock and no stdlib logging handlers, preventing duplicate handler output.shift+tab agents
- Made log-write OSErrors print to stderr instead of breaking HTTP responses.
- Simulated admin authorization with request header X-Demo-Role: admin; used hardcoded demo users.
- Tagged generator requests with X-Simulation-Scenario; untagged requests log as manual. Mixed traffic retains each request's concrete scenario tag.
- Logged only the URL path, not query strings or request bodies.
- Used a host bind mount ./logs:/app/logs:z; :z fixed SELinux permission failures on Fedora.
- Set /logs default limit to 50 and maximum to 500.
- Used httpx for the traffic generator and included it in requirements.txt.
- Added a Compose health check that requests /health.
Work State
Completed
- Created all application, logger, generator, container, and documentation files.
- Built and started the Compose service; container reports healthy.
- Verified GET /, /health, /docs, /openapi.json, /api/products, /api/users, /api/search, authorized admin, and /logs.
- Verified bad login 401, unauthorized admin 403, missing endpoint 404, and limit=501 validation 422.
- Ran all five generator scenarios with zero transport errors.
- Validated JSONL: 79/79 valid events, 79 unique event_ids, all required fields, no password/query leakage.
- Confirmed one request with a unique User-Agent generated exactly one event.
- Confirmed logs survived docker compose restart and docker compose down + up -d.
- README written with purpose, setup, scenarios, log inspection, and example event.
Active
- (none)
Blocked
- Native Docker daemon verification was unavailable because /var/run/docker.sock was absent and sudo required a password; verification used rootless Podman's Docker-compatible API instead.
Next Move
1. Optionally rerun docker compose up -d --build with a native Docker daemon when available.
2. Optionally stop the current Podman-backed instance with DOCKER_HOST=unix:///run/user/1000/podman/podman.sock docker compose down.
3. Commit the currently untracked project files if the user wants them versioned.
Relevant Files
- app/main.py: FastAPI endpoints, middleware, event-type mapping, request logging.
- app/logger.py: JSONL append/read implementation and file lock.
- traffic/generator.py: all traffic scenarios and CLI.
- compose.yaml: service, port mapping, bind mount, health check.
- Dockerfile: Python 3.12 image and Uvicorn command.
- README.md: usage, scenarios, credentials, log format, examples.
- requirements.txt: pinned FastAPI, Uvicorn, httpx versions.
- logs/events.jsonl: generated telemetry; currently populated and gitignored.
- .gitignore: ignores Python caches, venvs, env files, and JSONL logs.
- .dockerignore: keeps build context minimal.
- logs/.gitkeep: preserves the logs directory in git.
- app/__init__.py: application package marker.
- traffic/__init__.py: generator package marker.
Important Context
- All project files are currently untracked in git; nothing was committed.
- The service is running at http://localhost:8000 via DOCKER_HOST=unix:///run/user/1000/podman/podman.sock docker compose up -d --build.
- Podman API service was started in the background with podman system service --time=0 unix:///run/user/1000/podman/podman.sock.
- Logs are stored at /home/mohammed_bahr/Documents/FACL/worktrees/GraduationProject/BahrTree/GraduationProject/WebSimulation/logs/events.jsonl.
- The Compose healthcheck hits /health every 30 seconds, adding health_check events with scenario manual.
- Initial build failed with PermissionError: [Errno 13] Permission denied: '/app/logs/events.jsonl' under SELinux; adding :z to the bind mount resolved it.
- Demo credentials: alice/password123, bob/hunter2, admin/admin123; passwords are not logged.
- Generator totals: normal 7×200; failed_logins 6×401; unauthorized_access 6×403; api_enumeration 5×200 + 5×404; mixed 29 requests = 12×200, 6×401, 6×403, 5×404.
