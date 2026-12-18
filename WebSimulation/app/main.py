"""Mini Enterprise API - a small, intentionally vulnerable-looking lab target.

This service is only a simulated application for an isolated Cyber Range. It has
no database and no real authentication. A request header controls the fake role
used by the admin endpoint, and all requests are written to JSON Lines logs.
"""

import sys
import time
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.detection import DetectionEngine
from app.logger import append_alert, append_event, new_event_id, read_recent_alerts, read_recent_events, utc_timestamp

app = FastAPI(
    title="Mini Enterprise API",
    version="1.0.0",
    description="A deliberately small web application that generates security telemetry for a lab.",
)

# ---------------------------------------------------------------------------
# Hardcoded demo data
# ---------------------------------------------------------------------------

DEMO_USERS: dict[str, dict[str, Any]] = {
    "alice": {
        "password": "password123",
        "id": 1,
        "name": "Alice Johnson",
        "department": "Finance",
        "role": "analyst",
    },
    "bob": {
        "password": "hunter2",
        "id": 2,
        "name": "Bob Smith",
        "department": "Engineering",
        "role": "developer",
    },
    "admin": {
        "password": "admin123",
        "id": 3,
        "name": "Dana Admin",
        "department": "IT",
        "role": "admin",
    },
}

PRODUCTS = [
    {
        "id": 101,
        "name": "Wireless Keyboard",
        "category": "Accessories",
        "price": 49.99,
        "stock": 120,
        "description": "Compact wireless keyboard for office work.",
    },
    {
        "id": 102,
        "name": "27-inch Monitor",
        "category": "Displays",
        "price": 299.00,
        "stock": 34,
        "description": "Full HD monitor with HDMI and DisplayPort.",
    },
    {
        "id": 103,
        "name": "USB-C Dock",
        "category": "Accessories",
        "price": 89.50,
        "stock": 75,
        "description": "Docking station with USB-C power delivery.",
    },
    {
        "id": 104,
        "name": "Laptop Stand",
        "category": "Furniture",
        "price": 39.00,
        "stock": 0,
        "description": "Adjustable aluminium laptop stand.",
    },
]

PUBLIC_USERS = [
    {
        "id": user["id"],
        "username": username,
        "name": user["name"],
        "department": user["department"],
        "role": user["role"],
    }
    for username, user in DEMO_USERS.items()
]

ALLOWED_SCENARIOS = {
    "normal",
    "failed_logins",
    "account_targeting",
    "login_after_failures",
    "unauthorized_access",
    "api_enumeration",
    "mixed",
}

DETECTION_ENGINE = DetectionEngine()


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def client_ip(request: Request) -> str:
    """Use the direct peer address; forwarded headers are untrusted by default."""
    return request.client.host if request.client else "unknown"


def scenario_name(request: Request) -> str:
    """Read the traffic generator scenario tag, falling back to 'manual'."""
    scenario = request.headers.get("x-simulation-scenario", "").strip().lower()
    return scenario if scenario in ALLOWED_SCENARIOS else "manual"


def default_event_type(method: str, path: str, status_code: int) -> str:
    """Choose an event type when an endpoint did not set one explicitly."""
    if status_code == 404:
        return "not_found"
    if status_code in (401, 403):
        return "unauthorized_access"
    if status_code == 422:
        return "validation_error"
    if status_code >= 500:
        return "server_error"

    event_types = {
        "/": "app_info",
        "/health": "health_check",
        "/api/products": "products_listed",
        "/api/users": "users_listed",
        "/api/admin": "admin_access",
        "/api/search": "search_performed",
        "/logs": "logs_viewed",
    }
    return event_types.get(path, "request")


# ---------------------------------------------------------------------------
# Request logging middleware
# ---------------------------------------------------------------------------


@app.middleware("http")
async def log_http_request(request: Request, call_next):
    """Write exactly one structured event for every HTTP request."""
    started = time.perf_counter()
    status_code = 500
    request_id = new_event_id()
    request.state.request_id = request_id
    incoming_correlation = request.headers.get("x-correlation-id", "")
    request.state.correlation_id = (
        incoming_correlation[:64]
        if incoming_correlation and all(char.isalnum() or char in "._-" for char in incoming_correlation[:64])
        else request_id
    )

    try:
        response = await call_next(request)
        status_code = response.status_code
        response.headers["X-Request-ID"] = request_id
        return response
    finally:
        duration_ms = round((time.perf_counter() - started) * 1000, 2)

        event_type = getattr(request.state, "event_type", None)
        if not event_type:
            event_type = default_event_type(request.method, request.url.path, status_code)
        if status_code >= 500:
            event_type = "server_error"

        event = {
            "timestamp": utc_timestamp(),
            "event_id": new_event_id(),
            "event_type": event_type,
            "request_id": request_id,
            "correlation_id": getattr(request.state, "correlation_id", request_id),
            "method": request.method,
            # Only the path is logged; query strings and bodies may contain secrets.
            "endpoint": request.url.path,
            "source_ip": client_ip(request),
            "user_agent": request.headers.get("user-agent", "unknown")[:300],
            "status_code": status_code,
            "duration_ms": duration_ms,
            "scenario": scenario_name(request),
            "simulation_source_id": request.headers.get("x-simulation-source-id", "")[:64] or None,
            "username": getattr(request.state, "username", None),
            "user_id": getattr(request.state, "user_id", None),
            "details": getattr(request.state, "event_details", {}),
        }
        try:
            append_event(event)
            for alert in DETECTION_ENGINE.process(event):
                append_alert(alert)
        except OSError as exc:
            # A logging problem should not hide the application's real response.
            print(f"Could not write event log: {exc}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@app.get("/")
def app_info(request: Request):
    request.state.event_type = "app_info"
    return {
        "name": "Mini Enterprise API",
        "version": app.version,
        "environment": "isolated cyber range lab",
        "docs": "/docs",
        "endpoints": [
            "GET /",
            "GET /health",
            "POST /auth/login",
            "GET /api/products",
            "GET /api/users",
            "GET /api/admin",
            "GET /api/search?q=keyboard",
            "GET /logs?limit=50",
        ],
    }


@app.get("/health")
def health(request: Request):
    request.state.event_type = "health_check"
    return {"status": "ok", "version": app.version, "timestamp": utc_timestamp()}


@app.post("/auth/login")
def login(payload: LoginRequest, request: Request):
    username = payload.username.strip().lower()[:64]
    request.state.username = username
    request.state.event_details = {"authentication_result": "failure"}
    user = DEMO_USERS.get(username)
    request.state.user_id = user["id"] if user else None
    request.state.event_details["account_known"] = user is not None

    if user is None or user["password"] != payload.password:
        request.state.event_type = "login_failure"
        raise HTTPException(status_code=401, detail="Invalid username or password")

    request.state.event_type = "login_success"
    request.state.user_id = user["id"]
    request.state.event_details = {"authentication_result": "success", "role": user["role"]}
    return {
        "message": "Login successful",
        "username": username,
        "role": user["role"],
    }


@app.get("/api/products")
def list_products(request: Request):
    request.state.event_type = "products_listed"
    return {"count": len(PRODUCTS), "products": PRODUCTS}


@app.get("/api/users")
def list_users(request: Request):
    request.state.event_type = "users_listed"
    return {"count": len(PUBLIC_USERS), "users": PUBLIC_USERS}


@app.get("/api/admin")
def admin_area(request: Request, x_demo_role: str | None = Header(default=None)):
    # This is a simulation only. A real application must use proper server-side auth.
    if x_demo_role != "admin":
        request.state.event_type = "admin_access_denied"
        request.state.event_details = {"resource": "/api/admin", "provided_role": (x_demo_role or "")[:32]}
        raise HTTPException(
            status_code=403,
            detail="Admin access required. For this lab, send header X-Demo-Role: admin.",
        )

    request.state.event_type = "admin_access"
    request.state.event_details = {"resource": "/api/admin", "principal_role": "admin", "authentication": "simulated_header"}
    return {
        "message": "Welcome to the admin area",
        "system_status": "healthy",
        "metrics": {"active_users": 3, "open_tickets": 7, "failed_logins_today": 4},
    }


@app.get("/api/search")
def search_products(request: Request, q: str = Query(default="", max_length=100)):
    query = q.strip().lower()
    if query:
        results = [
            product
            for product in PRODUCTS
            if query in product["name"].lower() or query in product["description"].lower()
        ]
    else:
        results = []

    request.state.event_type = "search_performed"
    return {"query": q, "count": len(results), "results": results}


@app.get("/logs")
def recent_logs(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500, description="Number of recent events to return"),
):
    request.state.event_type = "logs_viewed"
    events = read_recent_events(limit)
    return {"count": len(events), "limit": limit, "events": events}


@app.get("/alerts")
def recent_alerts(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500, description="Number of recent alerts to return"),
):
    request.state.event_type = "alerts_viewed"
    alerts = read_recent_alerts(limit)
    return {"count": len(alerts), "limit": limit, "alerts": alerts}
