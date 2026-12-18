"""Traffic generator for the Mini Enterprise API security lab.

This script sends harmless HTTP requests to the local lab application. It does
not exploit anything; it only creates normal and suspicious-looking traffic so
the application can produce security telemetry.

Usage:
    python -m traffic.generator --scenario normal
    python -m traffic.generator --scenario failed_logins
    python -m traffic.generator --scenario mixed
"""

import argparse
import sys
import time
from collections import Counter
from dataclasses import dataclass

import httpx

USER_AGENT = "cyber-range-traffic-generator/1.0"
SCENARIOS = ("normal", "failed_logins", "account_targeting", "login_after_failures", "unauthorized_access", "api_enumeration", "mixed")


@dataclass
class RequestSpec:
    scenario: str
    method: str
    path: str
    description: str
    json_body: dict | None = None
    params: dict | None = None
    headers: dict | None = None


def normal_requests() -> list[RequestSpec]:
    return [
        RequestSpec("normal", "GET", "/health", "health check"),
        RequestSpec("normal", "GET", "/", "application information"),
        RequestSpec(
            "normal",
            "POST",
            "/auth/login",
            "successful login as alice",
            json_body={"username": "alice", "password": "password123"},
        ),
        RequestSpec("normal", "GET", "/api/products", "browse products"),
        RequestSpec("normal", "GET", "/api/users", "browse users"),
        RequestSpec("normal", "GET", "/api/search", "search for a product", params={"q": "keyboard"}),
        RequestSpec(
            "normal",
            "GET",
            "/api/admin",
            "authorized admin access",
            headers={"X-Demo-Role": "admin"},
        ),
    ]


def failed_login_requests(attempts: int = 6, username: str = "alice") -> list[RequestSpec]:
    return [
        RequestSpec(
            "failed_logins",
            "POST",
            "/auth/login",
            f"failed login #{index + 1} for {username}",
            json_body={"username": username, "password": f"invalid-{index + 1}"},
        )
        for index in range(attempts)
    ]


def account_targeting_requests(accounts: list[str]) -> list[RequestSpec]:
    return [RequestSpec("account_targeting", "POST", "/auth/login", f"failed login for {name}", json_body={"username": name, "password": "invalid"}) for name in accounts]


def login_after_failures_requests(attempts: int, username: str) -> list[RequestSpec]:
    requests = [RequestSpec("login_after_failures", "POST", "/auth/login", f"failed login #{i + 1}", json_body={"username": username, "password": f"invalid-{i + 1}"}) for i in range(attempts)]
    password = {"alice": "password123", "bob": "hunter2", "admin": "admin123"}.get(username)
    if password is None:
        raise ValueError("login_after_failures requires alice, bob, or admin")
    requests.append(RequestSpec("login_after_failures", "POST", "/auth/login", "successful login after failures", json_body={"username": username, "password": password}))
    return requests


def unauthorized_access_requests() -> list[RequestSpec]:
    return [
        RequestSpec("unauthorized_access", "GET", "/api/admin", "admin access without a role"),
        RequestSpec(
            "unauthorized_access",
            "GET",
            "/api/admin",
            "admin access with analyst role",
            headers={"X-Demo-Role": "analyst"},
        ),
        RequestSpec("unauthorized_access", "GET", "/api/admin", "repeated admin access attempt"),
        RequestSpec("unauthorized_access", "GET", "/api/admin", "repeated admin access attempt"),
        RequestSpec(
            "unauthorized_access",
            "GET",
            "/api/admin",
            "admin access with developer role",
            headers={"X-Demo-Role": "developer"},
        ),
        RequestSpec("unauthorized_access", "GET", "/api/admin", "repeated admin access attempt"),
    ]


def api_enumeration_requests() -> list[RequestSpec]:
    requests = [
        RequestSpec("api_enumeration", "GET", "/api/users", f"repeated user enumeration #{index}")
        for index in range(1, 6)
    ]
    requests.extend(
        [
            RequestSpec("api_enumeration", "GET", "/api/orders", "probe a non-existing endpoint"),
            RequestSpec("api_enumeration", "GET", "/api/v1/users", "probe an older API version"),
            RequestSpec("api_enumeration", "GET", "/admin", "probe an admin page"),
            RequestSpec("api_enumeration", "GET", "/.env", "probe for exposed configuration"),
            RequestSpec("api_enumeration", "GET", "/api/backup", "probe for a backup endpoint"),
        ]
    )
    return requests


def interleave(groups: list[list[RequestSpec]]) -> list[RequestSpec]:
    """Mix scenario request lists so 'mixed' traffic is not grouped by type."""
    combined: list[RequestSpec] = []
    longest = max(len(group) for group in groups)
    for index in range(longest):
        for group in groups:
            if index < len(group):
                combined.append(group[index])
    return combined


def build_requests(scenario: str, attempts: int = 6, username: str = "alice", accounts: list[str] | None = None) -> list[RequestSpec]:
    if scenario == "normal":
        return normal_requests()
    if scenario == "failed_logins":
        return failed_login_requests(attempts, username)
    if scenario == "account_targeting":
        return account_targeting_requests(accounts or ["alice", "bob", "admin", "unknown1", "unknown2"])
    if scenario == "login_after_failures":
        return login_after_failures_requests(max(3, attempts), username)
    if scenario == "unauthorized_access":
        return unauthorized_access_requests()
    if scenario == "api_enumeration":
        return api_enumeration_requests()
    if scenario == "mixed":
        return interleave(
            [
                normal_requests(),
                failed_login_requests(attempts, username),
                unauthorized_access_requests(),
                api_enumeration_requests(),
            ]
        )
    raise ValueError(f"Unknown scenario: {scenario}")


def send_request(client: httpx.Client, spec: RequestSpec, source_id: str) -> int | None:
    headers = {
        "User-Agent": USER_AGENT,
        "X-Simulation-Scenario": spec.scenario,
        "X-Simulation-Source-ID": source_id[:64],
    }
    if spec.headers:
        headers.update(spec.headers)

    try:
        response = client.request(
            spec.method,
            spec.path,
            json=spec.json_body,
            params=spec.params,
            headers=headers,
        )
    except httpx.RequestError as exc:
        print(f"[{spec.scenario:<19}] {spec.method:<4} {spec.path:<20} -> ERROR ({exc})")
        return None

    print(
        f"[{spec.scenario:<19}] {spec.method:<4} {spec.path:<20} "
        f"-> {response.status_code}  ({spec.description})"
    )
    return response.status_code


def main() -> int:
    parser = argparse.ArgumentParser(description="Send lab traffic to the Mini Enterprise API.")
    parser.add_argument("--scenario", required=True, choices=SCENARIOS, help="Traffic scenario to simulate")
    parser.add_argument("--base-url", default="http://localhost:8000", help="Application base URL")
    parser.add_argument("--delay", type=float, default=0.1, help="Seconds to wait between requests")
    parser.add_argument("--attempts", type=int, default=6, help="Failed login attempts (1-100)")
    parser.add_argument("--username", default="alice", help="Account for login scenarios")
    parser.add_argument("--target-accounts", default="alice,bob,admin,unknown1,unknown2", help="Accounts for account_targeting")
    parser.add_argument("--source-id", default="generator-1", help="Simulation identity tag")
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-request timeout in seconds")
    args = parser.parse_args()

    if args.attempts < 1 or args.attempts > 100:
        parser.error("--attempts must be between 1 and 100")
    if args.delay < 0 or args.delay > 10:
        parser.error("--delay must be between 0 and 10 seconds")

    requests = build_requests(args.scenario, args.attempts, args.username, [name.strip() for name in args.target_accounts.split(",") if name.strip()])
    results: list[int | None] = []

    print(f"Target:   {args.base_url}")
    print(f"Scenario: {args.scenario}")
    print(f"Sending {len(requests)} requests...\n")

    with httpx.Client(base_url=args.base_url, timeout=args.timeout) as client:
        for index, spec in enumerate(requests):
            results.append(send_request(client, spec, args.source_id))
            if index < len(requests) - 1 and args.delay > 0:
                time.sleep(args.delay)

    errors = sum(1 for status in results if status is None)
    status_counts = Counter(status for status in results if status is not None)

    print("\nSummary")
    print(f"  scenario:    {args.scenario}")
    print(f"  requests:    {len(requests)}")
    print(
        "  status code: "
        + (", ".join(f"{code}={count}" for code, count in sorted(status_counts.items())) or "none")
    )
    print(f"  errors:      {errors}")

    if errors == len(requests):
        print(f"\nCould not reach {args.base_url}. Is the service running? Try: docker compose up -d --build")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
