"""Provision the InsightForge side of the Stockroom analytics integration.

Run by scripts/Setup-InsightForge.ps1 with the InsightForge host virtual environment
(it only needs httpx). Idempotent: it reconciles what exists instead of duplicating it.

Secrets come from the environment, never from arguments, and are never printed:
  IF_ACCOUNT_PASSWORD     password of the dedicated InsightForge service account
  ANALYTICS_DB_PASSWORD   password of the PostgreSQL role inventory_analytics

What it does, using only the documented InsightForge HTTP API:
  1. signs in as the service account (email + password -> JWT);
  2. checks that the connection can be made and discovers exactly the two analytics views;
  3. creates the connection and a dataset limited to those two views;
  4. verifies the dataset exposes nothing else;
  5. PUTs the approved questions (code-matched, SQL runs unchanged) and turns on
     "approved questions only";
  6. creates an ask-scope token (server-side only) and writes it to the Stockroom env file.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import quote

import httpx

EXPECTED_VIEWS = {"item_stock", "stock_movement_daily"}
TOKEN_NAME = "stockroom-analytics"


class ProvisionError(RuntimeError):
    pass


def say(message: str) -> None:
    print(message, flush=True)


def check(response: httpx.Response, expected: tuple[int, ...] = (200,)) -> httpx.Response:
    if response.status_code not in expected:
        try:
            detail = str(response.json().get("detail", ""))[:300]
        except Exception:  # noqa: BLE001 - any non-JSON body
            detail = ""
        raise ProvisionError(f"{response.request.method} {response.request.url.path} -> HTTP {response.status_code} {detail}".strip())
    return response


def database_uri(password: str, host: str, port: int) -> str:
    return f"postgresql://inventory_analytics:{quote(password, safe='')}@{host}:{port}/inventory"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True, help="InsightForge API, e.g. http://127.0.0.1:8210")
    parser.add_argument("--email", required=True)
    parser.add_argument("--db-host", default="127.0.0.1")
    parser.add_argument("--db-port", type=int, required=True)
    parser.add_argument("--definition", type=Path, required=True)
    parser.add_argument("--state-json", type=Path, required=True)
    parser.add_argument("--stockroom-env", type=Path, required=True)
    parser.add_argument("--container-url", required=True, help="Address of InsightForge as seen from the Stockroom backend container")
    args = parser.parse_args()

    account_password = os.environ.get("IF_ACCOUNT_PASSWORD", "")
    analytics_password = os.environ.get("ANALYTICS_DB_PASSWORD", "")
    if not account_password or not analytics_password:
        raise ProvisionError("IF_ACCOUNT_PASSWORD and ANALYTICS_DB_PASSWORD must be set in the environment")
    definition = json.loads(args.definition.read_text(encoding="utf-8"))
    connection_name = definition["connection_name"]
    dataset_name = definition["dataset_name"]
    schema = definition["schema"]

    with httpx.Client(base_url=args.base_url, timeout=120.0, trust_env=False) as client:
        health = check(client.get("/api/health")).json()
        if not health.get("local_only") or not health.get("local_model"):
            raise ProvisionError("InsightForge must run LOCAL_ONLY with a local model; refusing to provision")
        say(f"InsightForge health: provider={health['provider']} local_model={health['local_model']} local_only={health['local_only']}")

        login = check(client.post("/api/auth/login", json={"email": args.email, "password": account_password})).json()
        if "access_token" not in login:
            raise ProvisionError("Sign-in needs a second step; the service account must not use two-step verification")
        client.headers["Authorization"] = f"Bearer {login['access_token']}"
        say("Signed in as the service account")

        uri = database_uri(analytics_password, args.db_host, args.db_port)

        # Discovery before anything is saved: the role must see exactly the two views.
        probe = check(client.post("/api/connections/test", json={"uri": uri, "schema": schema}))
        discovered = set(probe.json()["tables"])
        if discovered != EXPECTED_VIEWS:
            raise ProvisionError(f"Discovery in schema '{schema}' returned {sorted(discovered)}; expected {sorted(EXPECTED_VIEWS)}")
        say(f"Discovery OK: schema '{schema}' shows {sorted(discovered)} (redacted address {probe.json()['redacted_uri']})")

        connections = check(client.get("/api/connections")).json()
        datasets = check(client.get("/api/datasets")).json()
        connection = next((item for item in connections if item["name"] == connection_name), None)
        dataset = next((item for item in datasets if item["name"] == dataset_name), None)

        healthy = False
        if connection and dataset:
            tables = client.get(f"/api/connections/{connection['id']}/tables", params={"schema": schema})
            healthy = tables.status_code == 200 and set(tables.json()["tables"]) == EXPECTED_VIEWS
        if (connection or dataset) and not healthy:
            say("Existing connection or dataset is stale (for example after a password rotation); rebuilding it")
            if dataset:
                check(client.delete(f"/api/datasets/{dataset['id']}"), (204,))
            if connection:
                check(client.delete(f"/api/connections/{connection['id']}"), (204,))
            connection = dataset = None

        if connection is None:
            created = check(client.post("/api/connections", json={"name": connection_name, "uri": uri}), (201,)).json()
            connection = created
            say(f"Connection created: {created['redacted_uri']}")
        if dataset is None:
            created = check(client.post(
                "/api/datasets/from-connection",
                json={"connection_id": connection["id"], "name": dataset_name, "tables": sorted(EXPECTED_VIEWS), "schema": schema},
            ), (201,)).json()
            dataset = created
            say("Dataset created from the connection")

        alias = connection_name
        expected_tables = sorted(f"{alias}.{name}" for name in EXPECTED_VIEWS)
        if sorted(dataset["tables"]) != expected_tables:
            raise ProvisionError(f"Dataset tables are {sorted(dataset['tables'])}; expected exactly {expected_tables}")
        if dataset.get("llm_policy") != "local":
            raise ProvisionError("Dataset data-sharing policy must be 'local'")
        say(f"Dataset {dataset['id']} exposes exactly {expected_tables} (policy local)")

        queries = [
            {"id": item["id"], "question": item["question"], "sql": item["sql"], "description": item["description"], "approved": True}
            for item in definition["queries"]
        ]
        def shape(items):
            return [(q["id"], q["question"], q["sql"], q.get("description", ""), bool(q["approved"])) for q in items]
        current = dataset.get("queries") or {}
        if current.get("approved_only") is True and shape(current.get("queries", [])) == shape(queries):
            saved = current  # unchanged: do not create a new revision on every setup run
        else:
            saved = check(client.put(f"/api/datasets/{dataset['id']}/queries", json={"queries": queries, "approved_only": True})).json()["queries"]
        if not saved["approved_only"] or [q["id"] for q in saved["queries"]] != [q["id"] for q in queries]:
            raise ProvisionError("Approved questions were not saved as expected")
        say(f"Approved questions in place (revision {saved['revision']}, approved questions only): {[q['id'] for q in saved['queries']]}")

        # One live ask token for the integration. A token already in the Stockroom env file is kept while it
        # still works for the same dataset and address (so re-running setup does not break a running
        # backend); otherwise older tokens with this name are revoked and a new one is created.
        existing = {}
        if args.stockroom_env.exists():
            existing = dict(line.split("=", 1) for line in args.stockroom_env.read_text(encoding="utf-8").splitlines() if "=" in line)
        ask_token = existing.get("INSIGHTFORGE_TOKEN", "")
        reusable = (
            bool(ask_token) and existing.get("INSIGHTFORGE_DATASET_ID") == dataset["id"] and existing.get("INSIGHTFORGE_URL") == args.container_url
            and client.get("/api/auth/me", headers={"Authorization": f"Bearer {ask_token}"}).status_code == 200
        )
        if reusable:
            say("Existing ask token is still valid for this dataset; kept")
        else:
            for token in check(client.get("/api/auth/tokens")).json():
                if token["name"] == TOKEN_NAME and token["revoked_at"] is None:
                    check(client.delete(f"/api/auth/tokens/{token['id']}"), (204,))
            created = check(client.post("/api/auth/tokens", json={"name": TOKEN_NAME, "scope": "ask", "expires_in_days": 365}), (201,)).json()
            ask_token = created["token"]
            say(f"Ask token created (prefix {created['prefix']}..., expires {created['expires_at']}); value written only to the Stockroom env file")
    lines = [
        f"INSIGHTFORGE_URL={args.container_url}",
        f"INSIGHTFORGE_TOKEN={ask_token}",
        f"INSIGHTFORGE_DATASET_ID={dataset['id']}",
    ]
    temporary = args.stockroom_env.with_suffix(".env.new")
    temporary.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    os.replace(temporary, args.stockroom_env)

    # The token's own limits, checked with the token itself.
    with httpx.Client(base_url=args.base_url, timeout=30.0, trust_env=False, headers={"Authorization": f"Bearer {ask_token}"}) as ask:
        if ask.get("/api/auth/me").status_code != 200:
            raise ProvisionError("The ask token cannot read /api/auth/me")
        if ask.post("/api/auth/tokens", json={"name": "x", "scope": "ask", "expires_in_days": 1}).status_code != 403:
            raise ProvisionError("The ask token may manage tokens; refusing")
        if ask.delete(f"/api/datasets/{dataset['id']}").status_code != 403:
            raise ProvisionError("The ask token may delete datasets; refusing")
        if ask.put(f"/api/datasets/{dataset['id']}/queries", json={"queries": [], "approved_only": False}).status_code != 403:
            raise ProvisionError("The ask token may change approved questions; refusing")
    say("Ask token limits verified: it can read and ask, and cannot manage tokens, delete datasets or edit approved questions")

    state = {
        "dataset_id": dataset["id"],
        "connection_id": connection["id"],
        "connection_name": connection_name,
        "dataset_name": dataset_name,
        "question_ids": [item["id"] for item in definition["queries"]],
        "approved_revision": saved["revision"],
    }
    args.state_json.write_text(json.dumps(state, indent=2), encoding="utf-8", newline="\n")
    say("Provisioning complete")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ProvisionError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(1)
    except httpx.HTTPError as error:
        print(f"ERROR: HTTP failure: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
