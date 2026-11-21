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

Second mode, --experience-only (scripts/Set-InsightForgeExperience.ps1): the personal experience.
It never touches the connection, the first dataset's content, the ask token or the Stockroom env
file. Additional secret: IF_PERSONAL_PASSWORD (the personal account created beforehand with the
InsightForge create-user command). It reconciles, idempotently:
  1. a second, clearly labelled "exploration" dataset over the same connection and the same two
     views (approved questions NOT required, local data-sharing policy, dataset notes with the
     scope guidance, approved metrics and approved questions from the definition file);
  2. a workspace owned by the service account, with the personal account as a read-only viewer
     (the invitation secret is used once, in memory, and never printed or stored);
  3. both datasets shared with that workspace (the only change to the first dataset);
  4. checks made as the personal account: it sees exactly those two datasets with read access,
     sees no connection and no database password, and cannot edit queries. Real dataset DELETE
     probes are omitted: an authorization regression must not destroy either live dataset.
The database password and the service-account secret never leave this process, and nothing in the
personal account's reach contains them.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
from pathlib import Path
from urllib.parse import quote

import httpx

EXPECTED_VIEWS = {"item_stock", "stock_movement_daily"}
TOKEN_NAME = "stockroom-analytics"
DEFAULT_DEFINITION = Path(__file__).with_name("approved-queries.json")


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
    parser.add_argument("--email")
    parser.add_argument("--db-host", default="127.0.0.1")
    parser.add_argument("--db-port", type=int)
    parser.add_argument("--definition", type=Path, default=DEFAULT_DEFINITION)
    parser.add_argument("--state-json", type=Path)
    parser.add_argument("--stockroom-env", type=Path)
    parser.add_argument("--container-url", help="Address of InsightForge as seen from the Stockroom backend container")
    parser.add_argument("--experience-only", action="store_true", help="Reconcile only the personal experience (see the module docstring)")
    parser.add_argument("--experience-definition", type=Path, help="Exploration dataset, notes, metrics and questions (experience-definition.json)")
    parser.add_argument("--personal-email", help="Email of the personal account")
    parser.add_argument("--experience-state", type=Path, help="Where ids (not secrets) of the experience are written")
    args = parser.parse_args()
    if args.experience_only:
        if not (args.experience_definition and args.personal_email and args.experience_state):
            raise ProvisionError("--experience-only needs --experience-definition, --personal-email and --experience-state")
        return provision_experience(args)
    if not (args.state_json and args.stockroom_env and args.container_url and args.email and args.db_port):
        raise ProvisionError("--email, --db-port, --state-json, --stockroom-env and --container-url are required")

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
        if ask.put(f"/api/datasets/{dataset['id']}/queries", json=query_payload(saved)).status_code != 403:
            raise ProvisionError("The ask token may change approved questions; refusing")
    say("Ask token limits verified: it can read and ask, and cannot manage tokens or edit approved questions; destructive dataset DELETE probe omitted for safety")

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


def query_payload(saved: dict) -> dict:
    """Preserve current queries and approval policy while omitting server-only metadata."""
    return {"queries": saved["queries"], "approved_only": saved["approved_only"]}


def login(client: httpx.Client, email: str, password: str) -> str:
    """Sign in with email and password; refuses accounts that need a second step."""
    body = check(client.post("/api/auth/login", json={"email": email, "password": password})).json()
    if "access_token" not in body or not body["access_token"]:
        raise ProvisionError(f"Sign-in of {email} needs a second step; these accounts must not use two-step verification")
    return body["access_token"]


def subset_equal(current: list[dict], desired: list[dict]) -> bool:
    """True when each current item carries every field of the desired item with the same value."""
    return len(current) == len(desired) and all(
        {key: have.get(key) for key in want} == want for have, want in zip(current, desired)
    )


def desired_notes(definition: dict) -> dict:
    notes = definition["notes"]
    return {
        "general": notes["general"].strip(),
        "columns": {
            key: {"description": value.get("description", ""), "unit": value.get("unit", ""), "synonyms": list(value.get("synonyms", []))}
            for key, value in notes.get("columns", {}).items()
        },
    }


def first_dataset_fingerprint(dataset: dict) -> dict:
    """Everything about the first (approved) dataset that provisioning must leave exactly as it is."""
    queries = dataset.get("queries") or {}
    return {
        "id": dataset["id"], "name": dataset["name"], "tables": sorted(dataset["tables"]), "llm_policy": dataset["llm_policy"],
        "notes": dataset["notes"], "metrics": dataset["metrics"], "relationships": dataset["relationships"],
        "approved_only": queries.get("approved_only"), "revision": queries.get("revision"),
        "queries": [(q["id"], q["question"], q["sql"], q["description"], q["approved"]) for q in queries.get("queries", [])],
    }


def provision_experience(args: argparse.Namespace) -> int:
    service_password = os.environ.get("IF_ACCOUNT_PASSWORD", "")
    personal_password = os.environ.get("IF_PERSONAL_PASSWORD", "")
    if not service_password or not personal_password:
        raise ProvisionError("IF_ACCOUNT_PASSWORD and IF_PERSONAL_PASSWORD must be set in the environment")
    base = json.loads(args.definition.read_text(encoding="utf-8"))
    definition = json.loads(args.experience_definition.read_text(encoding="utf-8"))
    connection_name, first_name, schema = base["connection_name"], base["dataset_name"], base["schema"]
    explore_name, workspace_name = definition["dataset_name"], definition["workspace_name"]
    email = args.personal_email.strip().lower()
    expected_tables = sorted(f"{connection_name}.{name}" for name in EXPECTED_VIEWS)

    with httpx.Client(base_url=args.base_url, timeout=120.0, trust_env=False) as service:
        health = check(service.get("/api/health")).json()
        if not health.get("local_only") or not health.get("local_model"):
            raise ProvisionError("InsightForge must run LOCAL_ONLY with a local model; refusing to provision")
        # An already registered address: a closed server answers 403 and an open one 409 without creating anything.
        probe = service.post("/api/auth/register", json={"email": email, "password": secrets.token_urlsafe(24)})
        if probe.status_code != 403:
            raise ProvisionError(f"Self-registration is not closed (HTTP {probe.status_code})")
        say("Registration is closed (sign-up refused)")
        service.headers["Authorization"] = "Bearer " + login(service, "stockroom-analytics@stockroom.example", service_password)
        say("Signed in as the service account")

        connection = next((c for c in check(service.get("/api/connections")).json() if c["name"] == connection_name), None)
        datasets = check(service.get("/api/datasets")).json()
        first = next((d for d in datasets if d["name"] == first_name), None)
        if connection is None or first is None:
            raise ProvisionError("The connection or the first dataset does not exist; run scripts\\Setup-InsightForge.ps1 first")
        listed = service.get(f"/api/connections/{connection['id']}/tables", params={"schema": schema})
        if listed.status_code != 200 or set(listed.json()["tables"]) != EXPECTED_VIEWS:
            raise ProvisionError("The existing connection no longer shows exactly the two analytics views; run Setup first")
        if sorted(first["tables"]) != expected_tables:
            raise ProvisionError(f"The first dataset exposes {sorted(first['tables'])}; expected {expected_tables}")
        before = first_dataset_fingerprint(first)

        explore = next((d for d in datasets if d["name"] == explore_name), None)
        if explore is None:
            explore = check(service.post(
                "/api/datasets/from-connection",
                json={"connection_id": connection["id"], "name": explore_name, "tables": sorted(EXPECTED_VIEWS), "schema": schema},
            ), (201,)).json()
            say("Exploration dataset created over the existing connection")
        if sorted(explore["tables"]) != expected_tables:
            raise ProvisionError(f"The exploration dataset exposes {sorted(explore['tables'])}; expected {expected_tables}. Its history is kept: fix or remove it by hand")
        if explore["llm_policy"] != "local":
            explore = check(service.patch(f"/api/datasets/{explore['id']}/privacy", json={"mode": "local"})).json()
        say(f"Exploration dataset {explore['id']} exposes exactly {expected_tables} (policy {explore['llm_policy']})")

        # Dataset notes (scope guidance), relationships, approved metrics, approved questions.
        wanted_notes = desired_notes(definition)
        if explore["notes"] != wanted_notes:
            explore = check(service.put(f"/api/datasets/{explore['id']}/notes", json=wanted_notes)).json()
            say("Dataset notes written (scope guidance)")
        relationships = definition.get("relationships", [])
        if not subset_equal(explore["relationships"]["relationships"], relationships):
            explore = check(service.put(f"/api/datasets/{explore['id']}/relationships", json={"relationships": relationships})).json()
            say(f"Relationships approved: {len(relationships)}")
        metrics = definition.get("metrics", [])
        if not subset_equal(explore["metrics"]["metrics"], metrics):
            explore = check(service.put(f"/api/datasets/{explore['id']}/metrics", json={"metrics": metrics})).json()
            say(f"Approved metrics in place: {[m['name'] for m in metrics]}")
        queries = [{**item, "approved": True} for item in definition.get("queries", [])]
        current_queries = explore["queries"]
        if current_queries["approved_only"] is not False or not subset_equal(current_queries["queries"], queries):
            explore = check(service.put(f"/api/datasets/{explore['id']}/queries", json={"queries": queries, "approved_only": False})).json()
            say(f"Approved questions in place: {[q['id'] for q in queries]} (approved questions NOT required)")
        if explore["queries"]["approved_only"] is not False:
            raise ProvisionError("The exploration dataset must not be restricted to approved questions")

        # Workspace and sharing. The first dataset's content must not change; only its workspace does.
        workspace = next((w for w in check(service.get("/api/workspaces")).json() if w["name"] == workspace_name and w["role"] == "owner"), None)
        if workspace is None:
            workspace = check(service.post("/api/workspaces", json={"name": workspace_name}), (201,)).json()
            say("Workspace created")
        for dataset in (first, explore):
            if dataset["workspace_id"] != workspace["id"]:
                check(service.put(f"/api/datasets/{dataset['id']}/workspace", json={"workspace_id": workspace["id"]}))
        after_first = next(d for d in check(service.get("/api/datasets")).json() if d["id"] == first["id"])
        if first_dataset_fingerprint(after_first) != before or after_first["workspace_id"] != workspace["id"]:
            raise ProvisionError("The first dataset changed beyond its workspace; stopping")
        say("Both datasets shared with the workspace; the first dataset is otherwise unchanged (same questions, revision, tables, policy)")

        workspace = check(service.get(f"/api/workspaces/{workspace['id']}")).json()
        member = next((m for m in workspace["members"] if m["email"] == email), None)
        if member is None:
            for invite in workspace["invites"]:
                if invite["email"] == email and invite["accepted_at"] is None and invite["revoked_at"] is None:
                    check(service.delete(f"/api/workspaces/{workspace['id']}/invites/{invite['id']}"), (204,))
            invite = check(service.post(f"/api/workspaces/{workspace['id']}/invites", json={"email": email, "role": "viewer"}), (201,)).json()
            with httpx.Client(base_url=args.base_url, timeout=60.0, trust_env=False) as personal:
                personal.headers["Authorization"] = "Bearer " + login(personal, email, personal_password)
                check(personal.post("/api/workspaces/invites/accept", json={"secret": invite["secret"]}))
            del invite
            say("Personal account joined the workspace as viewer (invitation used once, not stored)")
        elif member["role"] != "viewer":
            check(service.patch(f"/api/workspaces/{workspace['id']}/members/{member['user_id']}", json={"role": "viewer"}))
            say("Personal account role set to viewer")
        else:
            say("Personal account is already a viewer in the workspace")

    # Everything the personal account can reach, checked as the personal account.
    with httpx.Client(base_url=args.base_url, timeout=120.0, trust_env=False) as personal:
        personal.headers["Authorization"] = "Bearer " + login(personal, email, personal_password)
        seen = check(personal.get("/api/datasets")).json()
        names = sorted(d["name"] for d in seen)
        if names != sorted([first_name, explore_name]):
            raise ProvisionError(f"The personal account sees {names}; expected exactly the two datasets")
        if any(d["access"] != "read" for d in seen):
            raise ProvisionError("The personal account must have read access only")
        if check(personal.get("/api/connections")).json() != []:
            raise ProvisionError("The personal account can see a connection")
        for dataset in seen:
            blob = json.dumps(dataset)
            if service_password in blob or personal_password in blob or "ifk_" in blob or re.search(r"inventory_analytics:(?!\*\*\*)", blob):
                raise ProvisionError("A secret appears in a dataset the personal account can read")
            if personal.put(f"/api/datasets/{dataset['id']}/queries", json=query_payload(dataset["queries"])).status_code != 403:
                raise ProvisionError("The personal account may edit a dataset; refusing")
    say("Personal account: read access to exactly the two datasets, no connection visible, cannot edit queries; destructive dataset DELETE probe omitted for safety")

    state = {
        "workspace_id": workspace["id"], "workspace_name": workspace_name,
        "first_dataset_id": first["id"], "exploration_dataset_id": explore["id"], "exploration_dataset_name": explore_name,
        "personal_email": email, "exploration_queries_revision": explore["queries"]["revision"],
        "exploration_metrics_revision": explore["metrics"]["revision"],
        "first_dataset_queries_revision": before["revision"],
    }
    args.experience_state.write_text(json.dumps(state, indent=2), encoding="utf-8", newline="\n")
    say("Experience provisioning complete")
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
