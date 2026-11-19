"""Analytics for the inventory API: a server-side adapter to a local InsightForge instance.

What the browser can do (every route needs a signed-in viewer or operator; the POST also needs
the CSRF token, both enforced by auth.AuthService.require_viewer):
  GET  /api/analytics/status                    which fixed questions exist, and which model answers them
  POST /api/analytics/runs                      start one of the FIXED questions (an id, never free text)
  GET  /api/analytics/runs/{run_id}             poll: table, chart references, AI summary, model facts
  GET  /api/analytics/runs/{run_id}/plots/{name}.png   the chart image, proxied from InsightForge

Trust boundaries:
  - The InsightForge "ask" token and address come from the server environment only
    (INSIGHTFORGE_URL, INSIGHTFORGE_TOKEN, INSIGHTFORGE_DATASET_ID); the browser never sees them.
  - The question text is the text InsightForge approved for that id; the SQL that answers it is
    the approved SQL over the two analytics views and runs unchanged. Users cannot send SQL,
    free-form questions, run ids of other kinds, or paths: every identifier is validated first.
  - Everything that comes back from InsightForge is untrusted: summary text and table cells can
    contain item names. They are cut to fixed sizes, stripped of control characters and returned
    only as JSON data. Server file paths, the stored database address and the raw chart
    definition are never forwarded. Charts must be real PNG files below a size limit.
  - Requests go with no proxy, no redirects, short timeouts and size limits.
Without configuration the routes answer "not configured" and nothing is contacted.
"""
import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.request
from typing import Literal
from urllib.parse import quote, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict

logger = logging.getLogger("uvicorn.error")

# The only questions the API can start. The words shown to people come from InsightForge's
# approved list; these ids and short labels are fixed here.
QUESTION_LABELS = {
    "low_stock": "Low stock",
    "out_of_stock": "Out of stock",
    "withdrawals_30d": "Biggest withdrawals, last 30 days",
}
QuestionId = Literal["low_stock", "out_of_stock", "withdrawals_30d"]

RUN_ID = re.compile(r"\A[0-9a-f]{32}\Z")
DATASET_ID = RUN_ID
PLOT_NAME = re.compile(r"\A[A-Za-z0-9_.-]{1,160}\Z")
TOKEN_FORMAT = re.compile(r"\Aifk_[A-Za-z0-9_-]{16,200}\Z")
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")

MAX_JSON_BYTES = 8_000_000
MAX_PNG_BYTES = 5_000_000
MAX_TABLES = 3
MAX_CHARTS = 3
MAX_ROWS = 100
MAX_COLUMNS = 20
MAX_CELL_CHARACTERS = 200
MAX_SUMMARY_CHARACTERS = 4000
MAX_SQL_CHARACTERS = 4000
MAX_WARNINGS = 5
MAX_WARNING_CHARACTERS = 300
CONNECT_TIMEOUT_SECONDS = 10
CACHE_SECONDS = 30
KNOWN_STATUSES = frozenset({"pending", "running", "completed", "failed"})
MODEL_NOT_GENERATED_MARKERS = ("> **LLM unavailable**", "## Local summary")


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question_id: QuestionId


class Upstream(Exception):
    """InsightForge could not be used; `status` is the HTTP status it returned, or None if unreachable."""

    def __init__(self, status: int | None):
        super().__init__(status)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


# No proxy settings from the environment (this is a loopback / host call), and never follow a redirect.
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


class Config:
    def __init__(self, base_url: str, token: str, dataset_id: str):
        self.base_url = base_url
        self.token = token
        self.dataset_id = dataset_id


def load_config() -> Config | None:
    """The integration settings, or None when absent or invalid (then analytics is simply off)."""
    base = os.environ.get("INSIGHTFORGE_URL", "").strip()
    token = os.environ.get("INSIGHTFORGE_TOKEN", "").strip()
    dataset_id = os.environ.get("INSIGHTFORGE_DATASET_ID", "").strip()
    if not base and not token and not dataset_id:
        return None
    try:
        parts = urlsplit(base)
        valid_url = (parts.scheme in ("http", "https") and bool(parts.hostname) and not parts.username and not parts.password
                     and parts.path in ("", "/") and not parts.query and not parts.fragment)
        parts.port  # raises ValueError for a bad port
    except ValueError:
        valid_url = False
    if not valid_url or not TOKEN_FORMAT.match(token) or not DATASET_ID.match(dataset_id):
        logger.warning("Analytics is disabled: INSIGHTFORGE_URL, INSIGHTFORGE_TOKEN or INSIGHTFORGE_DATASET_ID is invalid")
        return None
    return Config(f"{parts.scheme}://{parts.netloc}", token, dataset_id)


def call(config: Config, method: str, path: str, body: dict | None = None, *, timeout: float = CONNECT_TIMEOUT_SECONDS,
         limit: int = MAX_JSON_BYTES, authenticated: bool = True) -> tuple[bytes, str]:
    """One bounded request to InsightForge. Returns (body bytes, content type) or raises Upstream."""
    headers = {"Accept": "application/json, image/png"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if authenticated:
        headers["Authorization"] = f"Bearer {config.token}"
    request = urllib.request.Request(config.base_url + path, data=data, method=method, headers=headers)
    try:
        with _opener.open(request, timeout=timeout) as response:
            content = response.read(limit + 1)
            kind = response.headers.get("Content-Type", "")
    except urllib.error.HTTPError as error:
        error.close()
        raise Upstream(error.code) from None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        raise Upstream(None) from None
    if len(content) > limit:
        raise Upstream(502)
    return content, kind


def call_json(config: Config, method: str, path: str, body: dict | None = None, **kwargs) -> dict | list:
    content, kind = call(config, method, path, body, **kwargs)
    try:
        return json.loads(content)
    except ValueError:
        raise Upstream(502) from None


def http_error(error: Upstream) -> HTTPException:
    """Map an upstream failure to a fixed, harmless message for the browser."""
    if error.status is None:
        return HTTPException(status_code=503, detail="The analytics service is not reachable")
    if error.status in (401, 403):
        logger.warning("Analytics integration credentials were rejected by InsightForge (HTTP %s)", error.status)
        return HTTPException(status_code=502, detail="The analytics service rejected the integration credentials")
    if error.status == 404:
        return HTTPException(status_code=404, detail="Analysis not found")
    if error.status == 429:
        return HTTPException(status_code=429, detail="The analytics service is busy. Try again shortly.")
    logger.warning("InsightForge answered HTTP %s", error.status)
    return HTTPException(status_code=502, detail="The analytics service could not complete the request")


def clean_text(value, limit: int) -> str:
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    text = CONTROL_CHARACTERS.sub(" ", text.replace("\r\n", "\n").replace("\r", "\n"))
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def clean_cell(value):
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value if value == value and value not in (float("inf"), float("-inf")) else None
    return clean_text(value, MAX_CELL_CHARACTERS)


def clean_table(artifact: dict) -> dict:
    columns = [clean_text(c, 80) for c in (artifact.get("columns") or [])][:MAX_COLUMNS]
    wanted = [str(c) for c in (artifact.get("columns") or [])][:MAX_COLUMNS]
    rows = []
    for raw in (artifact.get("rows") or [])[:MAX_ROWS]:
        if isinstance(raw, dict):
            rows.append([clean_cell(raw.get(name)) for name in wanted])
    info = artifact.get("approved_query") if isinstance(artifact.get("approved_query"), dict) else None
    total = artifact.get("total_rows")
    return {
        "name": clean_text(artifact.get("name"), 160),
        "columns": columns,
        "rows": rows,
        "total_rows": total if isinstance(total, int) and not isinstance(total, bool) else len(rows),
        "truncated": bool(artifact.get("truncated")) or len(artifact.get("rows") or []) > MAX_ROWS,
        "sql": clean_text(artifact.get("sql"), MAX_SQL_CHARACTERS),
        "approved_query": None if info is None else {
            "id": clean_text(info.get("id"), 60),
            "question": clean_text(info.get("question"), 300),
            "revision": info.get("revision") if isinstance(info.get("revision"), int) else None,
            "matched_by": clean_text(info.get("matched_by"), 20),
        },
    }


def run_view(run_id: str, run: dict) -> dict:
    """The part of an InsightForge run that the browser may see, bounded and cleaned."""
    status = run.get("status") if run.get("status") in KNOWN_STATUSES else "failed"
    artifacts = [a for a in (run.get("artifacts") or []) if isinstance(a, dict)]
    tables = [clean_table(a) for a in artifacts if a.get("type") == "table"][:MAX_TABLES]
    charts = []
    for artifact in artifacts:
        name = artifact.get("name")
        # A chart is offered only when InsightForge really rendered a PNG for it.
        if artifact.get("type") == "plot" and artifact.get("png_path") and isinstance(name, str) and PLOT_NAME.match(name):
            charts.append({
                "title": clean_text(artifact.get("title") or name, 160),
                "kind": clean_text(artifact.get("kind"), 20),
                "url": f"/api/analytics/runs/{run_id}/plots/{quote(name, safe='')}.png",
            })
    charts = charts[:MAX_CHARTS]
    usage = run.get("token_usage") if isinstance(run.get("token_usage"), dict) else {}
    summary = run.get("summary") if isinstance(run.get("summary"), str) else None
    produced_by_model = (
        status == "completed" and summary is not None and run.get("llm_provider") == "local"
        and isinstance(usage.get("completion_tokens"), int) and usage["completion_tokens"] > 0
        and not summary.startswith(MODEL_NOT_GENERATED_MARKERS)
    )
    timings = run.get("timings") if isinstance(run.get("timings"), dict) else {}
    total = timings.get("total")
    approved = next((t["approved_query"] for t in tables if t["approved_query"]), None)
    return {
        "run_id": run_id,
        "status": status,
        "question": clean_text(run.get("goal"), 300),
        "question_id": approved["id"] if approved else None,
        "summary": None if summary is None else clean_text(summary, MAX_SUMMARY_CHARACTERS),
        "summary_source": "local_model" if produced_by_model else "not_generated",
        "model": {
            "provider": clean_text(run.get("llm_provider"), 40) or None,
            "name": clean_text(run.get("llm_model"), 80) or None,
            "prompt_tokens": usage.get("prompt_tokens") if isinstance(usage.get("prompt_tokens"), int) else None,
            "completion_tokens": usage.get("completion_tokens") if isinstance(usage.get("completion_tokens"), int) else None,
        },
        "tables": tables,
        "charts": charts,
        "warnings": [clean_text(w, MAX_WARNING_CHARACTERS) for w in (run.get("warnings") or [])[:MAX_WARNINGS]],
        "error": clean_text(run.get("error"), 300) if run.get("error") else None,
        "seconds": round(total, 1) if isinstance(total, (int, float)) and not isinstance(total, bool) else None,
    }


class _Cache:
    """Small time-limited cache for the two cheap lookups behind /status."""

    def __init__(self):
        self.lock = threading.Lock()
        self.values: dict[str, tuple[float, object]] = {}

    def get(self, key: str, loader):
        now = time.monotonic()
        with self.lock:
            hit = self.values.get(key)
            if hit and now - hit[0] < CACHE_SECONDS:
                return hit[1]
        value = loader()
        with self.lock:
            self.values[key] = (time.monotonic(), value)
        return value


def build_router(require_viewer) -> APIRouter:
    """The analytics routes. `require_viewer` is auth.AuthService.require_viewer: sign-in is required
    for every route, and the POST also carries the CSRF check that dependency applies to unsafe methods."""
    router = APIRouter(prefix="/api/analytics", tags=["analytics"])
    cache = _Cache()

    def need_config() -> Config:
        config = load_config()
        if config is None:
            raise HTTPException(status_code=503, detail="Analytics is not configured")
        return config

    def approved_questions(config: Config) -> dict[str, str]:
        def load():
            dataset = call_json(config, "GET", f"/api/datasets/{config.dataset_id}")
            queries = (dataset.get("queries") or {}).get("queries") if isinstance(dataset, dict) else None
            found = {}
            for item in queries or []:
                if isinstance(item, dict) and item.get("approved") and item.get("id") in QUESTION_LABELS \
                        and isinstance(item.get("question"), str):
                    found[item["id"]] = item["question"]
            return found
        return cache.get("questions", load)

    def engine(config: Config) -> dict:
        def load():
            health = call_json(config, "GET", "/api/health", authenticated=False)
            if not isinstance(health, dict):
                return {}
            return {
                "local_model": clean_text(health.get("local_model"), 80) or None,
                "local_only": bool(health.get("local_only")),
            }
        return cache.get("engine", load)

    @router.get("/status")
    def status(user=Depends(require_viewer)):
        config = load_config()
        if config is None:
            return {"enabled": False, "available": False, "questions": [], "engine": None}
        try:
            questions = approved_questions(config)
            info = engine(config)
        except Upstream as error:
            logger.warning("Analytics status check failed (%s)", error.status)
            return {"enabled": True, "available": False, "questions": [], "engine": None}
        return {
            "enabled": True,
            "available": bool(questions),
            "questions": [{"id": key, "label": QUESTION_LABELS[key], "question": questions[key]}
                          for key in QUESTION_LABELS if key in questions],
            "engine": info,
        }

    def new_session(config: Config, key: str) -> str:
        # A fresh session for every run: InsightForge feeds earlier answers of a session to the model as
        # conversation memory, and each analysis must depend on the current data and nothing else.
        created = call_json(config, "POST", "/api/sessions",
                            {"dataset_id": config.dataset_id, "title": f"Stockroom: {QUESTION_LABELS[key]}"})
        session_id = created.get("id") if isinstance(created, dict) else None
        if not isinstance(session_id, str) or not RUN_ID.match(session_id):
            raise Upstream(502)
        return session_id

    @router.post("/runs", status_code=202)
    def start_run(request: RunRequest, user=Depends(require_viewer)):
        config = need_config()
        try:
            question = approved_questions(config).get(request.question_id)
            if question is None:
                raise HTTPException(status_code=503, detail="This analysis is not available")
            session_id = new_session(config, request.question_id)
            created = call_json(config, "POST", f"/api/sessions/{session_id}/runs", {"goal": question, "mode": "quick"}, timeout=20)
        except Upstream as error:
            raise http_error(error) from None
        run_id = created.get("id") if isinstance(created, dict) else None
        if not isinstance(run_id, str) or not RUN_ID.match(run_id):
            raise http_error(Upstream(502))
        logger.info("Analytics run started: question=%s user=%s", request.question_id, user.username)
        return {"run_id": run_id, "status": "pending"}
    @router.get("/runs/{run_id}")
    def get_run(run_id: str, user=Depends(require_viewer)):
        if not RUN_ID.match(run_id):
            raise HTTPException(status_code=404, detail="Analysis not found")
        config = need_config()
        try:
            run = call_json(config, "GET", f"/api/runs/{run_id}")
        except Upstream as error:
            raise http_error(error) from None
        if not isinstance(run, dict):
            raise http_error(Upstream(502))
        return run_view(run_id, run)

    @router.get("/runs/{run_id}/plots/{name}.png")
    def get_plot(run_id: str, name: str, user=Depends(require_viewer)):
        if not RUN_ID.match(run_id) or not PLOT_NAME.match(name):
            raise HTTPException(status_code=404, detail="Chart not found")
        config = need_config()
        try:
            content, kind = call(config, "GET", f"/api/runs/{run_id}/artifacts/{quote(name, safe='')}.png", limit=MAX_PNG_BYTES)
        except Upstream as error:
            raise http_error(error) from None
        if not content.startswith(PNG_SIGNATURE) or not kind.lower().startswith("image/png"):
            logger.warning("InsightForge returned something that is not a PNG for a chart request")
            raise http_error(Upstream(502))
        return Response(content, media_type="image/png", headers={
            "Content-Disposition": 'inline; filename="chart.png"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Cache-Control": "no-store",
        })

    return router
