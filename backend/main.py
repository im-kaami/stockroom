import json
import logging
import os
import re
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from decimal import Decimal

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from access_sync import AccessSyncWorker
from accounts import AccountService
from analytics import build_router as build_analytics_router
from auth import AuthService, AuthUser
from exchange import get_rates
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from mailer import MailService
from oidc import OidcService
from pydantic import BaseModel, ConfigDict, Field, field_validator
from session_revocation import SessionRevocationService

logger = logging.getLogger("uvicorn.error")

# Lowest database/migrations version this code needs; see scripts/Update-Database.ps1.
# 7 = inventory baseline (1), authentication and movement actors (2), analytics views (3),
# session password revision (4), optional OIDC identity mapping and ephemeral state (5),
# account lifecycle (verified email, can_manage_accounts, invites, action tokens/throttle) (6),
# automatic org access sync state and dirty-tracking triggers (7).
REQUIRED_SCHEMA_VERSION = 7


def connect():
    sslrootcert = os.environ.get("DB_SSLROOTCERT")
    return psycopg.connect(
        host=os.environ["DB_HOST"], port=int(os.environ.get("DB_PORT", "5432")),
        dbname=os.environ["DB_NAME"], user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"], connect_timeout=3,
        sslmode=os.environ.get("DB_SSLMODE", "prefer"),
        **({"sslrootcert": sslrootcert} if sslrootcert else {}),
        options="-c statement_timeout=3000", row_factory=dict_row,
    )


auth_service = AuthService(connect)
revocation_service = SessionRevocationService(auth_service)
auth_service.set_revocation_service(revocation_service)
oidc_service = OidcService(connect, auth_service)
mail_service = MailService(auth_service)
access_sync_worker = AccessSyncWorker(connect, auth_service)
account_service = AccountService(connect, auth_service, mail_service, revocation_service, access_sync_worker)
# Role gates. Every inventory GET needs a signed-in viewer (or operator); every write needs an operator.
viewer = Depends(auth_service.require_viewer)
operator = Depends(auth_service.require_operator)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Refuse to start on bad auth/revocation/OIDC/mail/access-sync settings instead of failing per request.
    auth_service.start()
    revocation_service.start()
    oidc_service.start()
    mail_service.start()
    access_sync_worker.start()
    try:
        yield
    finally:
        access_sync_worker.stop()


# The interactive docs and OpenAPI schema are anonymous pages, so they are switched off.
app = FastAPI(title="Inventory learning API", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(auth_service.router)
app.include_router(oidc_service.router)
app.include_router(account_service.router)
app.include_router(build_analytics_router(auth_service.require_viewer))


@app.middleware("http")
async def auth_gate(request: Request, call_next):
    # Origin allow-list for unsafe methods and a no-cookie rejection run before routing and
    # body parsing, so anonymous callers get nothing but health checks and the login endpoint.
    response = auth_service.gate(request) or await call_next(request)
    if request.url.path.startswith("/api"):
        response.headers["Cache-Control"] = "no-store"
    return response


class ItemCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    sku: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=200)
    initial_quantity: int = Field(default=0, ge=0, le=2147483647, strict=True)
    minimum_stock: int = Field(default=0, ge=0, le=2147483647, strict=True)
    unit_cost: Decimal = Field(ge=0, max_digits=12, decimal_places=2)

    @field_validator("sku")
    @classmethod
    def normalize_sku(cls, value):
        return value.upper()


class Item(BaseModel):
    id: int
    sku: str
    name: str
    quantity: int
    minimum_stock: int
    unit_cost: Decimal
    cost_currency: str | None = None
    fx_snapshot: dict | None = None
    # Response-only and never stored: an indicative rate set for a USD cost that has no saved
    # fx_snapshot. Shape: {"kind": "indicative", "base": "USD", "date", "source", "rates": {"EUR", "HUF"}, "stale"},
    # i.e. the fx_snapshot shape plus "kind". Absent (null) when a snapshot exists, the currency is
    # unknown (legacy), or no rate is available.
    fx_estimate: dict | None = None
    archived: bool
    created_at: datetime


class ItemUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str | None = Field(default=None, min_length=1, max_length=200)
    minimum_stock: int | None = Field(default=None, ge=0, le=2147483647, strict=True)
    unit_cost: Decimal | None = Field(default=None, ge=0, max_digits=12, decimal_places=2)

    @field_validator("name", "minimum_stock", "unit_cost")
    @classmethod
    def reject_null(cls, value):
        if value is None:
            raise ValueError("Explicit null is not allowed")
        return value


class MovementCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    change: int = Field(ge=-2147483647, le=2147483647, strict=True)
    reason: str = Field(min_length=1, max_length=500)

    @field_validator("change")
    @classmethod
    def nonzero_change(cls, value):
        if value == 0:
            raise ValueError("Stock change must not be zero")
        return value


class Actor(BaseModel):
    id: int
    username: str


class Movement(BaseModel):
    id: int
    item_id: int
    change: int
    reason: str
    created_at: datetime
    # None for movements recorded before sign-in existed.
    actor: Actor | None = None


MOVEMENT_COLUMNS = "id, item_id, change, reason, created_at, actor_user_id, actor_username"


def movement_view(row):
    actor = None
    if row["actor_user_id"] is not None and row["actor_username"] is not None:
        actor = {"id": row["actor_user_id"], "username": row["actor_username"]}
    return {"id": row["id"], "item_id": row["item_id"], "change": row["change"],
            "reason": row["reason"], "created_at": row["created_at"], "actor": actor}


class MovementResult(BaseModel):
    item: Item
    movement: Movement


@app.exception_handler(psycopg.Error)
async def database_error(request: Request, exc: psycopg.Error):
    logger.warning("Inventory database operation failed (%s)", type(exc).__name__)
    return JSONResponse(status_code=503, content={"detail": "Database operation unavailable"})


def needs_fx_estimate(row):
    return row["cost_currency"] == "USD" and row["fx_snapshot"] is None


def with_fx_estimates(rows):
    """Attach one cached get_rates() result to every USD row without a saved snapshot.

    Call after the database transaction has ended. Frozen snapshots are never touched, rows with
    an unknown (legacy) currency get nothing, and nothing is written. One lookup per response.
    """
    if not any(needs_fx_estimate(row) for row in rows):
        return rows
    rates = get_rates()
    if not rates:
        return rows
    estimate = {"kind": "indicative", **rates}
    return [{**row, "fx_estimate": estimate} if needs_fx_estimate(row) else row for row in rows]


@app.post("/api/items", response_model=Item, status_code=201)
def create_item(item: ItemCreate, user: AuthUser = operator):
    snapshot = get_rates()
    try:
        # The context commits both inserts together, or rolls both back on failure.
        with connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """INSERT INTO public.items (sku, name, quantity, minimum_stock, unit_cost, cost_currency, fx_snapshot)
                    VALUES (%s, %s, %s, %s, %s, 'USD', %s) RETURNING *""",
                    (item.sku, item.name, item.initial_quantity, item.minimum_stock, item.unit_cost, Jsonb(snapshot) if snapshot else None),
                )
                created = cursor.fetchone()
                if item.initial_quantity > 0:
                    cursor.execute(
                        """INSERT INTO public.stock_movements (item_id, change, reason, actor_user_id, actor_username)
                        VALUES (%s, %s, %s, %s, %s)""",
                        (created["id"], item.initial_quantity, "Opening stock", user.id, user.username),
                    )
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="An item with this SKU already exists") from None
    return with_fx_estimates([created])[0]


@app.get("/api/exchange-rates", dependencies=[viewer])
def exchange_rates():
    rates = get_rates()
    if rates is None:
        raise HTTPException(status_code=503, detail="Exchange rates unavailable. You can still save the USD cost.")
    return rates


@app.get("/api/items", response_model=list[Item], dependencies=[viewer])
def list_items(
    low_stock: bool = False,
    out_of_stock: bool = False,
    archived: bool = False,
    include_archived: bool = False,
    search: str = Query(default="", max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """SELECT * FROM public.items
                WHERE (%s OR archived = %s) AND (NOT %s OR (quantity > 0 AND quantity <= minimum_stock))
                AND (NOT %s OR quantity = 0)
                AND (strpos(lower(name), lower(%s)) > 0 OR strpos(lower(sku), lower(%s)) > 0)
                ORDER BY id LIMIT %s OFFSET %s""",
                (include_archived, archived, low_stock, out_of_stock, search.strip(), search.strip(), limit, offset),
            )
            rows = cursor.fetchall()
    return with_fx_estimates(rows)


@app.get("/api/items/{item_id}", response_model=Item, dependencies=[viewer])
def get_item(item_id: int):
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM public.items WHERE id = %s", (item_id,))
            item = cursor.fetchone()
            if item is None:
                raise HTTPException(status_code=404, detail="Item not found")
    return with_fx_estimates([item])[0]


@app.patch("/api/items/{item_id}", response_model=Item, dependencies=[operator])
def edit_item(item_id: int, changes: ItemUpdate):
    snapshot = get_rates() if "unit_cost" in changes.model_fields_set else None
    if not changes.model_fields_set:
        raise HTTPException(status_code=422, detail="Provide at least one editable field")
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM public.items WHERE id = %s FOR UPDATE", (item_id,))
            item = cursor.fetchone()
            if item is None:
                raise HTTPException(status_code=404, detail="Item not found")
            if item["archived"]:
                raise HTTPException(status_code=409, detail="Restore this item before editing it")
            values = changes.model_dump(exclude_unset=True)
            price_changed = "unit_cost" in values and (item["cost_currency"] != "USD" or values["unit_cost"] != item["unit_cost"] or item["fx_snapshot"] is None)
            currency = "USD" if "unit_cost" in values else item["cost_currency"]
            saved_rates = snapshot if price_changed else item["fx_snapshot"]
            # Fixed columns only; user input is always passed as bound parameters.
            cursor.execute(
                """UPDATE public.items SET name = %s, minimum_stock = %s, unit_cost = %s, cost_currency = %s, fx_snapshot = %s
                WHERE id = %s RETURNING *""",
                (values.get("name", item["name"]), values.get("minimum_stock", item["minimum_stock"]),
                 values.get("unit_cost", item["unit_cost"]), currency, Jsonb(saved_rates) if saved_rates else None, item_id),
            )
            updated = cursor.fetchone()
    return with_fx_estimates([updated])[0]


def set_archived(item_id: int, archived: bool):
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM public.items WHERE id = %s FOR UPDATE", (item_id,))
            item = cursor.fetchone()
            if item is None:
                raise HTTPException(status_code=404, detail="Item not found")
            if archived and item["quantity"] != 0:
                raise HTTPException(status_code=409, detail="Only items with zero stock can be archived")
            cursor.execute("UPDATE public.items SET archived = %s WHERE id = %s RETURNING *", (archived, item_id))
            updated = cursor.fetchone()
    return with_fx_estimates([updated])[0]


@app.post("/api/items/{item_id}/archive", response_model=Item, dependencies=[operator])
def archive_item(item_id: int):
    return set_archived(item_id, True)


@app.post("/api/items/{item_id}/restore", response_model=Item, dependencies=[operator])
def restore_item(item_id: int):
    return set_archived(item_id, False)


@app.post("/api/items/{item_id}/movements", response_model=MovementResult, status_code=201)
def record_movement(item_id: int, movement: MovementCreate, user: AuthUser = operator):
    with connect() as connection:
        with connection.cursor() as cursor:
            # Serialize changes to this item; another withdrawal waits for this transaction.
            cursor.execute("SELECT * FROM public.items WHERE id = %s FOR UPDATE", (item_id,))
            item = cursor.fetchone()
            if item is None:
                raise HTTPException(status_code=404, detail="Item not found")
            if item["archived"]:
                raise HTTPException(status_code=409, detail="Archived items cannot receive movements")
            quantity = item["quantity"] + movement.change
            if quantity < 0:
                raise HTTPException(status_code=409, detail="Insufficient stock")
            if quantity > 2147483647:
                raise HTTPException(status_code=409, detail="Resulting quantity exceeds supported maximum")
            cursor.execute(
                "UPDATE public.items SET quantity = %s WHERE id = %s RETURNING *",
                (quantity, item_id),
            )
            updated = cursor.fetchone()
            # The actor is the signed-in user from the session, never a value from the request.
            cursor.execute(
                f"""INSERT INTO public.stock_movements (item_id, change, reason, actor_user_id, actor_username)
                VALUES (%s, %s, %s, %s, %s) RETURNING {MOVEMENT_COLUMNS}""",
                (item_id, movement.change, movement.reason, user.id, user.username),
            )
            recorded = cursor.fetchone()
    return {"item": with_fx_estimates([updated])[0], "movement": movement_view(recorded)}


@app.get("/api/items/{item_id}/movements", response_model=list[Movement], dependencies=[viewer])
def list_movements(
    item_id: int,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT id FROM public.items WHERE id = %s", (item_id,))
            if cursor.fetchone() is None:
                raise HTTPException(status_code=404, detail="Item not found")
            cursor.execute(
                f"""SELECT {MOVEMENT_COLUMNS} FROM public.stock_movements WHERE item_id = %s
                ORDER BY created_at DESC, id DESC LIMIT %s OFFSET %s""",
                (item_id, limit, offset),
            )
            return [movement_view(row) for row in cursor.fetchall()]


class DailyHistoryItem(BaseModel):
    id: int
    sku: str
    name: str
    quantity: int
    minimum_stock: int
    archived: bool


class DailyHistoryPeriod(BaseModel):
    start_date: date
    end_date: date
    calendar_days: int
    active_days: int


class DailyHistoryTotals(BaseModel):
    receipts: int
    issues: int
    net: int
    movement_count: int


class DailyHistoryDay(BaseModel):
    day: date
    receipts: int
    issues: int
    net: int
    movement_count: int


class DailyHistoryReport(BaseModel):
    item: DailyHistoryItem
    period: DailyHistoryPeriod
    totals: DailyHistoryTotals
    days: list[DailyHistoryDay]


MAX_REPORT_SPAN_DAYS = 366
ISO_DATE_PATTERN = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")


def utc_today() -> date:
    return datetime.now(timezone.utc).date()


def parse_iso_date(raw: str, label: str) -> date:
    value = raw.strip()
    if not ISO_DATE_PATTERN.match(value):
        raise HTTPException(status_code=422, detail=f"{label} must be a valid YYYY-MM-DD date")
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"{label} must be a valid YYYY-MM-DD date") from None


@app.get("/api/reports/daily-history", response_model=DailyHistoryReport, dependencies=[viewer])
def get_daily_history_report(
    sku: str = Query(min_length=1, max_length=64),
    start_date: str = Query(min_length=1, max_length=32),
    end_date: str = Query(min_length=1, max_length=32),
):
    normalized_sku = sku.strip().upper()
    if not normalized_sku or len(normalized_sku) > 64:
        raise HTTPException(status_code=422, detail="SKU must be 1 to 64 non-whitespace characters")
    start_day = parse_iso_date(start_date, "start_date")
    end_day = parse_iso_date(end_date, "end_date")
    if start_day > end_day:
        raise HTTPException(status_code=422, detail="start_date must be on or before end_date")
    if end_day > utc_today():
        raise HTTPException(status_code=422, detail="end_date cannot be in the future (UTC)")
    calendar_days = (end_day - start_day).days + 1
    if calendar_days > MAX_REPORT_SPAN_DAYS:
        raise HTTPException(status_code=422, detail=f"Date range cannot exceed {MAX_REPORT_SPAN_DAYS} calendar days")

    start_ts = datetime(start_day.year, start_day.month, start_day.day, tzinfo=timezone.utc)
    end_next_day = date.fromordinal(end_day.toordinal() + 1)
    end_ts_exclusive = datetime(end_next_day.year, end_next_day.month, end_next_day.day, tzinfo=timezone.utc)

    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """SELECT id, sku, name, quantity, minimum_stock, archived
                FROM public.items WHERE upper(sku) = %s""",
                (normalized_sku,),
            )
            item = cursor.fetchone()
            if item is None:
                raise HTTPException(status_code=404, detail="Item not found")
            cursor.execute(
                """SELECT (m.created_at AT TIME ZONE 'UTC')::date AS day,
                          coalesce(sum(m.change) FILTER (WHERE m.change > 0), 0)::bigint AS receipts,
                          coalesce(-sum(m.change) FILTER (WHERE m.change < 0), 0)::bigint AS issues,
                          coalesce(sum(m.change), 0)::bigint AS net,
                          count(*)::bigint AS movement_count
                FROM public.stock_movements m
                WHERE m.item_id = %s AND m.created_at >= %s AND m.created_at < %s
                GROUP BY (m.created_at AT TIME ZONE 'UTC')::date
                ORDER BY day ASC""",
                (item["id"], start_ts, end_ts_exclusive),
            )
            days = cursor.fetchall()

    totals = {
        "receipts": sum(row["receipts"] for row in days),
        "issues": sum(row["issues"] for row in days),
        "net": sum(row["net"] for row in days),
        "movement_count": sum(row["movement_count"] for row in days),
    }
    return {
        "item": item,
        "period": {
            "start_date": start_day,
            "end_date": end_day,
            "calendar_days": calendar_days,
            "active_days": len(days),
        },
        "totals": totals,
        "days": days,
    }


# ---- Saved stock reports --------------------------------------------------------------------------
# Three fixed questions, computed on demand. Same meaning as database/migrations/0003_analytics_views.sql and
# integrations/insightforge/experience-definition.json (status 'low', UTC days, positive withdrawals), written
# as fixed PostgreSQL over the public tables with the existing restricted application account: no analytics
# credentials, no new grants, no migration. The report id is looked up in a fixed table; it is never part
# of a statement. Everything runs in one READ ONLY transaction.
SAVED_REPORT_TITLES = {
    "low_stock_value_now": "Low-stock value",
    "weekly_movements_prev_utc_week": "Last week\u2019s movements",
    "control_most_withdrawn_yesterday": "Yesterday\u2019s top withdrawal",
}

# One statement: the database clock decides what "today" is, as a UTC calendar date.
SAVED_REPORT_CLOCK_SQL = """SELECT (current_timestamp AT TIME ZONE 'UTC')::date AS utc_date,
       current_timestamp AS generated_at"""
# Active items with status 'low' (not archived, quantity > 0, quantity <= minimum_stock), valued at the current
# unit cost, grouped by currency label. Money is summed exactly (numeric) and never across labels. COLLATE "C"
# sorts the labels by bytes, so the order does not depend on the database locale.
SAVED_REPORT_LOW_STOCK_SQL = """SELECT coalesce(cost_currency, 'no currency label') AS currency,
       (cost_currency IS NOT NULL) AS labelled,
       sum(round(quantity * unit_cost, 2)) AS value,
       count(*)::bigint AS item_count
FROM public.items
WHERE NOT archived AND quantity <> 0 AND quantity <= minimum_stock
GROUP BY 1, 2
ORDER BY coalesce(cost_currency, 'no currency label') COLLATE "C", 2"""
# Receipts, withdrawals (positive units) and net across every item, archived history included, for [start, end).
SAVED_REPORT_WEEK_SQL = """SELECT coalesce(sum(change) FILTER (WHERE change > 0), 0)::bigint AS units_received,
       coalesce(-sum(change) FILTER (WHERE change < 0), 0)::bigint AS units_withdrawn,
       coalesce(sum(change), 0)::bigint AS net_change
FROM public.stock_movements
WHERE created_at >= %s AND created_at < %s"""
# One item: the most units withdrawn (change < 0) in [start, end); archived items included, ties by SKU bytes.
SAVED_REPORT_TOP_WITHDRAWAL_SQL = """SELECT i.sku, i.name, (-sum(m.change))::bigint AS units_withdrawn
FROM public.stock_movements m
JOIN public.items i ON i.id = m.item_id
WHERE m.created_at >= %s AND m.created_at < %s AND m.change < 0
GROUP BY i.id, i.sku, i.name
ORDER BY units_withdrawn DESC, i.sku COLLATE "C" ASC
LIMIT 1"""


class SavedReportPeriod(BaseModel):
    start_date: date
    end_date: date


class SavedLowStockRow(BaseModel):
    currency: str
    labelled: bool
    value: Decimal
    item_count: int


class SavedWeekTotals(BaseModel):
    units_received: int
    units_withdrawn: int
    net_change: int


class SavedTopWithdrawal(BaseModel):
    sku: str
    name: str
    units_withdrawn: int


class SavedReportResult(BaseModel):
    report_id: str
    title: str
    generated_at: datetime
    utc_date: date
    # Low-stock value: no period. The others: an inclusive UTC date range.
    period: SavedReportPeriod | None = None
    # low_stock_value_now: one row per currency label (empty list when nothing is low).
    rows: list[SavedLowStockRow] | None = None
    # weekly_movements_prev_utc_week: zero totals for an empty week.
    totals: SavedWeekTotals | None = None
    # control_most_withdrawn_yesterday: absent when nothing was withdrawn that day.
    top_withdrawal: SavedTopWithdrawal | None = None
    # Present on the yesterday report so an absent top_withdrawal is clearly "no withdrawals".
    has_withdrawals: bool | None = None


def utc_day_start(day: date) -> datetime:
    return datetime(day.year, day.month, day.day, tzinfo=timezone.utc)


def previous_utc_week(today: date) -> tuple[date, date]:
    """The last complete Monday-to-Sunday UTC week before `today` (inclusive dates)."""
    this_monday = date.fromordinal(today.toordinal() - today.weekday())
    start = date.fromordinal(this_monday.toordinal() - 7)
    return start, date.fromordinal(this_monday.toordinal() - 1)


def load_saved_report(report_id: str) -> dict:
    with connect() as connection:
        # Rejected by the server if anything below tried to write.
        connection.read_only = True
        with connection.cursor() as cursor:
            cursor.execute(SAVED_REPORT_CLOCK_SQL)
            clock = cursor.fetchone()
            result = {"report_id": report_id, "title": SAVED_REPORT_TITLES[report_id],
                      "generated_at": clock["generated_at"].astimezone(timezone.utc), "utc_date": clock["utc_date"]}
            today = clock["utc_date"]
            if report_id == "low_stock_value_now":
                cursor.execute(SAVED_REPORT_LOW_STOCK_SQL)
                result["rows"] = cursor.fetchall()
            elif report_id == "weekly_movements_prev_utc_week":
                start, end = previous_utc_week(today)
                cursor.execute(SAVED_REPORT_WEEK_SQL, (utc_day_start(start), utc_day_start(date.fromordinal(end.toordinal() + 1))))
                result["period"] = {"start_date": start, "end_date": end}
                result["totals"] = cursor.fetchone()
            else:
                day = date.fromordinal(today.toordinal() - 1)
                cursor.execute(SAVED_REPORT_TOP_WITHDRAWAL_SQL, (utc_day_start(day), utc_day_start(today)))
                top = cursor.fetchone()
                result["period"] = {"start_date": day, "end_date": day}
                result["top_withdrawal"] = top
                result["has_withdrawals"] = top is not None
    return result


@app.get("/api/reports/saved/{report_id}", response_model=SavedReportResult, response_model_exclude_none=True, dependencies=[viewer])
def get_saved_report(report_id: str):
    # Only the three known ids exist. Anything else, including odd casing, is an explicit 404.
    if report_id not in SAVED_REPORT_TITLES:
        raise HTTPException(status_code=404, detail="Report not found")
    return load_saved_report(report_id)


REPORT_RECEIPT_STALE_HOURS = 36
MAX_RECEIPT_BYTES = 16_384
RECEIPT_ID_PATTERN = re.compile(r"\A[0-9a-f]{32}\Z")
RECEIPT_TARGET_PATTERN = re.compile(r"\A[a-z0-9_-]{1,32}\Z")
RECEIPT_OUTCOME_VALUES = frozenset({"passed", "failed", "skipped"})
RECEIPT_REASON_PATTERN = re.compile(r"\A[A-Za-z0-9_.:/\- ]{1,160}\Z")
RECEIPT_REPORT_IDS = (
    "low_stock_value_now",
    "weekly_movements_prev_utc_week",
    "control_most_withdrawn_yesterday",
    "daily_history_endpoint",
)
DEFAULT_EXPLORATION_DATASET_NAME = "Stockroom exploration (free-form questions, unapproved answers)"


class ReportCheckReceiptView(BaseModel):
    outcome: str | None = None
    checked_at: datetime | None = None
    last_passed_at: datetime | None = None
    stale: bool = False
    reason_code: str | None = None


class ReportStatusResponse(BaseModel):
    status: str
    stale_after_hours: int = REPORT_RECEIPT_STALE_HOURS
    target: str | None = None
    exploration_dataset_id: str | None = None
    exploration_dataset_name: str = DEFAULT_EXPLORATION_DATASET_NAME
    checked_at: datetime | None = None
    last_passed_at: datetime | None = None
    last_failed_at: datetime | None = None
    age_hours: float | None = None
    stale: bool = False
    reason_code: str | None = None
    checks_passed: int | None = None
    checks_total: int | None = None
    reports: dict[str, ReportCheckReceiptView]


def _empty_reports_map() -> dict[str, dict]:
    return {
        report_id: {
            "outcome": None,
            "checked_at": None,
            "last_passed_at": None,
            "stale": False,
            "reason_code": None,
        }
        for report_id in RECEIPT_REPORT_IDS
    }


def _parse_receipt_timestamp(raw) -> datetime | None:
    if not isinstance(raw, str) or len(raw) > 64:
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _clean_reason_code(raw) -> str | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    return text if RECEIPT_REASON_PATTERN.match(text) else None


def _clean_dataset_name(raw) -> str:
    if not isinstance(raw, str):
        return DEFAULT_EXPLORATION_DATASET_NAME
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", raw).strip()
    if not cleaned:
        return DEFAULT_EXPLORATION_DATASET_NAME
    return cleaned[:160]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def load_report_status() -> dict:
    empty_reports = _empty_reports_map()
    receipt_dir = os.environ.get("REPORT_STATUS_DIR", "").strip()
    receipt_file = os.environ.get("REPORT_STATUS_FILE", "report-verification.json").strip() or "report-verification.json"
    if not receipt_dir or "/" in receipt_file or "\\" in receipt_file or receipt_file in (".", ".."):
        return {
            "status": "missing",
            "stale_after_hours": REPORT_RECEIPT_STALE_HOURS,
            "target": None,
            "exploration_dataset_id": None,
            "exploration_dataset_name": DEFAULT_EXPLORATION_DATASET_NAME,
            "checked_at": None,
            "last_passed_at": None,
            "last_failed_at": None,
            "age_hours": None,
            "stale": False,
            "reason_code": "receipt_not_configured" if not receipt_dir else "invalid_receipt_filename",
            "checks_passed": None,
            "checks_total": None,
            "reports": empty_reports,
        }

    path = os.path.join(receipt_dir, receipt_file)
    try:
        with open(path, "rb") as handle:
            raw_bytes = handle.read(MAX_RECEIPT_BYTES + 1)
    except FileNotFoundError:
        return {
            "status": "missing",
            "stale_after_hours": REPORT_RECEIPT_STALE_HOURS,
            "target": None,
            "exploration_dataset_id": None,
            "exploration_dataset_name": DEFAULT_EXPLORATION_DATASET_NAME,
            "checked_at": None,
            "last_passed_at": None,
            "last_failed_at": None,
            "age_hours": None,
            "stale": False,
            "reason_code": "receipt_missing",
            "checks_passed": None,
            "checks_total": None,
            "reports": empty_reports,
        }
    except OSError:
        return {
            "status": "missing",
            "stale_after_hours": REPORT_RECEIPT_STALE_HOURS,
            "target": None,
            "exploration_dataset_id": None,
            "exploration_dataset_name": DEFAULT_EXPLORATION_DATASET_NAME,
            "checked_at": None,
            "last_passed_at": None,
            "last_failed_at": None,
            "age_hours": None,
            "stale": False,
            "reason_code": "receipt_unreadable",
            "checks_passed": None,
            "checks_total": None,
            "reports": empty_reports,
        }

    if len(raw_bytes) > MAX_RECEIPT_BYTES:
        return {
            "status": "failed",
            "stale_after_hours": REPORT_RECEIPT_STALE_HOURS,
            "target": None,
            "exploration_dataset_id": None,
            "exploration_dataset_name": DEFAULT_EXPLORATION_DATASET_NAME,
            "checked_at": None,
            "last_passed_at": None,
            "last_failed_at": None,
            "age_hours": None,
            "stale": False,
            "reason_code": "receipt_invalid",
            "checks_passed": None,
            "checks_total": None,
            "reports": empty_reports,
        }

    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        payload = None
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        return {
            "status": "failed",
            "stale_after_hours": REPORT_RECEIPT_STALE_HOURS,
            "target": None,
            "exploration_dataset_id": None,
            "exploration_dataset_name": DEFAULT_EXPLORATION_DATASET_NAME,
            "checked_at": None,
            "last_passed_at": None,
            "last_failed_at": None,
            "age_hours": None,
            "stale": False,
            "reason_code": "receipt_invalid",
            "checks_passed": None,
            "checks_total": None,
            "reports": empty_reports,
        }

    now = utc_now()
    stale_seconds = REPORT_RECEIPT_STALE_HOURS * 3600
    outcome = payload.get("outcome") if payload.get("outcome") in RECEIPT_OUTCOME_VALUES else None
    checked_at = _parse_receipt_timestamp(payload.get("checked_at"))
    last_passed_at = _parse_receipt_timestamp(payload.get("last_passed_at"))
    last_failed_at = _parse_receipt_timestamp(payload.get("last_failed_at"))
    if outcome is None or checked_at is None:
        return {
            "status": "failed",
            "stale_after_hours": REPORT_RECEIPT_STALE_HOURS,
            "target": None,
            "exploration_dataset_id": None,
            "exploration_dataset_name": DEFAULT_EXPLORATION_DATASET_NAME,
            "checked_at": None,
            "last_passed_at": None,
            "last_failed_at": None,
            "age_hours": None,
            "stale": False,
            "reason_code": "receipt_invalid",
            "checks_passed": None,
            "checks_total": None,
            "reports": empty_reports,
        }

    target_raw = payload.get("target")
    target = target_raw if isinstance(target_raw, str) and RECEIPT_TARGET_PATTERN.match(target_raw) else None
    dataset_id_raw = payload.get("exploration_dataset_id")
    dataset_id = dataset_id_raw if isinstance(dataset_id_raw, str) and RECEIPT_ID_PATTERN.match(dataset_id_raw) else None
    dataset_name = _clean_dataset_name(payload.get("exploration_dataset_name"))
    reason_code = _clean_reason_code(payload.get("reason_code"))
    checks_passed = payload.get("checks_passed")
    checks_total = payload.get("checks_total")
    if not isinstance(checks_passed, int) or isinstance(checks_passed, bool) or not (0 <= checks_passed <= 1000):
        checks_passed = None
    if not isinstance(checks_total, int) or isinstance(checks_total, bool) or not (0 <= checks_total <= 1000):
        checks_total = None

    raw_reports = payload.get("reports") if isinstance(payload.get("reports"), dict) else {}
    reports_view = _empty_reports_map()
    for report_id in RECEIPT_REPORT_IDS:
        entry = raw_reports.get(report_id)
        if not isinstance(entry, dict):
            continue
        rep_outcome = entry.get("outcome") if entry.get("outcome") in RECEIPT_OUTCOME_VALUES else None
        rep_checked = _parse_receipt_timestamp(entry.get("checked_at"))
        rep_passed = _parse_receipt_timestamp(entry.get("last_passed_at"))
        rep_ref = rep_passed or rep_checked
        rep_stale = bool(rep_ref is not None and (now - rep_ref).total_seconds() > stale_seconds)
        reports_view[report_id] = {
            "outcome": rep_outcome,
            "checked_at": rep_checked,
            "last_passed_at": rep_passed,
            "stale": rep_stale,
            "reason_code": _clean_reason_code(entry.get("reason_code")),
        }

    age_ref = last_passed_at if outcome in ("passed", "skipped") and last_passed_at is not None else checked_at
    age_seconds = max(0.0, (now - age_ref).total_seconds())
    age_hours = round(age_seconds / 3600.0, 2)
    is_stale = age_seconds > stale_seconds
    any_report_failed = any(r["outcome"] == "failed" for r in reports_view.values())
    all_reports_passed = all(r["outcome"] == "passed" for r in reports_view.values())
    all_reports_covered = all(
        r["outcome"] == "passed" or (r["outcome"] == "skipped" and r["last_passed_at"] is not None)
        for r in reports_view.values()
    )
    any_report_stale = any(r["stale"] for r in reports_view.values())

    if outcome == "failed" or any_report_failed:
        overall_status = "failed"
    elif is_stale or any_report_stale:
        overall_status = "stale"
    elif outcome == "passed" and all_reports_passed:
        overall_status = "verified"
    elif outcome == "skipped":
        if last_passed_at is not None and all_reports_covered and not is_stale and not any_report_stale:
            overall_status = "verified"
        elif last_passed_at is not None:
            overall_status = "stale"
        else:
            overall_status = "missing"
    else:
        overall_status = "failed"

    return {
        "status": overall_status,
        "stale_after_hours": REPORT_RECEIPT_STALE_HOURS,
        "target": target,
        "exploration_dataset_id": dataset_id,
        "exploration_dataset_name": dataset_name,
        "checked_at": checked_at,
        "last_passed_at": last_passed_at,
        "last_failed_at": last_failed_at,
        "age_hours": age_hours,
        "stale": overall_status == "stale" or is_stale,
        "reason_code": reason_code,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "reports": reports_view,
    }


@app.get("/api/reports/status", response_model=ReportStatusResponse, dependencies=[viewer])
def get_reports_status():
    return load_report_status()



@app.get("/health/live")
def live():
    return {"status": "alive"}


def not_ready(code: str):
    return JSONResponse(status_code=503, content={"status": "not_ready", "database": code})


@app.get("/health/ready")
def ready():
    # Runs as the restricted application account, so it also proves that account can read
    # the migration ledger and both inventory tables. Responses carry only a fixed code.
    try:
        with connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT max(version) AS version FROM public.schema_migrations")
                schema_version = cursor.fetchone()["version"]
                if schema_version is None or schema_version < REQUIRED_SCHEMA_VERSION:
                    logger.warning("Database schema version %s is older than required %s", schema_version, REQUIRED_SCHEMA_VERSION)
                    return not_ready("schema_outdated")
                cursor.execute("SELECT id FROM public.items LIMIT 1")
                cursor.execute("SELECT id, actor_user_id, actor_username FROM public.stock_movements LIMIT 1")
                cursor.execute(
                    """SELECT id, username, role, password_hash, disabled, password_changed_at,
                              can_manage_accounts, email, email_verified_at, invited_by_user_id
                    FROM public.app_users LIMIT 1"""
                )
                cursor.execute("SELECT token_hash, user_id, csrf_token, last_seen_at, expires_at, user_password_changed_at FROM public.auth_sessions LIMIT 1")
                cursor.execute("SELECT username_key, failure_count, window_started_at, locked_until FROM public.auth_login_throttle LIMIT 1")
                cursor.execute("SELECT issuer, subject, user_id FROM public.app_user_oidc_identities LIMIT 1")
                cursor.execute("SELECT state_hash, binding_hash, nonce, code_verifier, expires_at FROM public.auth_oidc_states LIMIT 1")
                cursor.execute("SELECT id, token_hash, username, display_name, email, role, invited_by_user_id, expires_at, accepted_at, accepted_user_id, revoked_at FROM public.auth_account_invites LIMIT 1")
                cursor.execute("SELECT token_hash, purpose, user_id, target_email, user_password_changed_at, expires_at FROM public.auth_action_tokens LIMIT 1")
                cursor.execute("SELECT scope, throttle_key, attempt_count, window_started_at, locked_until FROM public.auth_action_throttle LIMIT 1")
                cursor.execute("SELECT id, dirty, dirty_version, last_allocated_generation, last_synced_generation, last_synced_dirty_version, last_synced_at, last_error, updated_at FROM public.org_access_sync_state LIMIT 1")
                # Reading is not enough: verify all required write/sequence privileges as the application account.
                cursor.execute(
                    """SELECT has_table_privilege(current_user, 'public.auth_sessions', 'INSERT')
                        AND has_table_privilege(current_user, 'public.auth_sessions', 'DELETE')
                        AND has_column_privilege(current_user, 'public.auth_sessions', 'last_seen_at', 'UPDATE')
                        AND has_table_privilege(current_user, 'public.auth_login_throttle', 'INSERT')
                        AND has_table_privilege(current_user, 'public.auth_login_throttle', 'DELETE')
                        AND has_column_privilege(current_user, 'public.auth_login_throttle', 'failure_count', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.auth_login_throttle', 'window_started_at', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.auth_login_throttle', 'locked_until', 'UPDATE')
                        AND has_table_privilege(current_user, 'public.app_user_oidc_identities', 'SELECT')
                        AND has_table_privilege(current_user, 'public.auth_oidc_states', 'INSERT')
                        AND has_table_privilege(current_user, 'public.auth_oidc_states', 'DELETE')
                        AND has_column_privilege(current_user, 'public.stock_movements', 'actor_user_id', 'INSERT')
                        AND has_column_privilege(current_user, 'public.stock_movements', 'actor_username', 'INSERT')
                        AND has_column_privilege(current_user, 'public.app_users', 'username', 'INSERT')
                        AND has_column_privilege(current_user, 'public.app_users', 'display_name', 'INSERT')
                        AND has_column_privilege(current_user, 'public.app_users', 'role', 'INSERT')
                        AND has_column_privilege(current_user, 'public.app_users', 'password_hash', 'INSERT')
                        AND has_column_privilege(current_user, 'public.app_users', 'email', 'INSERT')
                        AND has_column_privilege(current_user, 'public.app_users', 'email_verified_at', 'INSERT')
                        AND has_column_privilege(current_user, 'public.app_users', 'invited_by_user_id', 'INSERT')
                        AND has_column_privilege(current_user, 'public.app_users', 'role', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.app_users', 'password_hash', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.app_users', 'disabled', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.app_users', 'password_changed_at', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.app_users', 'email', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.app_users', 'email_verified_at', 'UPDATE')
                        AND has_sequence_privilege(current_user, 'public.app_users_id_seq', 'USAGE')
                        AND has_table_privilege(current_user, 'public.auth_account_invites', 'INSERT')
                        AND has_table_privilege(current_user, 'public.auth_account_invites', 'DELETE')
                        AND has_column_privilege(current_user, 'public.auth_account_invites', 'token_hash', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.auth_account_invites', 'expires_at', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.auth_account_invites', 'accepted_at', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.auth_account_invites', 'accepted_user_id', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.auth_account_invites', 'revoked_at', 'UPDATE')
                        AND has_table_privilege(current_user, 'public.auth_action_tokens', 'INSERT')
                        AND has_table_privilege(current_user, 'public.auth_action_tokens', 'DELETE')
                        AND has_table_privilege(current_user, 'public.auth_action_throttle', 'INSERT')
                        AND has_table_privilege(current_user, 'public.auth_action_throttle', 'DELETE')
                        AND has_column_privilege(current_user, 'public.auth_action_throttle', 'attempt_count', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.auth_action_throttle', 'window_started_at', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.auth_action_throttle', 'locked_until', 'UPDATE')
                        AND has_table_privilege(current_user, 'public.org_access_sync_state', 'SELECT')
                        AND has_table_privilege(current_user, 'public.org_access_sync_state', 'UPDATE')
                        AS allowed"""
                )
                if not cursor.fetchone()["allowed"]:
                    logger.warning("Database readiness check failed: the application account lacks an authentication privilege")
                    return not_ready("schema_access_denied")
        return {"status": "ready", "database": "connected", "schema_version": schema_version}
    except (psycopg.errors.UndefinedTable, psycopg.errors.UndefinedColumn):
        logger.warning("Database readiness check failed: a required table is missing; run scripts/Update-Database.ps1 -Apply")
        return not_ready("schema_missing")
    except psycopg.errors.InsufficientPrivilege:
        logger.warning("Database readiness check failed: the application account cannot read a required table")
        return not_ready("schema_access_denied")
    except psycopg.Error as error:
        logger.warning("Database readiness check failed (%s)", type(error).__name__)
        return not_ready("unavailable")
