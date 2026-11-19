import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime
from decimal import Decimal

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from analytics import build_router as build_analytics_router
from auth import AuthService, AuthUser
from exchange import get_rates
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

logger = logging.getLogger("uvicorn.error")

# Lowest database/migrations version this code needs; see scripts/Update-Database.ps1.
# 4 = inventory baseline (1), authentication and movement actors (2), analytics views (3),
# session password revision (4: auth_sessions.user_password_changed_at, which sign-in writes and lookup compares).
REQUIRED_SCHEMA_VERSION = 4


def connect():
    return psycopg.connect(
        host=os.environ["DB_HOST"], port=5432,
        dbname=os.environ["DB_NAME"], user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"], connect_timeout=3,
        options="-c statement_timeout=3000", row_factory=dict_row,
    )


auth_service = AuthService(connect)
# Role gates. Every inventory GET needs a signed-in viewer (or operator); every write needs an operator.
viewer = Depends(auth_service.require_viewer)
operator = Depends(auth_service.require_operator)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Refuse to start on bad auth settings (cookie/origin mix, timeouts) instead of failing per request.
    auth_service.start()
    yield


# The interactive docs and OpenAPI schema are anonymous pages, so they are switched off.
app = FastAPI(title="Inventory learning API", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(auth_service.router)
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
        return created
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="An item with this SKU already exists") from None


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
            return cursor.fetchall()


@app.get("/api/items/{item_id}", response_model=Item, dependencies=[viewer])
def get_item(item_id: int):
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM public.items WHERE id = %s", (item_id,))
            item = cursor.fetchone()
            if item is None:
                raise HTTPException(status_code=404, detail="Item not found")
            return item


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
    return updated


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
    return updated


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
    return {"item": updated, "movement": movement_view(recorded)}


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
                cursor.execute("SELECT id, username, role, password_hash, disabled, password_changed_at FROM public.app_users LIMIT 1")
                cursor.execute("SELECT token_hash, user_id, csrf_token, last_seen_at, expires_at FROM public.auth_sessions LIMIT 1")
                cursor.execute("SELECT username_key, failure_count, window_started_at, locked_until FROM public.auth_login_throttle LIMIT 1")
                # Reading is not enough: sign-in writes sessions and throttle rows, and every movement
                # insert names the actor columns. Check those privileges as the application account.
                cursor.execute(
                    """SELECT has_table_privilege(current_user, 'public.auth_sessions', 'INSERT')
                        AND has_table_privilege(current_user, 'public.auth_sessions', 'DELETE')
                        AND has_column_privilege(current_user, 'public.auth_sessions', 'last_seen_at', 'UPDATE')
                        AND has_table_privilege(current_user, 'public.auth_login_throttle', 'INSERT')
                        AND has_table_privilege(current_user, 'public.auth_login_throttle', 'DELETE')
                        AND has_column_privilege(current_user, 'public.auth_login_throttle', 'failure_count', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.auth_login_throttle', 'window_started_at', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.auth_login_throttle', 'locked_until', 'UPDATE')
                        AND has_column_privilege(current_user, 'public.stock_movements', 'actor_user_id', 'INSERT')
                        AND has_column_privilege(current_user, 'public.stock_movements', 'actor_username', 'INSERT')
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
