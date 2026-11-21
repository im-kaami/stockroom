"""Saved stock reports against the disposable stack: GET /api/reports/saved/{report_id}.

The API answers are compared with an independent oracle: every item and movement row is read and the
three reports are recomputed here in plain Python (Decimal money, UTC dates, SKU tie-break by bytes).
Fixtures sit exactly on the window edges (00:00:00Z and 23:59:59Z, the day before and after) so an
off-by-one window or a wrong status rule cannot pass. Also checks sign-in rules, unknown ids, and that the
report code really runs in a READ ONLY transaction. Writes only TEST-SR-* rows, with explicit timestamps.
"""
from datetime import date, datetime, timedelta, timezone
from decimal import ROUND_HALF_UP, Decimal
from unittest.mock import patch

import main
import psycopg
import test_support
from main import connect

ctx = test_support.begin("verify_saved_reports", urls=["TEST_API_BASE_URL"], roles=["operator", "viewer"])
viewer = ctx.login("viewer")
operator = ctx.login("operator")
UTC = timezone.utc
NO_LABEL = "no currency label"
PREFIX = "TEST-SR-" + ctx.run_id + "-"
IDS = ("low_stock_value_now", "weekly_movements_prev_utc_week", "control_most_withdrawn_yesterday")


def report(client, report_id):
    status, body = client.call("GET", "/api/reports/saved/" + report_id)
    assert status == 200, (report_id, status, body)
    assert body["report_id"] == report_id and body["title"], body
    return body


def db_today():
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT (current_timestamp AT TIME ZONE 'UTC')::date AS today")
            return cursor.fetchone()["today"]


def at(day, hour=0, minute=0, second=0):
    return datetime(day.year, day.month, day.day, hour, minute, second, tzinfo=UTC)


# ---- independent oracle -------------------------------------------------------------------------------
def oracle(today):
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT id, sku, name, quantity, minimum_stock, unit_cost, cost_currency, archived FROM public.items")
            items = {row["id"]: row for row in cursor.fetchall()}
            cursor.execute("SELECT item_id, change, created_at FROM public.stock_movements")
            moves = cursor.fetchall()
    groups = {}
    for item in items.values():
        if item["archived"] or item["quantity"] == 0 or item["quantity"] > item["minimum_stock"]:
            continue
        value = (Decimal(item["quantity"]) * item["unit_cost"]).quantize(Decimal("0.01"), ROUND_HALF_UP)
        total, count = groups.get(item["cost_currency"], (Decimal("0.00"), 0))
        groups[item["cost_currency"]] = (total + value, count + 1)
    low = sorted(((key or NO_LABEL, key is not None, str(total), count) for key, (total, count) in groups.items()),
                 key=lambda row: row[0].encode())
    monday = today - timedelta(days=today.isoweekday() - 1)
    start, end = monday - timedelta(days=7), monday - timedelta(days=1)
    week = [m for m in moves if start <= m["created_at"].astimezone(UTC).date() <= end]
    received = sum(m["change"] for m in week if m["change"] > 0)
    withdrawn = -sum(m["change"] for m in week if m["change"] < 0)
    yesterday = today - timedelta(days=1)
    per_item = {}
    for m in moves:
        if m["change"] < 0 and m["created_at"].astimezone(UTC).date() == yesterday:
            per_item[m["item_id"]] = per_item.get(m["item_id"], 0) - m["change"]
    ranked = sorted(((-units, items[item_id]["sku"].encode(), items[item_id]) for item_id, units in per_item.items()))
    top = None
    if ranked:
        units, _, item = ranked[0]
        top = {"sku": item["sku"], "name": item["name"], "units_withdrawn": -units}
    return {"low": low, "week": (start, end, received, withdrawn, received - withdrawn), "yesterday": (yesterday, top)}


def check_against_oracle():
    """Compare all three API answers with the oracle; retries once if the UTC date rolled over meanwhile."""
    for _ in range(2):
        before = db_today()
        low, week, top = (report(viewer, report_id) for report_id in IDS)
        expected = oracle(before)
        if db_today() == before and low["utc_date"] == before.isoformat():
            break
    else:
        raise AssertionError("the UTC date kept changing during the comparison")
    got_low = [(r["currency"], r["labelled"], r["value"], r["item_count"]) for r in low["rows"]]
    assert got_low == expected["low"], (got_low, expected["low"])
    assert all(isinstance(r["value"], str) for r in low["rows"]), "money must be an exact decimal string"
    assert "period" not in low
    start, end, received, withdrawn, net = expected["week"]
    assert week["period"] == {"start_date": start.isoformat(), "end_date": end.isoformat()}, week["period"]
    assert week["totals"] == {"units_received": received, "units_withdrawn": withdrawn, "net_change": net}, (week["totals"], expected["week"])
    day, wanted = expected["yesterday"]
    assert top["period"] == {"start_date": day.isoformat(), "end_date": day.isoformat()}, top["period"]
    assert top.get("top_withdrawal") == wanted, (top, wanted)
    assert top["has_withdrawals"] is (wanted is not None)
    for body in (low, week, top):
        assert body["generated_at"].endswith("Z") and body["utc_date"] == before.isoformat(), body
    return low, week, top


# ---- access rules -------------------------------------------------------------------------------------
anonymous = ctx.anonymous()
for report_id in IDS:
    status, body = anonymous.call("GET", "/api/reports/saved/" + report_id)
    assert status == 401, (report_id, status)
    assert not any(key in (body or {}) for key in ("rows", "totals", "top_withdrawal")), "anonymous callers get no figures"
for client in (viewer, operator):
    for report_id in IDS:
        assert report(client, report_id)["report_id"] == report_id
for bad in ("nope", "LOW_STOCK_VALUE_NOW", "daily_history_endpoint", "low_stock_value_now%20", "..%2Fstatus", "x'%3B%20DROP%20TABLE%20items--"):
    response = viewer.request("GET", "/api/reports/saved/" + bad)
    assert response.status in (404, 422), (bad, response.status)
    assert "SELECT" not in response.text and "public." not in response.text and "psycopg" not in response.text, response.text
status, body = viewer.call("GET", "/api/reports/saved/nope")
assert status == 404 and body == {"detail": "Report not found"}, (status, body)
for method in ("POST", "PUT", "DELETE", "PATCH"):
    status, _ = viewer.call(method, "/api/reports/saved/low_stock_value_now", {})
    assert status in (403, 405), (method, status)
response = viewer.request("GET", "/api/reports/saved/low_stock_value_now")
assert response.headers.get("Cache-Control") == "no-store", response.headers.get("Cache-Control")
assert viewer.call("GET", "/api/reports/saved/low_stock_value_now?sql=SELECT%201")[0] == 200, "unknown query parameters are ignored, never executed"

# ---- fixtures on the window edges ----------------------------------------------------------------------
today = db_today()
yesterday = today - timedelta(days=1)
monday = today - timedelta(days=today.isoweekday() - 1)
week_start, week_end = monday - timedelta(days=7), monday - timedelta(days=1)
before_low, before_week, before_top = check_against_oracle()


def insert_item(connection, tag, quantity, minimum, cost, currency="USD", archived=False):
    with connection.cursor() as cursor:
        cursor.execute(
            """INSERT INTO public.items (sku, name, quantity, minimum_stock, unit_cost, cost_currency, archived)
            VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (PREFIX + tag, "Saved report fixture " + tag, quantity, minimum, Decimal(cost), currency, archived))
        return cursor.fetchone()["id"]


movements = []  # (item id, change, timestamp): the fixture movements, for the expected week delta


def move(connection, item_id, change, when, reason="Saved report fixture"):
    with connection.cursor() as cursor:
        cursor.execute("""INSERT INTO public.stock_movements
            (item_id, change, reason, created_at, actor_user_id, actor_username)
            VALUES (%s, %s, %s, %s, %s, %s)""",
            (item_id, change, reason, when, operator.user["id"], operator.user["username"]))
    movements.append((item_id, change, when))


with connect() as connection:
    insert_item(connection, "LOWA", 2, 5, "10.50")                    # low: 21.00 USD
    insert_item(connection, "LOWB", 3, 3, "0.05")                     # low at the boundary quantity == minimum: 0.15 USD
    insert_item(connection, "LOWN", 4, 10, "2.25", currency=None)     # low, no currency label: 9.00
    insert_item(connection, "ARCL", 1, 5, "99.99", archived=True)     # archived: never low
    insert_item(connection, "OUT0", 0, 5, "50.00")                    # out of stock: not low
    insert_item(connection, "FINE", 6, 5, "7.00")                     # one above minimum: not low
    ya, yb, yc = (insert_item(connection, tag, 10, 0, "1.00", archived=(tag == "YC")) for tag in ("YA", "YB", "YC"))
    wk1, wk2 = (insert_item(connection, tag, 10, 0, "1.00") for tag in ("WK1", "WK2"))
    # Yesterday: YA 3 + 2 across two movements on the very first and last second of the UTC day = 5;
    # YB 4 plus a receipt of 100 (receipts never count); YC archived 5 ties YA, SKU order decides.
    move(connection, ya, -3, at(yesterday, 0, 0, 0))
    move(connection, ya, -2, at(yesterday, 23, 59, 59))
    move(connection, yb, -4, at(yesterday, 12))
    move(connection, yb, 100, at(yesterday, 12))
    move(connection, yc, -5, at(yesterday, 6))
    # Decoys one second outside yesterday: they must change neither yesterday's answer nor go missing from the week.
    move(connection, yb, -50, at(yesterday - timedelta(days=1), 23, 59, 59))
    move(connection, yb, -50, at(today, 0, 0, 0))
    # Last week: both edge instants inside, one second outside on each side.
    move(connection, wk1, 10, at(week_start, 0, 0, 0))
    move(connection, wk1, -4, at(week_end, 23, 59, 59))
    move(connection, wk2, 7, at(week_start + timedelta(days=2), 12))
    move(connection, wk2, 1000, at(week_start - timedelta(days=1), 23, 59, 59))
    move(connection, wk2, -1000, at(monday, 0, 0, 0))


def in_week(when):
    return week_start <= when.astimezone(UTC).date() <= week_end


expected_received = sum(change for _, change, when in movements if in_week(when) and change > 0)
expected_withdrawn = -sum(change for _, change, when in movements if in_week(when) and change < 0)
low, week, top = check_against_oracle()

before = {row["currency"]: row for row in before_low["rows"]}
after = {row["currency"]: row for row in low["rows"]}


def delta(label):
    old = before.get(label, {"value": "0.00", "item_count": 0})
    new = after[label]
    return Decimal(new["value"]) - Decimal(old["value"]), new["item_count"] - old["item_count"]
assert delta("USD") == (Decimal("21.15"), 2), delta("USD")
assert delta(NO_LABEL) == (Decimal("9.00"), 1), delta(NO_LABEL)
assert after[NO_LABEL]["labelled"] is False and after["USD"]["labelled"] is True
assert [r["currency"] for r in low["rows"]] == sorted((r["currency"] for r in low["rows"]), key=str.encode), "labels are ordered by bytes"

assert week["totals"]["units_received"] - before_week["totals"]["units_received"] == expected_received, week
assert week["totals"]["units_withdrawn"] - before_week["totals"]["units_withdrawn"] == expected_withdrawn, week
assert week["totals"]["net_change"] == week["totals"]["units_received"] - week["totals"]["units_withdrawn"]

foreign_yesterday = False
with connect() as connection:
    with connection.cursor() as cursor:
        cursor.execute("""SELECT count(*) AS n FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id
                          WHERE m.change < 0 AND m.created_at >= %s AND m.created_at < %s AND i.sku NOT LIKE %s""",
                       (at(yesterday), at(today), PREFIX + "%"))
        foreign_yesterday = cursor.fetchone()["n"] > 0
if not foreign_yesterday:
    assert top["top_withdrawal"] == {"sku": PREFIX + "YA", "name": "Saved report fixture YA", "units_withdrawn": 5}, top
    # Archived history counts: one more unit for the archived YC makes it the top item.
    with connect() as connection:
        move(connection, yc, -1, at(yesterday, 7))
    top = report(viewer, "control_most_withdrawn_yesterday")
    assert top["top_withdrawal"] == {"sku": PREFIX + "YC", "name": "Saved report fixture YC", "units_withdrawn": 6}, top
    check_against_oracle()

# Backdated fixtures exercise the query windows independently of current quantity. Bring their
# movement ledgers into balance in today's UTC window, outside both historical report windows.
with connect() as connection:
    with connection.cursor() as cursor:
        cursor.execute("""SELECT i.id, i.quantity - coalesce(sum(m.change), 0) AS delta
            FROM public.items i LEFT JOIN public.stock_movements m ON m.item_id = i.id
            WHERE i.sku LIKE %s GROUP BY i.id
            HAVING i.quantity <> coalesce(sum(m.change), 0)""", (PREFIX + "%",))
        balances = cursor.fetchall()
    for row in balances:
        move(connection, row["id"], row["delta"], at(today), "Balance saved report fixture")

# ---- the report code really runs read only ------------------------------------------------------------------
write_attempt = ("INSERT INTO public.items (sku, name, unit_cost) SELECT '" + PREFIX + "RO', 'x', 0 WHERE %s::timestamptz < %s::timestamptz")
with patch.object(main, "SAVED_REPORT_WEEK_SQL", write_attempt):
    try:
        main.load_saved_report("weekly_movements_prev_utc_week")
    except psycopg.errors.ReadOnlySqlTransaction:
        pass
    else:
        raise AssertionError("the saved-report transaction accepted a write")
with connect() as connection:
    with connection.cursor() as cursor:
        cursor.execute("SELECT count(*) AS n FROM public.items WHERE sku = %s", (PREFIX + "RO",))
        assert cursor.fetchone()["n"] == 0, "the attempted write left a row behind"

# ---- sign-out ends access -----------------------------------------------------------------------------------
stale = dict(viewer.cookies)
assert viewer.sign_out().status == 204
status, _ = viewer.call("GET", "/api/reports/saved/low_stock_value_now", cookies=stale)
assert status == 401, status
status, _ = ctx.anonymous().call("GET", "/api/reports/saved/low_stock_value_now", cookies=stale)
assert status == 401, status

test_support.finish("verify_saved_reports",
                    f"low-stock groups: {len(low['rows'])}; last week {week_start}..{week_end}; yesterday {yesterday}; fixtures {PREFIX}*")
