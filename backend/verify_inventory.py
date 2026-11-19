"""Create/list/validation checks against the disposable stack's API. Items use per-run unique SKUs.

Signed in as the disposable operator account (cookie session, fixed Origin, CSRF token).
"""
import test_support
from main import connect

ctx = test_support.begin("verify_inventory", urls=["TEST_API_BASE_URL"], roles=["operator"])
operator = ctx.login("operator")
operator_name, _ = ctx.credentials("operator")


def request(method, path, body=None):
    return operator.call(method, path, body)


payload = {"sku": "TEST-INV-" + ctx.run_id, "name": "Inventory verification item", "initial_quantity": 10,
           "minimum_stock": 5, "unit_cost": "25.00"}
status, created = request("POST", "/api/items", payload)
assert status == 201, (status, created)
status, found = request("GET", "/api/items?search=" + payload["sku"].lower())
assert status == 200 and [row["id"] for row in found] == [created["id"]], found
item = found[0]
assert item["quantity"] == 10 and item["unit_cost"] == "25.00" and item["cost_currency"] == "USD"
with connect() as connection:
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_user AS who")
        assert cursor.fetchone()["who"] == "inventory_app"
        cursor.execute("SELECT change, reason, actor_username FROM stock_movements WHERE item_id = %s", (item["id"],))
        assert cursor.fetchall() == [{"change": 10, "reason": "Opening stock", "actor_username": operator_name}]
        cursor.execute("SELECT has_table_privilege(current_user, 'items', 'DELETE') AS allowed")
        assert cursor.fetchone()["allowed"] is False
assert request("POST", "/api/items", payload)[0] == 409
for patch in ({"initial_quantity": -1}, {"initial_quantity": 1.5},
              {"name": "   "}, {"unit_cost": "1.001"}, {"quantity": 12}):
    assert request("POST", "/api/items", {**payload, **patch})[0] == 422, patch
zero = {**payload, "sku": "TEST-ZERO-" + ctx.run_id, "name": "Inventory verification empty item", "initial_quantity": 0}
assert request("POST", "/api/items", zero)[0] == 201

# Stock statuses are separate: out is quantity 0, low is 0 < quantity <= minimum, as in analytics.item_stock
# (archived beats out beats low beats in). Boundary items, all with this run's SKU marker.
def stock_item(tag, quantity, minimum):
    body = {**payload, "sku": f"TEST-{tag}-{ctx.run_id}", "name": f"Inventory verification {tag.lower()}",
            "initial_quantity": quantity, "minimum_stock": minimum}
    status, row = request("POST", "/api/items", body)
    assert status == 201, (tag, status, row)
    return row


def listing(flags):
    status, rows = request("GET", "/api/items?" + flags + "&search=" + ctx.run_id.lower())
    assert status == 200, (flags, status)
    return {row["sku"] for row in rows}


def status_of(row):
    if row["archived"]:
        return "archived"
    if row["quantity"] == 0:
        return "out"
    return "low" if row["quantity"] <= row["minimum_stock"] else "in"


boundary = {tag: stock_item(tag, quantity, minimum) for tag, quantity, minimum in (
    ("OUT-MIN5", 0, 5), ("OUT-MIN0", 0, 0), ("LOW-MIN1", 1, 5), ("LOW-EQ", 5, 5), ("LOW-EQ1", 1, 1),
    ("IN-ABOVE", 6, 5), ("IN-MIN0", 1, 0))}
archived = stock_item("ARCH", 0, 5)
status, row = request("POST", f"/api/items/{archived['id']}/archive")
assert status == 200 and row["archived"] is True, (status, row)

low = listing("low_stock=true")
out = listing("out_of_stock=true")
status, active = request("GET", "/api/items?search=" + ctx.run_id.lower())
assert status == 200
expected = {name: {row["sku"] for row in active if status_of(row) == name} for name in ("low", "out", "in")}
assert expected["out"] >= {zero["sku"]} and archived["sku"] not in {sku for names in expected.values() for sku in names}
assert low == {boundary[tag]["sku"] for tag in ("LOW-MIN1", "LOW-EQ", "LOW-EQ1")}, low
assert out == {boundary[tag]["sku"] for tag in ("OUT-MIN5", "OUT-MIN0")} | {zero["sku"]}, out
assert low == expected["low"] and out == expected["out"], (low, out, expected)
assert not low & out, "low and out of stock must not overlap"
assert zero["sku"] not in low and boundary["OUT-MIN5"]["sku"] not in low and boundary["OUT-MIN0"]["sku"] not in low
assert boundary["LOW-EQ"]["sku"] in low, "quantity equal to the minimum is low"
assert boundary["IN-ABOVE"]["sku"] not in low and boundary["IN-MIN0"]["sku"] not in low and payload["sku"] not in low
# Archived items stay out of the active views; the archived view keeps its existing behaviour.
assert archived["sku"] not in low and archived["sku"] not in out
assert archived["sku"] in listing("archived=true")
assert archived["sku"] not in listing("archived=true&low_stock=true")
assert archived["sku"] in listing("archived=true&out_of_stock=true")
assert not listing("archived=true&low_stock=true") & listing("archived=true&out_of_stock=true")
with connect() as connection:
    with connection.cursor() as cursor:
        cursor.execute("""SELECT count(*) AS total FROM stock_movements m
                          JOIN items i ON i.id = m.item_id WHERE i.sku = %s""", (zero["sku"],))
        assert cursor.fetchone()["total"] == 0
assert request("GET", "/api/items?limit=0")[0] == 422
test_support.finish(
    "verify_inventory",
    "PASS: create/list as the signed-in operator, exact cost, opening history with the session actor,",
    "      duplicate protection, invalid input, zero opening stock, separate low/out stock filters at the 0, =minimum and >minimum boundaries (archived too), pagination validation, no DELETE privilege.")
