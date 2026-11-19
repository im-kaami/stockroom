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
status, low = request("GET", "/api/items?low_stock=true&search=" + ctx.run_id.lower())
assert status == 200
assert any(row["sku"] == zero["sku"] for row in low)
assert not any(row["sku"] == payload["sku"] for row in low)
with connect() as connection:
    with connection.cursor() as cursor:
        cursor.execute("""SELECT count(*) AS total FROM stock_movements m
                          JOIN items i ON i.id = m.item_id WHERE i.sku = %s""", (zero["sku"],))
        assert cursor.fetchone()["total"] == 0
assert request("GET", "/api/items?limit=0")[0] == 422
test_support.finish(
    "verify_inventory",
    "PASS: create/list as the signed-in operator, exact cost, opening history with the session actor,",
    "      duplicate protection, invalid input, zero opening stock, low-stock filter, pagination validation, no DELETE privilege.")
