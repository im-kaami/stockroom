"""Run inside the backend container; retains two clearly named demonstration items."""
import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from main import connect


def request(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = Request("http://127.0.0.1:8000" + path, data=data, method=method,
                  headers={"Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=10) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        return error.code, json.load(error)


payload = {"sku": "DEMO-KB-001", "name": "Demo keyboard", "initial_quantity": 10,
           "minimum_stock": 5, "unit_cost": "25.00"}
status, item = request("POST", "/api/items", payload)
assert status in (201, 409), (status, item)
status, items = request("GET", "/api/items?limit=500")
assert status == 200
item = next(row for row in items if row["sku"] == payload["sku"])
assert item["quantity"] == 10 and item["unit_cost"] == "25.00"
with connect() as connection:
    with connection.cursor() as cursor:
        cursor.execute("SELECT change, reason FROM stock_movements WHERE item_id = %s", (item["id"],))
        assert cursor.fetchall() == [{"change": 10, "reason": "Opening stock"}]
        cursor.execute("SELECT has_table_privilege(current_user, 'items', 'DELETE') AS allowed")
        assert cursor.fetchone()["allowed"] is False
assert request("POST", "/api/items", payload)[0] == 409
for patch in ({"initial_quantity": -1}, {"initial_quantity": 1.5},
              {"name": "   "}, {"unit_cost": "1.001"}, {"quantity": 12}):
    assert request("POST", "/api/items", {**payload, **patch})[0] == 422, patch
zero = {**payload, "sku": "DEMO-ZERO-001", "name": "Demo empty item", "initial_quantity": 0}
assert request("POST", "/api/items", zero)[0] in (201, 409)
status, low = request("GET", "/api/items?low_stock=true")
assert status == 200
assert any(row["sku"] == zero["sku"] for row in low)
assert not any(row["sku"] == payload["sku"] for row in low)
with connect() as connection:
    with connection.cursor() as cursor:
        cursor.execute("""SELECT count(*) AS total FROM stock_movements m
                          JOIN items i ON i.id = m.item_id WHERE i.sku = %s""", (zero["sku"],))
        assert cursor.fetchone()["total"] == 0
assert request("GET", "/api/items?limit=0")[0] == 422
print("PASS: create/list, exact cost, opening history, duplicate protection, invalid input,")
print("      zero opening stock, low-stock filter, pagination validation, no DELETE privilege.")
