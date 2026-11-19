"""Stock movement checks against the disposable stack: validation, rollback, concurrency and the session actor."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

import psycopg
import test_support
from main import connect, MovementCreate, record_movement

ctx = test_support.begin("verify_movements", urls=["TEST_API_BASE_URL"], roles=["operator"])
operator = ctx.login("operator")
operator_user = ctx.auth_user("operator")  # the same account, for the in-process route call below


def request(method, path, body=None):
    return operator.call(method, path, body)


sku = "TEST-MOVE-" + ctx.run_id
status, item = request("POST", "/api/items", {
    "sku": sku, "name": "Movement verification item", "initial_quantity": 10,
    "minimum_stock": 5, "unit_cost": "2.50",
})
assert status == 201, (status, item)
path = f'/api/items/{item["id"]}/movements'
status, result = request("POST", path, {"change": 5, "reason": "Test delivery"})
assert status == 201 and result["item"]["quantity"] == 15
assert result["movement"]["actor"] == {"id": operator_user.id, "username": operator_user.username}, result["movement"]
status, result = request("POST", path, {"change": -5, "reason": "Test withdrawal"})
assert status == 201 and result["item"]["quantity"] == 10
for body in ({"change": 0, "reason": "Zero"}, {"change": 1, "reason": "   "},
             {"change": 1.5, "reason": "Fraction"}, {"change": True, "reason": "Boolean"}):
    assert request("POST", path, body)[0] == 422
assert request("POST", path, {"change": -11, "reason": "Too much"})[0] == 409
assert request("POST", path, {"change": 2147483647, "reason": "Overflow"})[0] == 409
assert len(request("GET", path)[1]) == 3


# Force the history INSERT to fail after UPDATE, using a real database transaction. The INSERT now carries
# the actor columns too: params = (item_id, change, reason, actor_user_id, actor_username).
class FailingCursor(psycopg.Cursor):
    def execute(self, query, params=None, **kwargs):
        if "INSERT INTO public.stock_movements" in query:
            params = (params[0], params[1], "", params[3], params[4])  # Violates the reason CHECK constraint.
        return super().execute(query, params, **kwargs)


def failing_connection():
    connection = connect()
    connection.cursor_factory = FailingCursor
    return connection


with patch("main.connect", side_effect=failing_connection):
    try:
        record_movement(item["id"], MovementCreate(change=1, reason="Rollback check"), user=operator_user)
        raise AssertionError("Expected history insert to fail")
    except psycopg.errors.CheckViolation:
        pass
with connect() as connection:
    with connection.cursor() as cursor:
        cursor.execute("SELECT quantity FROM items WHERE id = %s", (item["id"],))
        assert cursor.fetchone()["quantity"] == 10
assert len(request("GET", path)[1]) == 3

# Two concurrent attempts withdraw 7 from the same balance of 10.
barrier = Barrier(2)


def withdraw(_):
    barrier.wait(timeout=5)
    return request("POST", path, {"change": -7, "reason": "Concurrent withdrawal"})[0]


with ThreadPoolExecutor(max_workers=2) as executor:
    assert sorted(executor.map(withdraw, range(2))) == [201, 409]
status, movements = request("GET", path)
assert status == 200 and len(movements) == 4
assert sum(row["change"] for row in movements) == 3
assert all(row["actor"] == {"id": operator_user.id, "username": operator_user.username} for row in movements), movements
assert len(request("GET", path + "?limit=1&offset=1")[1]) == 1
assert request("GET", path + "?limit=0")[0] == 422
assert request("GET", "/api/items/9223372036854775807/movements")[0] == 404
assert request("POST", "/api/items/9223372036854775807/movements",
               {"change": 1, "reason": "Missing item"})[0] == 404
with connect() as connection:
    with connection.cursor() as cursor:
        cursor.execute("SELECT quantity FROM items WHERE id = %s", (item["id"],))
        assert cursor.fetchone()["quantity"] == 3
        cursor.execute("SELECT has_column_privilege(current_user, 'items', 'sku', 'UPDATE') AS allowed")
        assert cursor.fetchone()["allowed"] is False
        cursor.execute("""SELECT count(*) AS total, count(*) FILTER (WHERE actor_user_id = %s AND actor_username = %s) AS by_operator
                          FROM stock_movements WHERE item_id = %s""", (operator_user.id, operator_user.username, item["id"]))
        assert cursor.fetchone() == {"total": 4, "by_operator": 4}
test_support.finish(
    "verify_movements",
    "PASS: delivery, withdrawal, validation, rejected changes preserve history, session actor on every movement,",
    "      transaction rollback, concurrent withdrawal protection, pagination, 404, restricted UPDATE.")
