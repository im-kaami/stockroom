"""Edit/archive/restore checks through the frontend proxy of the disposable stack (signed in as the operator)."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import test_support

ctx = test_support.begin("verify_item_lifecycle", urls=["TEST_PROXY_BASE_URL"], roles=["operator"])
operator = ctx.login("operator", ctx.proxy)  # the session cookie travels through the nginx proxy


def request(method, path, body=None):
    return operator.call(method, "/api" + path, body)


sku = "TEST-LIFE-" + ctx.run_id
payload = {"sku": sku, "name": "Lifecycle test item", "initial_quantity": 2,
           "minimum_stock": 1, "unit_cost": "2.50"}
status, item = request("POST", "/items", payload)
assert status == 201, (status, item)
path = f'/items/{item["id"]}'
status, edited = request("PATCH", path, {"name": "Edited lifecycle item", "unit_cost": "3.75", "minimum_stock": 2})
assert status == 200 and edited["quantity"] == 2 and edited["unit_cost"] == "3.75"
assert edited["name"] == "Edited lifecycle item" and edited["minimum_stock"] == 2
assert len(request("GET", path + "/movements")[1]) == 1
for changes in ({}, {"name": None}, {"minimum_stock": None}, {"unit_cost": None},
                {"name": " "}, {"minimum_stock": -1}, {"unit_cost": "1.001"},
                {"quantity": 10}, {"archived": True}, {"sku": "DIFFERENT"}):
    assert request("PATCH", path, changes)[0] == 422, changes
assert request("POST", path + "/archive", {})[0] == 409
assert request("GET", path)[1]["archived"] is False
assert request("POST", path + "/movements", {"change": -2, "reason": "Empty test item"})[0] == 201
assert request("POST", path + "/archive", {})[1]["archived"] is True
assert request("POST", path + "/archive", {})[0] == 200  # Safe repeated archive.
assert request("PATCH", path, {"name": "Blocked"})[0] == 409
assert request("POST", path + "/movements", {"change": 1, "reason": "Blocked"})[0] == 409
assert request("POST", "/items", payload)[0] == 409  # SKU remains reserved.
assert len(request("GET", path + "/movements")[1]) == 2
assert not any(row["id"] == item["id"] for row in request("GET", "/items?limit=500&search=" + sku)[1])
assert any(row["id"] == item["id"] for row in request("GET", "/items?archived=true&limit=500&search=" + sku)[1])
assert request("POST", path + "/restore", {})[1]["archived"] is False
assert request("POST", path + "/restore", {})[0] == 200
assert request("PATCH", path, {"minimum_stock": 0})[0] == 200

# An archive and a delivery racing on zero stock must not yield archived stock.
barrier = Barrier(2)


def race(action):
    barrier.wait(timeout=5)
    body = {} if action == "archive" else {"change": 1, "reason": "Concurrent delivery"}
    return request("POST", path + "/" + action, body)[0]


with ThreadPoolExecutor(max_workers=2) as executor:
    assert sorted(executor.map(race, ["archive", "movements"])) in ([200, 409], [201, 409])
state = request("GET", path)[1]
assert (state["archived"] and state["quantity"] == 0) or (not state["archived"] and state["quantity"] == 1)
history = request("GET", path + "/movements")[1]
assert sum(row["change"] for row in history) == state["quantity"]
assert all(row["actor"] and row["actor"]["username"] == operator.user["username"] for row in history), "every movement names the session user"
if not state["archived"]:
    assert request("POST", path + "/movements", {"change": -1, "reason": "Finish lifecycle check"})[0] == 201
    assert request("POST", path + "/archive", {})[0] == 200
for suffix, method, body in (("", "GET", None), ("", "PATCH", {"name": "Missing"}),
                              ("/archive", "POST", {}), ("/restore", "POST", {})):
    assert request(method, "/items/9223372036854775807" + suffix, body)[0] == 404
old_cookies = dict(operator.cookies)
assert operator.sign_out().status == 204
assert operator.call("GET", "/api/items?limit=1", cookies=old_cookies)[0] == 401, "the signed-out session must be dead"
test_support.finish(
    "verify_item_lifecycle",
    "PASS: partial editing, input validation, immutable SKU/quantity, zero-stock archiving, history preservation,",
    "      archive filtering, restore, concurrent archive/delivery, 404, all through the proxy with a cookie session.")
