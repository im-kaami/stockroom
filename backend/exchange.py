"""Fixed-provider reference rates; failures never prevent inventory writes."""
import json
import logging
import time
import threading
from datetime import date
from decimal import Decimal
from urllib.request import urlopen

URL = "https://api.frankfurter.dev/v1/latest?base=USD&symbols=EUR,HUF"
_lock = threading.Lock()
_cached = None
_next_attempt = 0
_failed = False

def get_rates():
    global _cached, _next_attempt, _failed
    with _lock:
        now = time.monotonic()
        if now >= _next_attempt:
            try:
                with urlopen(URL, timeout=3) as response:
                    data = json.loads(response.read(16384))
                rate_date = date.fromisoformat(data["date"])
                if rate_date > date.today() or data["base"] != "USD":
                    raise ValueError("Invalid reference date or currency")
                rates = {code: Decimal(str(data["rates"][code])) for code in ("EUR", "HUF")}
                if any(not value.is_finite() or value <= 0 for value in rates.values()):
                    raise ValueError("Invalid reference rate")
                _cached = {"base": "USD", "date": str(rate_date), "rates": {k: str(v) for k, v in rates.items()}, "source": "Frankfurter / ECB"}
                _failed = False
                _next_attempt = now + 3600
            except Exception as exc:
                logging.getLogger("uvicorn.error").warning("Exchange rates unavailable (%s)", type(exc).__name__)
                _failed = True
                _next_attempt = now + 60
                return {**_cached, "stale": True} if _cached else None
        return {**_cached, "stale": _failed or (date.today() - date.fromisoformat(_cached["date"])).days > 4} if _cached else None
