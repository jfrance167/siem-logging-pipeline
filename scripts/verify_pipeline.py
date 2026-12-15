#!/usr/bin/env python3
"""Verify Loki readiness, ingestion, and brute-force detection evidence."""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
import urllib.parse
import urllib.request
import uuid


def request_json(url: str) -> dict[str, object]:
    with urllib.request.urlopen(url, timeout=5) as response:  # nosec B310: lab URL is operator-supplied
        return json.load(response)


def query_loki(base_url: str, query: str) -> list[dict[str, object]]:
    url = f"{base_url.rstrip('/')}/loki/api/v1/query?{urllib.parse.urlencode({'query': query})}"
    document = request_json(url)
    if not isinstance(document, dict) or document.get("status") != "success":
        raise RuntimeError("Loki query did not succeed")
    data = document.get("data")
    if (not isinstance(data, dict) or data.get("resultType") != "vector"
            or not isinstance(data.get("result"), list)):
        raise ValueError("Loki returned an invalid result")
    return data["result"]


def scalar_count(results: list[dict[str, object]]) -> int:
    total = 0
    for item in results:
        value = item.get("value") if isinstance(item, dict) else None
        if not isinstance(value, list) or len(value) != 2 or not isinstance(value[1], str):
            raise ValueError("invalid count sample")
        timestamp = value[0]
        if type(timestamp) not in (int, float) or (isinstance(timestamp, float) and not math.isfinite(timestamp)):
            raise ValueError("invalid sample timestamp")
        count = float(value[1])
        if not count.is_integer() or count < 0:
            raise ValueError("invalid event count")
        total += int(count)
    return total


def verify(base_url: str, attempts: int, delay: float, *, run_id: str | None = None) -> tuple[int, int]:
    if attempts < 1 or not math.isfinite(delay) or delay < 0:
        raise ValueError("attempts must be positive and delay finite and nonnegative")
    # Parse only the requested field at query time. No new stream labels.
    scope = '' if run_id is None else f' | json run_id="run_id" | run_id="{uuid.UUID(run_id)}"'
    total_query = 'sum(count_over_time({job="authentication-lab"}' + scope + '[15m]))'
    brute_query = ('sum(count_over_time({job="authentication-lab",scenario="brute_force",'
                   'outcome="failure"}' + scope + '[5m]))')
    for attempt in range(attempts):
        try:
            total = scalar_count(query_loki(base_url, total_query))
            brute_force = scalar_count(query_loki(base_url, brute_query))
            if total >= brute_force >= 5:
                return total, brute_force
            detail = f"observed {total} total and {brute_force} matching failures"
        except (OSError, KeyError, TypeError, ValueError, RuntimeError) as error:
            detail = type(error).__name__
        if attempt + 1 < attempts:
            time.sleep(delay)
    raise RuntimeError(f"pipeline verification failed after {attempts} attempts; {detail}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--loki-url", default="http://localhost:3100")
    parser.add_argument("--attempts", type=int, default=20)
    parser.add_argument("--delay", type=float, default=2.0)
    parser.add_argument("--run-id", type=str, help="only count records from this generated UUID")
    args = parser.parse_args()
    try:
        total, brute_force = verify(args.loki_url, args.attempts, args.delay, run_id=args.run_id)
    except ValueError as error:
        parser.error(str(error))
    except RuntimeError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    print(f"PASS: Loki contains {total} recent events; {brute_force} match the brute-force condition.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

