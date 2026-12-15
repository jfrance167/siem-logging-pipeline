#!/usr/bin/env python3
"""Generate deterministic, synthetic authentication telemetry for the SIEM lab."""

from __future__ import annotations

import argparse
import json
import random
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

DOCUMENTATION_IPS = ("192.0.2.10", "198.51.100.24", "203.0.113.77")
USERS = ("analyst", "developer", "helpdesk", "service-backup")


def _event(base: datetime, index: int, *, username: str, source_ip: str,
           outcome: str, scenario: str, seed: int) -> dict[str, object]:
    timestamp = base + timedelta(seconds=index * 20)
    severity = "low" if outcome == "success" else "medium"
    return {
        "timestamp": timestamp.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "event_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"siem-lab:{seed}:{scenario}:{index}")),
        "event_type": "authentication",
        "host": "auth-lab-01",
        "service": "sshd",
        "username": username,
        "source_ip": source_ip,
        "source_port": 41000 + index,
        "destination_port": 22,
        "outcome": outcome,
        "severity": severity,
        "scenario": scenario,
        "message": f"Authentication {outcome} for {username} from {source_ip}",
    }


def generate_events(
    mode: str, count: int, seed: int, base: datetime, *, legacy_count: bool = False
) -> list[dict[str, object]]:
    if base.tzinfo is None:
        raise ValueError("base timestamp must include a timezone")
    rng = random.Random(seed)
    events: list[dict[str, object]] = []

    if mode in {"normal", "mixed"}:
        normal_count = count if mode == "normal" else max(5, count // 2)
        if mode == "mixed" and not legacy_count:
            # Reserve at least seven failures and five successes.
            normal_count = max(5, count - max(7, count // 2))
        for index in range(normal_count):
            events.append(_event(
                base, len(events), username=rng.choice(USERS),
                source_ip=rng.choice(DOCUMENTATION_IPS), outcome="success",
                scenario="normal", seed=seed,
            ))

    if mode in {"brute-force", "mixed"}:
        attack_count = max(7, count if mode == "brute-force" else count // 2)
        for _ in range(attack_count):
            events.append(_event(
                base, len(events), username="admin", source_ip="203.0.113.200",
                outcome="failure", scenario="brute_force", seed=seed,
            ))

    if mode == "password-spray":
        for index in range(max(6, count)):
            events.append(_event(
                base, len(events), username=f"employee-{index + 1:02d}",
                source_ip="198.51.100.200", outcome="failure",
                scenario="password_spray", seed=seed,
            ))

    return events


def parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise argparse.ArgumentTypeError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("normal", "brute-force", "password-spray", "mixed"), default="mixed")
    parser.add_argument("--count", type=int, default=12)
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--base-time", type=parse_timestamp)
    parser.add_argument("--output", type=Path, default=Path("/data/security-events.jsonl"))
    parser.add_argument("--append", action="store_true")
    parser.add_argument("--legacy-count", action="store_true", help="use the original mixed split")
    parser.add_argument("--run-id", type=uuid.UUID, help="fresh UUID to verify this generation only")
    return parser


def write_events(events: list[dict[str, object]], output: Path, append: bool) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)

    if append:
        with output.open("a", encoding="utf-8", newline="\n") as stream:
            for event in events:
                stream.write(json.dumps(event, separators=(",", ":"), sort_keys=True) + "\n")
        return

    # Replace the file atomically so Alloy observes a new file identity instead
    # of retaining an end-of-file offset when the lab scenario is rerun.
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            newline="\n",
            dir=output.parent,
            prefix=f".{output.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            for event in events:
                stream.write(json.dumps(event, separators=(",", ":"), sort_keys=True) + "\n")
        temporary_path.replace(output)
    except BaseException:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not 1 <= args.count <= 10_000:
        raise SystemExit("--count must be between 1 and 10000")
    now = datetime.now(timezone.utc)
    events = generate_events(args.mode, args.count, args.seed, args.base_time or now,
                             legacy_count=args.legacy_count)
    if args.base_time is None:
        # Fit even large batches in four minutes. Explicit replay times stay unchanged.
        step_ms = min(20_000, 240_000 // max(1, len(events) - 1))
        for back, event in enumerate(reversed(events)):
            timestamp = now - timedelta(milliseconds=5_000 + back * step_ms)
            event["timestamp"] = timestamp.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    if args.run_id:
        for event in events:
            event["run_id"] = str(args.run_id)
    write_events(events, args.output, args.append)
    print(f"Wrote {len(events)} synthetic events to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
