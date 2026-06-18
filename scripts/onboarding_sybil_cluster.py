#!/usr/bin/env python3
"""Detect coordinated onboarding activity before reward routing."""

from __future__ import annotations

import argparse
import json
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SETTINGS = {
    "wallet_link_window_minutes": 15,
    "context_clone_window_minutes": 30,
    "task_accept_window_minutes": 20,
    "sequence_window_minutes": 45,
    "minimum_cluster_accounts": 2,
    "flag_score_threshold": 35,
}

SIGNAL_WEIGHTS = {
    "wallet_link_burst": 22,
    "shared_device_wallet_link": 24,
    "context_clone": 25,
    "task_acceptance_burst": 20,
    "repeated_onboarding_sequence": 28,
}


def parse_timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def minutes_between(left: datetime, right: datetime) -> float:
    return abs((right - left).total_seconds()) / 60


def load_events(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        events = json.load(handle)
    for event in events:
        event["_ts"] = parse_timestamp(event["timestamp"])
    return sorted(events, key=lambda item: item["_ts"])


def event_accounts(events: list[dict[str, Any]]) -> list[str]:
    return sorted({event["account_id"] for event in events})


def add_signal(
    signals: list[dict[str, Any]],
    signal_type: str,
    accounts: list[str],
    evidence: dict[str, Any],
) -> None:
    if len(set(accounts)) < SETTINGS["minimum_cluster_accounts"]:
        return
    signals.append(
        {
            "type": signal_type,
            "weight": SIGNAL_WEIGHTS[signal_type],
            "accounts": sorted(set(accounts)),
            "evidence": evidence,
        }
    )


def detect_windowed_bursts(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    signals: list[dict[str, Any]] = []
    wallet_events = [event for event in events if event["event_type"] == "wallet_connected"]

    for key_name in ("ip_prefix", "device_fingerprint"):
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for event in wallet_events:
            if event.get(key_name):
                grouped[event[key_name]].append(event)

        for key_value, group in grouped.items():
            window: deque[dict[str, Any]] = deque()
            for event in sorted(group, key=lambda item: item["_ts"]):
                window.append(event)
                while minutes_between(window[0]["_ts"], event["_ts"]) > SETTINGS["wallet_link_window_minutes"]:
                    window.popleft()
                accounts = event_accounts(list(window))
                if len(accounts) >= 3:
                    signal_type = "shared_device_wallet_link" if key_name == "device_fingerprint" else "wallet_link_burst"
                    add_signal(
                        signals,
                        signal_type,
                        accounts,
                        {
                            key_name: key_value,
                            "window_minutes": SETTINGS["wallet_link_window_minutes"],
                            "event_ids": [item["event_id"] for item in window],
                            "first_seen": window[0]["timestamp"],
                            "last_seen": event["timestamp"],
                        },
                    )
                    break
    return signals


def detect_context_clones(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    signals: list[dict[str, Any]] = []
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if event["event_type"] == "context_edited" and event.get("context_hash"):
            grouped[event["context_hash"]].append(event)

    for context_hash, group in grouped.items():
        ordered = sorted(group, key=lambda item: item["_ts"])
        for index, start in enumerate(ordered):
            window = [
                event
                for event in ordered[index:]
                if minutes_between(start["_ts"], event["_ts"]) <= SETTINGS["context_clone_window_minutes"]
            ]
            accounts = event_accounts(window)
            if len(accounts) >= 2:
                add_signal(
                    signals,
                    "context_clone",
                    accounts,
                    {
                        "context_hash": context_hash,
                        "window_minutes": SETTINGS["context_clone_window_minutes"],
                        "event_ids": [event["event_id"] for event in window],
                        "first_seen": window[0]["timestamp"],
                        "last_seen": window[-1]["timestamp"],
                    },
                )
                break
    return signals


def detect_task_acceptance_bursts(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if event["event_type"] == "task_accepted" and event.get("task_id"):
            grouped[(event["task_id"], event.get("device_fingerprint") or "")].append(event)
            grouped[(event["task_id"], event.get("ip_prefix") or "")].append(event)

    seen: set[tuple[str, tuple[str, ...]]] = set()
    for (task_id, shared_key), group in grouped.items():
        ordered = sorted(group, key=lambda item: item["_ts"])
        for index, start in enumerate(ordered):
            window = [
                event
                for event in ordered[index:]
                if minutes_between(start["_ts"], event["_ts"]) <= SETTINGS["task_accept_window_minutes"]
            ]
            accounts = event_accounts(window)
            dedupe_key = (task_id, tuple(accounts))
            if len(accounts) >= 2 and dedupe_key not in seen:
                seen.add(dedupe_key)
                add_signal(
                    candidates,
                    "task_acceptance_burst",
                    accounts,
                    {
                        "task_id": task_id,
                        "shared_key": shared_key,
                        "window_minutes": SETTINGS["task_accept_window_minutes"],
                        "event_ids": [event["event_id"] for event in window],
                        "first_seen": window[0]["timestamp"],
                        "last_seen": window[-1]["timestamp"],
                    },
                )
                break

    signals: list[dict[str, Any]] = []
    for candidate in sorted(candidates, key=lambda item: -len(item["accounts"])):
        candidate_accounts = set(candidate["accounts"])
        task_id = candidate["evidence"]["task_id"]
        is_redundant_subset = any(
            task_id == signal["evidence"]["task_id"]
            and candidate_accounts < set(signal["accounts"])
            for signal in signals
        )
        if not is_redundant_subset:
            signals.append(candidate)
    return signals


def account_sequence(events: list[dict[str, Any]]) -> tuple[str, ...]:
    sequence = []
    for event in sorted(events, key=lambda item: item["_ts"]):
        if event["event_type"] == "wallet_connected":
            sequence.append("wallet_connected")
        elif event["event_type"] == "context_edited":
            sequence.append(f"context_edited:{event.get('context_hash')}")
        elif event["event_type"] == "task_accepted":
            sequence.append(f"task_accepted:{event.get('task_id')}")
    return tuple(sequence)


def detect_repeated_sequences(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    signals: list[dict[str, Any]] = []
    by_account: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        by_account[event["account_id"]].append(event)

    grouped: dict[tuple[str, ...], list[str]] = defaultdict(list)
    spans: dict[str, tuple[datetime, datetime]] = {}
    for account_id, account_events in by_account.items():
        ordered = sorted(account_events, key=lambda item: item["_ts"])
        if len(ordered) < 3:
            continue
        spans[account_id] = (ordered[0]["_ts"], ordered[-1]["_ts"])
        grouped[account_sequence(ordered)].append(account_id)

    for sequence, accounts in grouped.items():
        if len(accounts) < 2:
            continue
        first_times = [spans[account][0] for account in accounts]
        if minutes_between(min(first_times), max(first_times)) <= SETTINGS["sequence_window_minutes"]:
            add_signal(
                signals,
                "repeated_onboarding_sequence",
                accounts,
                {
                    "sequence": list(sequence),
                    "window_minutes": SETTINGS["sequence_window_minutes"],
                    "first_started": min(first_times).isoformat().replace("+00:00", "Z"),
                    "last_started": max(first_times).isoformat().replace("+00:00", "Z"),
                },
            )
    return signals


def union_find(accounts: list[str], signals: list[dict[str, Any]]) -> list[list[str]]:
    parent = {account: account for account in accounts}

    def find(account: str) -> str:
        while parent[account] != account:
            parent[account] = parent[parent[account]]
            account = parent[account]
        return account

    def union(left: str, right: str) -> None:
        left_root = find(left)
        right_root = find(right)
        if left_root != right_root:
            parent[right_root] = left_root

    for signal in signals:
        signal_accounts = signal["accounts"]
        for account in signal_accounts[1:]:
            union(signal_accounts[0], account)

    components: dict[str, list[str]] = defaultdict(list)
    for account in accounts:
        components[find(account)].append(account)
    return [sorted(component) for component in components.values() if len(component) >= SETTINGS["minimum_cluster_accounts"]]


def confidence(score: int, signal_count: int) -> str:
    if score >= 85 or signal_count >= 4:
        return "high"
    if score >= 55 or signal_count >= 2:
        return "medium"
    return "low"


def build_clusters(events: list[dict[str, Any]], signals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    accounts = sorted({event["account_id"] for event in events})
    account_events: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        account_events[event["account_id"]].append(event)

    clusters = []
    for index, component in enumerate(union_find(accounts, signals), start=1):
        component_set = set(component)
        component_signals = [
            signal for signal in signals if component_set.intersection(signal["accounts"])
        ]
        score = sum(signal["weight"] for signal in component_signals)
        if score < SETTINGS["flag_score_threshold"]:
            continue

        cluster_events = [
            event
            for account in component
            for event in account_events[account]
        ]
        wallets = sorted({event["wallet"] for event in cluster_events if event.get("wallet")})
        tasks = sorted({event["task_id"] for event in cluster_events if event.get("task_id")})
        ip_prefixes = sorted({event["ip_prefix"] for event in cluster_events if event.get("ip_prefix")})
        devices = sorted({event["device_fingerprint"] for event in cluster_events if event.get("device_fingerprint")})
        times = sorted(event["_ts"] for event in cluster_events)

        clusters.append(
            {
                "cluster_id": f"cluster_{index:03d}",
                "confidence": confidence(score, len(component_signals)),
                "score": score,
                "account_count": len(component),
                "accounts": component,
                "wallets": wallets,
                "ip_prefixes": ip_prefixes,
                "device_fingerprints": devices,
                "task_ids": tasks,
                "time_range": {
                    "first_event": times[0].isoformat().replace("+00:00", "Z"),
                    "last_event": times[-1].isoformat().replace("+00:00", "Z"),
                },
                "contributing_signals": component_signals,
                "recommended_action": "hold reward routing pending manual review",
            }
        )
    return sorted(clusters, key=lambda item: (-item["score"], item["cluster_id"]))


def strip_private_fields(value: Any) -> Any:
    if isinstance(value, list):
        return [strip_private_fields(item) for item in value]
    if isinstance(value, dict):
        return {key: strip_private_fields(item) for key, item in value.items() if not key.startswith("_")}
    return value


def analyze(input_path: Path) -> dict[str, Any]:
    events = load_events(input_path)
    signals = []
    signals.extend(detect_windowed_bursts(events))
    signals.extend(detect_context_clones(events))
    signals.extend(detect_task_acceptance_bursts(events))
    signals.extend(detect_repeated_sequences(events))
    clusters = build_clusters(events, signals)

    return {
        "run_metadata": {
            "input_file": str(input_path),
            "event_count": len(events),
            "account_count": len({event["account_id"] for event in events}),
            "wallet_count": len({event["wallet"] for event in events if event.get("wallet")}),
            "settings": SETTINGS,
        },
        "flagged_cluster_count": len(clusters),
        "flagged_clusters": clusters,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Detect suspicious onboarding clusters.")
    parser.add_argument("--input", required=True, type=Path, help="Path to onboarding events JSON.")
    parser.add_argument("--output", required=True, type=Path, help="Path for flagged clusters JSON.")
    args = parser.parse_args()

    result = strip_private_fields(analyze(args.input))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
        handle.write("\n")

    print(
        f"Analyzed {result['run_metadata']['event_count']} events; "
        f"flagged {result['flagged_cluster_count']} suspicious clusters."
    )


if __name__ == "__main__":
    main()
