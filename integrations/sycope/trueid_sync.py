#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TrueID to Sycope Synchronization Script.

Synchronizes identity data (IP-to-user/MAC/device mappings) from TrueID
to a Sycope CSV Lookup for real-time NetFlow enrichment. Optionally injects
authentication events into a Sycope Custom Index for forensic analysis.

Architecture:
- Pattern A (Lookup): GET lookup → merge with TrueID data → PUT full replace
- Pattern B (Index):  Fetch events since last run → POST /index/inject

Based on the official phpIPAM→Sycope integration pattern from
SycopeSolutions/Integrations repository.

Script version: 1.0
Requires Sycope >= 3.1
"""

from datetime import datetime, timezone
import hashlib
import json
import tempfile
import ipaddress
import re
import logging
import os
import sys
import time

import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from trueid_api import EventHistoryGap, TrueIdApi
from sycope.api import SycopeApi
from sycope.config import load_config
from sycope.exceptions import SycopeError, SycopeApiError
from sycope.logging import setup_logging

logger = logging.getLogger(__name__)

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(SCRIPT_DIR, "config.json")

# Lookup column definition for TrueID enrichment.
CSV_COLUMNS = ["ip", "mac", "user", "hostname", "vendor", "last_seen"]

# State directory for persistent data (must match docker volume mount).
STATE_DIR = os.path.join(SCRIPT_DIR, "state")

# Timestamp tracking file for event deduplication (Pattern B).
LAST_TIMESTAMP_FILE = os.path.join(STATE_DIR, "last_event_timestamp.txt")


def build_trueid_conn(cfg: dict) -> TrueIdApi:
    """
    Create TrueIdApi instance from config.

    Parameters:
        cfg: Loaded config dict with trueid_host, trueid_api_base keys.

    Returns:
        Configured TrueIdApi client.
    """
    session = requests.Session()
    session.headers.update({"Content-Type": "application/json"})

    return TrueIdApi(
        session=session,
        host=cfg["trueid_host"],
        api_base=cfg.get("trueid_api_base", "/api/v1"),
        api_key=cfg.get("trueid_api_key"),
    )


def setup_sycope_connection(cfg: dict) -> tuple:
    """
    Initialize Sycope API connection.

    Parameters:
        cfg: Loaded config dict with sycope_host, sycope_login, sycope_pass.

    Returns:
        Tuple of (SycopeApi, Session).
    """
    session = requests.Session()
    session.headers.update({"Content-Type": "application/json"})

    sycope = SycopeApi(
        session=session,
        host=cfg["sycope_host"],
        login=cfg["sycope_login"],
        password=cfg["sycope_pass"],
        api_endpoint=cfg.get("api_base", "/npm/api/v1/"),
        api_endpoint_lookup="config-element-lookup/csvFile",
    )

    return sycope, session


def fetch_trueid_mappings(trueid: TrueIdApi) -> list:
    """
    Fetch active IP mappings from TrueID.

    Parameters:
        trueid: Initialized TrueIdApi client.

    Returns:
        Complete snapshot. Exceptions abort replacement.
    """
    try:
        mappings = trueid.get_mapping_snapshot()
        logging.info(f"TrueID: Retrieved {len(mappings)} active mappings")
        return mappings
    except Exception as e:
        # Safe exception type only: never log raw exception text, which can
        # carry URLs, userinfo, headers or payload content.
        logging.error(f"TrueID: Failed to fetch mappings ({type(e).__name__})")
        raise


def select_lookup_user(mapping: dict) -> str:
    """
    Pick the best user value for Sycope lookup enrichment.

    Use the selected active owner when supplied by TrueID. For older payloads
    prefer an interactive identity and retain the legacy user fallback.
    """
    raw_users = mapping.get("current_users", [])
    if isinstance(raw_users, list):
        candidates = raw_users.copy()
    elif raw_users:
        candidates = [raw_users]
    else:
        candidates = []

    selected = mapping.get("selected_user")
    if isinstance(selected, str) and selected.strip():
        return selected.strip()
    fallback_user = mapping.get("user")
    if fallback_user:
        candidates.append(fallback_user)

    normalized = []
    seen = set()

    for candidate in candidates:
        user = str(candidate or "").strip()
        if not user:
            continue
        if user in seen:
            continue
        seen.add(user)
        normalized.append(user)

    for user in normalized:
        if user.upper() == "ANONYMOUS":
            continue
        if user.endswith("$"):
            continue
        return user

    for user in normalized:
        if user.upper() != "ANONYMOUS":
            return user

    return normalized[0] if normalized else ""


def validate_lookup(lookup):
    file = lookup.get("file") if isinstance(lookup, dict) else None
    if not isinstance(file, dict) or file.get("columns") != CSV_COLUMNS or not isinstance(file.get("rows"), list):
        raise SycopeApiError("Invalid CSV lookup schema")
    # A PUT replaces the entire CSV, including rows omitted from a preview.
    # Older responses may omit the flag. When present it must be a JSON false.
    if file.get("hasMoreRows", False) is not False:
        raise SycopeApiError("Incomplete CSV lookup or invalid hasMoreRows flag")
    seen = set()
    for row in file["rows"]:
        if not isinstance(row, list) or len(row) != len(CSV_COLUMNS) or not all(isinstance(v, str) for v in row):
            raise SycopeApiError("Invalid CSV row")
        try:
            ip = ipaddress.ip_address(row[0])
        except ValueError:
            raise SycopeApiError("Invalid lookup address") from None
        if ip in seen:
            raise SycopeApiError("Duplicate lookup address")
        seen.add(ip)


def digest(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def read_state(path, default):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default


def save_state(path, value):
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=directory, delete=False, encoding="utf-8") as handle:
        try:
            json.dump(value, handle)
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            os.replace(handle.name, path)
            if hasattr(os, "O_DIRECTORY"):
                directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        finally:
            if os.path.exists(handle.name):
                os.unlink(handle.name)


def merge_lookup_data(saved_lookup, trueid_mappings, cfg, managed=None):
    """Only unmodified rows from an acknowledged write are owned."""
    validate_lookup(saved_lookup)
    managed = managed if managed is not None else {}
    existing = {row[0]: row for row in saved_lookup["file"]["rows"]}
    for ip in list(managed):
        if ip not in existing or managed[ip] != digest(existing[ip]):
            del managed[ip]

    summary = {"added": 0, "modified": 0, "unchanged": 0, "deleted": 0, "manual": 0}
    active = set()
    for m in trueid_mappings:
        ip = m["ip"]
        if ":" in ip:
            logger.warning("Skipping an IPv6 mapping for Sycope lookup sync")
            continue
        active.add(ip)
        if ip in existing and ip not in managed:
            summary["manual"] += 1
            continue
        row = [ip, str(m.get("mac") or ""), select_lookup_user(m), "",
               str(m.get("vendor") or ""), str(m.get("last_seen", ""))]
        if ip not in existing:
            summary["added"] += 1
        elif existing[ip] != row:
            summary["modified"] += 1
        else:
            summary["unchanged"] += 1
        managed[ip] = digest(row)
        existing[ip] = row

    for ip in managed.keys() - active:
        del existing[ip], managed[ip]
        summary["deleted"] += 1

    updated = {**saved_lookup, "file": {**saved_lookup["file"], "rows": list(existing.values())}}
    validate_lookup(updated)
    return updated, summary


def sync_lookup(sycope: SycopeApi, trueid_data: list, cfg: dict) -> None:
    """
    Pattern A: Sync TrueID mappings to Sycope CSV Lookup.

    Flow: GET current lookup → merge with TrueID data → PUT full replacement.

    Parameters:
        sycope: Authenticated SycopeApi instance.
        trueid_data: List of active mapping dicts from TrueID.
        cfg: Config dict with lookup_name key.
    """
    lookup_name = cfg["lookup_name"]

    mode = cfg.get("lookup_write_mode", "disabled")
    if mode not in ("if_match", "exclusive"):
        raise SycopeApiError("Lookup write contract has not been confirmed")
    lookup_id, saved_lookup = sycope.get_lookup(lookup_name, lookup_type="csvFile")
    if lookup_id == "0":
        raise SycopeApiError("Required lookup not found")
    etag = getattr(sycope, "lookup_etag", None)
    if etag is not None and not re.fullmatch(r'"[!#-~]*"', etag):
        raise SycopeApiError("Strong lookup ETag required")
    if etag is None and mode != "exclusive":
        raise SycopeApiError("Missing version and no exclusive writer")
    namespace = [cfg.get(k) for k in ("sycope_host", "api_base", "trueid_host", "trueid_api_base")]
    path = os.path.join(STATE_DIR, "lookup-" + digest([namespace, lookup_id, lookup_name]) + ".json")
    previous = read_state(path, {})
    if not isinstance(previous, dict):
        raise SycopeApiError("Corrupt ownership file")
    managed = previous.copy()
    updated_lookup, summary = merge_lookup_data(saved_lookup, trueid_data, cfg, managed)
    logging.info("Lookup reconciliation %s", summary)
    if not any(summary[k] for k in ("added", "modified", "deleted")):
        if managed != previous:
            save_state(path, managed)
        return
    # If interrupted before the acknowledgement is durable, new or edited
    # rows remain protected as manual on restart. Never adopt an ambiguous row.
    sycope.edit_lookup(lookup_id, updated_lookup, lookup_type="csvFile", if_match=etag)
    save_state(path, managed)
    logging.info(
        f'Lookup "{lookup_name}" updated with '
        f"{len(updated_lookup['file']['rows'])} total rows"
    )


def prepare_runtime_config(sycope: SycopeApi, cfg: dict) -> dict:
    """
    Probe Sycope capabilities and downgrade optional features when needed.

    Pattern A (lookup sync) remains the primary path. Pattern B is disabled for
    the current run when the appliance does not expose custom index management
    or the configured index is missing.

    Parameters:
        sycope: Authenticated SycopeApi instance.
        cfg: Loaded connector configuration.

    Returns:
        A shallow copy of config adjusted for the current runtime.

    Raises:
        SycopeError: When lookup API access fails.
    """
    runtime_cfg = dict(cfg)
    # Read the lookup exactly once after fetching the source.
    if not runtime_cfg.get("enable_event_index", False):
        logger.debug("Pattern B disabled in config; skipping custom index preflight")
        return runtime_cfg

    index_name = runtime_cfg.get("index_name", "trueid_events")
    logger.debug(f"Preflight: checking Pattern B custom index availability for {index_name}")

    try:
        indexes = sycope.get_user_indicies()
    except SycopeError as exc:
        # Safe exception type only; server-supplied text is never echoed.
        logging.warning(
            "Pattern B disabled for this run: custom index API is unavailable "
            f"or the account lacks rights ({type(exc).__name__})."
        )
        runtime_cfg["enable_event_index"] = False
        return runtime_cfg

    matching = [
        item
        for item in indexes
        if item.get("config", {}).get("name") == index_name
    ]
    if not matching:
        logging.warning(
            f'Pattern B disabled for this run: custom index "{index_name}" was not found. '
            "Use install.py only on appliances that support custom indexes; "
            "otherwise keep enable_event_index=false."
        )
        runtime_cfg["enable_event_index"] = False
        return runtime_cfg

    logging.info(
        f'Pattern B preflight successful: custom index "{index_name}" is available'
    )
    return runtime_cfg


def cursor_path(cfg):
    name = digest([cfg.get(k) for k in ("trueid_host", "trueid_api_base", "sycope_host", "api_base", "index_name")])
    return os.path.join(STATE_DIR, "events-" + name + ".json")


def sync_events(sycope: SycopeApi, trueid: TrueIdApi, cfg: dict) -> int:
    """Bound each pass at its initial watermark. Retry with stable external IDs."""
    try:
        return publish_pages(sycope, trueid, cfg)
    except Exception as exc:
        logging.error("Event synchronization stopped (%s)", type(exc).__name__)
        raise


def publish_pages(sycope, trueid, cfg):
    path = cursor_path(cfg)
    if os.path.exists(LAST_TIMESTAMP_FILE) and not os.path.exists(path):
        raise EventHistoryGap("Legacy timestamp requires migration")
    state = read_state(path, {"id": 0, "receipt": ""})
    cursor, receipt = state["id"], state["receipt"]
    if type(cursor) is not int or cursor < 0 or not isinstance(receipt, str):
        raise EventHistoryGap("Invalid cursor")
    source = digest([cfg.get("trueid_host"), cfg.get("trueid_api_base")])
    initial, high = cursor, None
    while high is None or cursor < high:
        limit = 1000 if high is None else min(1000, high - cursor)
        page = trueid.get_event_page(cursor, limit)
        if (not isinstance(page, dict) or type(page.get("high_water")) is not int
                or page.get("anchor") != receipt or not isinstance(page.get("data"), list)):
            raise EventHistoryGap("Invalid receipt anchor")
        if high is None:
            high = page["high_water"]
        events = page["data"]
        if page["high_water"] < high or high < cursor or len(events) != min(high - cursor, limit):
            raise EventHistoryGap("Incomplete history")
        if not events:
            break
        rows = []
        for event in events:
            cursor += 1
            if (not isinstance(event, dict) or type(event.get("id")) is not int or event["id"] != cursor
                    or not isinstance(event.get("receipt"), str) or not re.fullmatch("[a-f0-9]{64}", event["receipt"])):
                raise EventHistoryGap("Non-contiguous or invalid receipt")
            receipt = event["receipt"]
            timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError("Missing timezone")
            ip = ipaddress.ip_address(event["ip"])
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            rows.append([int(timestamp.timestamp() * 1000), event["source"], str(ip), "", event["user"],
                         "", "", event["raw_data"], f"{source}:{cursor}:{receipt}"])
        columns = ["timestamp", "event_type", "ip", "mac", "user", "hostname", "vendor", "details", "event_id"]
        result = sycope.inject_data(index_name=cfg.get("index_name", "trueid_events"),
                                    columns=columns, rows=rows, sort_timestamp=False)
        if not isinstance(result, dict) or result.get("status") != 200:
            raise SycopeApiError("Missing event batch acknowledgement")
        save_state(path, {"id": cursor, "receipt": receipt})
    return cursor - initial


def run_once():
    """Publish the outcome even if connection setup failed before the first read."""
    report = {"configuration": "integrations/sycope/config.json", "status": "error",
              "active_mappings": None, "events": None}
    path = os.path.join(STATE_DIR, "last-run.json")
    delay = 300
    try:
        cfg = load_config(CONFIG_FILE, required_fields=[
            "trueid_host", "sycope_host", "sycope_login", "sycope_pass", "lookup_name"])
        delay = max(30, int(cfg.get("sync_interval_seconds", 300)))
        setup_logging("trueid_sync.log", log_level=cfg.get("log_level", "info"))
        trueid = build_trueid_conn(cfg)
        try:
            mappings = fetch_trueid_mappings(trueid)
            report["active_mappings"] = len(mappings)
            sycope, session = setup_sycope_connection(cfg)
            try:
                runtime = prepare_runtime_config(sycope, cfg)
                sync_lookup(sycope, mappings, runtime)
                if runtime.get("enable_event_index"):
                    report["events"] = sync_events(sycope, trueid, runtime)
                elif cfg.get("enable_event_index"):
                    raise SycopeApiError("Configured event index unavailable")
            finally:
                try:
                    sycope.log_out()
                finally:
                    session.close()
        finally:
            trueid.session.close()
        report["status"] = "ok" if mappings or report["events"] else "empty"
    except Exception as exc:
        report["reason"] = type(exc).__name__
        logging.error("Synchronization failed (%s)", report["reason"])
    report["finished_utc"] = datetime.now(timezone.utc).isoformat()
    save_state(path, report)
    return int(report["status"] == "error"), delay


def main():
    code, delay = run_once()
    if "--scheduled" in sys.argv[1:]:
        time.sleep(delay)
    return code


if __name__ == "__main__":
    sys.exit(main())
