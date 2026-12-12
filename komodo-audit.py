#!/usr/bin/env python3
"""
Komodo control-plane audit harvester for Wazuh.

Polls the Komodo (https://komo.do) read API and writes one clean JSON line per
new infrastructure operation (deploy / update / destroy stack, build, etc.) to a
log file that Wazuh collects. The result is a control-plane audit trail: who
deployed, updated or destroyed what, and whether it succeeded.

How it works
------------
The Komodo read API endpoint `POST <url>/read` with body
`{"type": "ListUpdates", "params": {}}` returns recent operations already resolved
and structured (operator username resolved, no ANSI escape codes, no secrets). A
small state file keeps the timestamp of the last operation already seen; on each
run the harvester emits only the operations newer than that.

Authentication
--------------
Set the Komodo API key/secret as environment variables:

    KOMODO_API_KEY     - Komodo API key
    KOMODO_API_SECRET  - Komodo API secret

Provide them through the cron environment or a systemd EnvironmentFile (see the
README). They are sent as the `X-Api-Key` / `X-Api-Secret` request headers and are
never written to the audit log.

Configuration (all optional, via environment variables)
-------------------------------------------------------
    KOMODO_URL         - Komodo Core base URL (default: http://localhost:9120)
    KOMODO_AUDIT_LOG   - output log file      (default: /var/log/wazuh-komodo-audit.log)
    KOMODO_AUDIT_STATE - state file path      (default: /var/lib/wazuh-komodo/komodo-audit.state)

On the very first run (no state file) the harvester seeds the state to the newest
existing operation and emits nothing, so it does not backfill the entire history.

License: MIT.
"""

import datetime
import json
import os
import sys
import tempfile
import urllib.request

# ---- Configuration from the environment ------------------------------------
BASE_URL = os.environ.get("KOMODO_URL", "http://localhost:9120").rstrip("/")
READ_URL = BASE_URL + "/read"
OUT = os.environ.get("KOMODO_AUDIT_LOG", "/var/log/wazuh-komodo-audit.log")
STATE = os.environ.get("KOMODO_AUDIT_STATE", "/var/lib/wazuh-komodo/komodo-audit.state")
HEARTBEAT = os.environ.get("KOMODO_AUDIT_HEARTBEAT", "")

API_KEY = os.environ.get("KOMODO_API_KEY", "")
API_SECRET = os.environ.get("KOMODO_API_SECRET", "")

HTTP_TIMEOUT = 20
MAX_PAGES = int(os.environ.get("KOMODO_MAX_PAGES", "100"))
MAX_START_TS = 253_402_300_799_999  # Last millisecond representable by datetime.


def read_api(rtype, params=None):
    """Call the Komodo read API and return the parsed JSON response."""
    body = json.dumps({"type": rtype, "params": params or {}}).encode()
    req = urllib.request.Request(
        READ_URL,
        data=body,
        headers={
            "X-Api-Key": API_KEY,
            "X-Api-Secret": API_SECRET,
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
        return json.load(resp)


def load_state():
    """Return ({state}, missing); corrupt state is a fail-closed condition."""
    if not os.path.exists(STATE):
        return {}, True
    try:
        with open(STATE) as fh:
            state = json.load(fh)
        if not isinstance(state, dict):
            raise ValueError("state is not a JSON object")
        if int(state.get("last_ts", 0)) < 0:
            raise ValueError("last_ts is negative")
        return state, False
    except Exception as exc:
        sys.exit(
            f"komodo-audit: state file {STATE!r} is unreadable ({exc}); "
            "refusing to reseed because that would skip control-plane events"
        )


def write_atomic(path, text):
    """Durably replace a checkpoint without exposing a partial file."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def save_state(state):
    write_atomic(STATE, json.dumps(state))
    if HEARTBEAT:
        write_atomic(HEARTBEAT, f"{int(datetime.datetime.now().timestamp())}\n")


def updates_page(response):
    if not isinstance(response, dict) or not isinstance(response.get("updates"), list):
        raise ValueError("ListUpdates response is missing an updates list")
    updates = response["updates"]
    for update in updates:
        timestamp = update.get("start_ts") if isinstance(update, dict) else None
        if type(timestamp) is not int or not 0 <= timestamp <= MAX_START_TS:
            raise ValueError("ListUpdates item is missing a valid start_ts")
    return updates


def fetch_new(last_ts):
    """Read every page newer than last_ts from the newest-first API."""
    updates = []
    page = 0
    for _ in range(MAX_PAGES):
        response = read_api("ListUpdates", {"page": page})
        batch = updates_page(response)
        if not batch:
            break

        reached_cursor = False
        for update in batch:
            if update["start_ts"] > last_ts:
                updates.append(update)
            else:
                reached_cursor = True
        if reached_cursor:
            break

        next_page = response.get("next_page")
        if next_page in (None, False, ""):
            break
        page = next_page
    else:
        raise RuntimeError(
            f"pagination exceeded KOMODO_MAX_PAGES={MAX_PAGES}; state not advanced"
        )
    return updates


def iso_utc(ms):
    """Convert a millisecond epoch timestamp to an ISO-8601 UTC string."""
    return datetime.datetime.fromtimestamp(
        int(ms) / 1000, datetime.timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")


def main():
    if not API_KEY or not API_SECRET:
        sys.exit("komodo-audit: set KOMODO_API_KEY and KOMODO_API_SECRET")

    if HEARTBEAT and os.path.realpath(HEARTBEAT) in {os.path.realpath(STATE), os.path.realpath(OUT)}:
        sys.exit("komodo-audit: the heartbeat must use a separate path")

    state, state_missing = load_state()
    last = int(state.get("last_ts", 0))

    # First run: seed the state to the newest operation and emit nothing, so the
    # whole pre-existing history is skipped rather than backfilled into Wazuh.
    if state_missing:
        try:
            updates = updates_page(read_api("ListUpdates", {"page": 0}))
        except Exception as exc:
            sys.exit(f"komodo-audit: API call failed: {exc}")
        newest = max((u["start_ts"] for u in updates), default=0)
        save_state({"last_ts": newest})
        print(f"komodo-audit: seeded to {newest} "
              f"({len(updates)} historical operations skipped)")
        return

    try:
        new = fetch_new(last)
    except Exception as exc:
        sys.exit(f"komodo-audit: API/pagination failed: {exc}")
    highest = last
    written = 0

    os.makedirs(os.path.dirname(OUT) or ".", exist_ok=True)
    with open(OUT, "a") as fh:
        for u in sorted(new, key=lambda x: x["start_ts"]):
            ts = u["start_ts"]
            highest = max(highest, ts)
            target = u.get("target", {}) or {}
            event = {
                "app": "komodo",
                "komodo_op": u.get("operation", ""),
                "dstuser": u.get("username") or u.get("operator", ""),
                "komodo_success": "true" if u.get("success") else "false",
                "komodo_status": u.get("status", ""),
                "komodo_target_type": target.get("type", ""),
                "komodo_target_id": target.get("id", ""),
                "komodo_time": iso_utc(ts),
            }
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")
            written += 1
        fh.flush()
        os.fsync(fh.fileno())

    state["last_ts"] = highest
    save_state(state)
    print(f"komodo-audit: wrote {written} new operation(s) | last_ts={highest}")


if __name__ == "__main__":
    main()
