# Komodo control-plane audit for Wazuh

A small **harvester** plus **rules** so Wazuh gets a control-plane audit trail from
[**Komodo**](https://komo.do) (container orchestration / deployment). Every
infrastructure operation - deploy, update, destroy stack, build, prune, and so on
- becomes an alert that tells you **who did what, to which target, and whether it
succeeded**.

## What's included

| File | Purpose |
|------|--------|
| `komodo-audit.py` | Polls the Komodo read API and writes one JSON line per new operation |
| `wazuh/rules/komodo_rules.xml` | Base audit + destructive-op + failed-op rules |
| `wazuh/ossec-komodo.conf.snippet` | Example `localfile` (JSON) + cron / systemd scheduling |
| `tests/sample_logs.txt` | Sample JSON lines for `wazuh-logtest` |

## How it works

`komodo-audit.py` calls the Komodo read API:

```
POST <KOMODO_URL>/read
X-Api-Key: <key>
X-Api-Secret: <secret>
Content-Type: application/json

{"type": "ListUpdates", "params": {}}
```

Komodo returns the recent operations already **resolved and structured** - the
operator's username is resolved, there are no ANSI escape codes, and no secrets.
The harvester keeps a small **state file** with the `start_ts` (millisecond epoch)
of the last operation it has seen, and on each run emits only the newer ones. On
the **first run** it seeds the state to the newest existing operation and writes
nothing, so it does not backfill the whole history.

All API pages newer than the cursor are followed, so more than one page of
operations between runs is not lost. The state is replaced atomically after the
output log is flushed. A corrupt state file causes a non-zero, fail-closed exit
instead of silently reseeding past unseen operations.

Each emitted event is one JSON line:

```json
{"app":"komodo","komodo_op":"DeployStack","dstuser":"alice","komodo_success":"true","komodo_status":"Complete","komodo_target_type":"Stack","komodo_target_id":"example-web","komodo_time":"2026-07-09T12:00:00Z"}
```

| Field | Meaning |
|-------|---------|
| `app` | Always `komodo` (rules key on this) |
| `komodo_op` | Operation name (e.g. `DeployStack`, `DestroyStack`, `RunBuild`, `PruneImages`) |
| `dstuser` | Operator who ran the operation |
| `komodo_success` | `true` / `false` |
| `komodo_status` | Komodo operation status (e.g. `Complete`) |
| `komodo_target_type` | Target kind (e.g. `Stack`, `Build`, `Server`) |
| `komodo_target_id` | Target identifier |
| `komodo_time` | ISO-8601 UTC time of the operation (from `start_ts`) |

## Configuration

Everything is read from environment variables.

| Variable | Required | Default | Purpose |
|----------|----------|---------|---------|
| `KOMODO_API_KEY` | **yes** | - | Komodo API key (sent as `X-Api-Key`) |
| `KOMODO_API_SECRET` | **yes** | - | Komodo API secret (sent as `X-Api-Secret`) |
| `KOMODO_URL` | no | `http://localhost:9120` | Komodo Core base URL |
| `KOMODO_AUDIT_LOG` | no | `/var/log/wazuh-komodo-audit.log` | Output log Wazuh collects |
| `KOMODO_AUDIT_STATE` | no | `/var/lib/wazuh-komodo/komodo-audit.state` | Last-seen state file |
| `KOMODO_AUDIT_HEARTBEAT` | no | disabled | Optional separate file containing the Unix timestamp of the last successful poll |
| `KOMODO_MAX_PAGES` | no | `100` | Pagination safety cap; exceeding it leaves state unchanged |

The key/secret are only ever used as request headers and are **never** written to
the audit log. Keep them in the cron environment or a systemd `EnvironmentFile`
(`chmod 600`, owned by root) - see `wazuh/ossec-komodo.conf.snippet`.

For external health monitoring, set `KOMODO_AUDIT_HEARTBEAT` and watch the age of
the timestamp against your polling interval. The file advances after the cursor
is saved, including successful polls with zero new operations. An API error or
invalid response leaves the existing heartbeat in place.

## Security note: why this uses the API, not the container logs

Komodo Core logs a **newly created API key and secret in cleartext to its own
stdout** whenever `CreateApiKey` runs. If you collected the Komodo container's
stdout with Wazuh, those freshly minted credentials would land in your SIEM in the
clear. This integration deliberately uses the **read API** (`ListUpdates`) instead,
which returns clean, structured records with **no secrets**, so nothing sensitive
ends up in Wazuh.

The trade-off: **logins and API-key creation are only visible in Komodo Core's
stdout**, not in `ListUpdates`. This integration therefore covers **deploy / update
/ destroy / build** operations (the control-plane audit trail), **not
authentication**. If you want login/API-key visibility, handle the container stdout
separately and be aware of the cleartext-key exposure above.

## Deployment

1. Install the harvester and let it run on a schedule (cron or systemd timer). See
   `wazuh/ossec-komodo.conf.snippet` for ready-to-use examples. For cron:

   ```bash
   sudo install -Dm755 komodo-audit.py /opt/wazuh-komodo/komodo-audit.py
   sudo crontab -e
   # add the KOMODO_* env lines and:
   # */5 * * * * /usr/bin/python3 /opt/wazuh-komodo/komodo-audit.py >> /var/log/wazuh-komodo-audit.cron.log 2>&1
   ```

2. Tell Wazuh to collect the audit log (on the same agent/manager). Add the
   `localfile` block from `wazuh/ossec-komodo.conf.snippet` to `ossec.conf`.

3. Install the rules on the Wazuh manager:

   ```bash
   sudo cp wazuh/rules/komodo_rules.xml /var/ossec/etc/rules/
   sudo systemctl restart wazuh-manager
   ```

The harvester only needs Python 3 (standard library only - no third-party
packages) and network access to the Komodo API.

## Rules

| Rule ID | Level | Fires on | Description |
|---------|-------|----------|-------------|
| 110800 | 0 | Any `app=komodo` JSON event (grouping) | Komodo audit event |
| 110801 | 3 | Every operation | Base audit: op / target / operator / status / time |
| 110802 | 5 | `komodo_op` matches `destroy\|delete\|remove\|prune` | **Destructive** operation |
| 110803 | 4 | `komodo_success` = `false` | **Failed** operation |

Rule IDs use a dedicated **110800-110803** block to avoid clashing with other
rulesets. Tune the levels to taste - a `DestroyStack` in production may deserve
more than level 5 in your environment.

## Testing

```bash
/var/ossec/bin/wazuh-logtest
```

Paste, for example:

```json
{"app":"komodo","komodo_op":"DestroyStack","dstuser":"bob","komodo_success":"true","komodo_status":"Complete","komodo_target_type":"Stack","komodo_target_id":"example-legacy","komodo_time":"2026-07-09T12:10:00Z"}
```

Expected: decoded as `json`, rules **110801** (base) and **110802** (destructive).
See `tests/sample_logs.txt` for the full set, including a delete that also fails
(matches both 110802 and 110803).

## Compatibility

- Wazuh 4.x (uses the built-in JSON decoder and `pcre2`).
- Komodo Core with the read API reachable (default `http://localhost:9120`).
- Python 3.6+ (standard library only).

## License

MIT - see [LICENSE](LICENSE).
