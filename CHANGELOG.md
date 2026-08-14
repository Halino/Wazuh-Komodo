# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

- Follow `ListUpdates` pagination so bursts larger than one API page are not
  silently dropped.
- Write the cursor atomically and only after the audit log is durable.
- Fail closed on corrupt cursor state or a pagination safety-limit breach.

### Added
- Initial release: Komodo control-plane audit for Wazuh.
- **`komodo-audit.py`** harvester: polls the Komodo read API
  (`POST <url>/read`, body `{"type":"ListUpdates","params":{}}`,
  headers `X-Api-Key` / `X-Api-Secret`) and writes one JSON line per new
  operation (deploy / update / destroy stack, build, prune, etc.). Keeps a state
  file with the last-seen `start_ts` and seeds to the newest operation on first
  run to skip backfill. Configuration is read entirely from environment variables
  (`KOMODO_API_KEY`, `KOMODO_API_SECRET`, `KOMODO_URL`, `KOMODO_AUDIT_LOG`,
  `KOMODO_AUDIT_STATE`); standard library only.
- Emitted fields: `app=komodo`, `komodo_op`, `dstuser`, `komodo_success`,
  `komodo_status`, `komodo_target_type`, `komodo_target_id`, `komodo_time`
  (ISO-8601 UTC).
- **Rules 110800-110803** (dedicated block):
  - `110800` grouping (any `app=komodo` JSON event),
  - `110801` base operation audit,
  - `110802` destructive operation (`destroy` / `delete` / `remove` / `prune`),
  - `110803` failed operation (`komodo_success=false`).
- `wazuh/ossec-komodo.conf.snippet` with the JSON `localfile` block and cron /
  systemd-timer scheduling examples (secrets kept in the job environment).
- `tests/sample_logs.txt`, MIT LICENSE, `.gitignore`.
- README security note: Komodo Core logs created API keys in cleartext to its own
  stdout, which is why this integration uses the read API (no secrets reach
  Wazuh) and therefore covers deploy/update/destroy/build, not authentication.
