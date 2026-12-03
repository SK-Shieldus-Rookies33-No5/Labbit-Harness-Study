# Managed XSS fire evidence storage

The public collector receives a probe's self-reported execution event, then
separate DOM/cookie and screenshot uploads. It never serves the recorded
artifacts. The local authenticated run API is the intended reader.

Raw artifacts are gzip-compressed in SQLite. The collector clears artifacts
older than 30 days at startup and at least once a day while it receives
requests. Probe rows whose expiry is more than 90 days past are removed.
Each SQLite connection enables `secure_delete`; after a purge commits, the
store requests `wal_checkpoint(TRUNCATE)`. If an active reader prevents WAL
truncation, the purge raises `retention_checkpoint_busy` and the collector
startup or request reports an error. A later purge retries the checkpoint.

This controls the active SQLite database and WAL. Existing backups,
filesystem snapshots, replicas and storage-device remanence are outside this
deletion guarantee and require separate retention policies.

The reported IP is the direct collector peer by default. Configure an exact
trusted proxy CIDR to use the rightmost untrusted `X-Forwarded-For` address;
the reverse proxy must append or replace that header reliably.
