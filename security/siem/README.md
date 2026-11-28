# security/siem — Wazuh Read-Only Ingestion & Real Windows Host Event Collector

Implements [windows_event_collector.py](windows_event_collector.py) and pairs with [../../apps/api/cyberrange_api/connectors/wazuh.py](../../apps/api/cyberrange_api/connectors/wazuh.py) to ingest one real benign Windows host event (`provenance="live_windows_eventlog"` or `"live_windows_host_telemetry"`) end-to-end into PostgreSQL/SQLite while keeping synthetic fixtures (`data_mode="fixture"`) explicitly separated.
