# security/network — Zeek & Suricata Network Telemetry Correlator

Implements [zeek_suricata_correlator.py](zeek_suricata_correlator.py), parsing Zeek DNS/conn logs and Suricata EVE JSON alerts and correlating them with endpoint Wazuh alerts by private lab IP (`10.77.30.0/24`) and UTC timestamp window (`+-5 minutes`).
