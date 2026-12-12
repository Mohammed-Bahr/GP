# INTEGRATION GUIDE — Autonomous SOC Platform

> How to connect external systems and the Cyber Range.

---

## Cyber Range Integration

The Cyber Range is a **separate repository/deployment**. The SOC integrates only through
a versioned `RangeAdapter` contract. The SOC does **not** build or run the Cyber Range.

### Supported Integration Modes

| Mode | Description |
|------|-------------|
| `dataset_import` | Range exports static JSON scenario/ground-truth files for offline replay |
| `poll` | SOC polls range API for events |
| `webhook` | Range pushes events via HTTP webhook to SOC |
| `range_api` | SOC polls range API endpoints |
| `wazuh_forward` | Range forwards Wazuh alerts to SOC |

### Contract

Versioned JSON schemas under `config/schemas/range_contract/v1.json`.

- Version negotiation: SOC declares supported contract versions; mismatches fail closed.
- Ground truth stays in the range/evaluation system; never fed to live detection or LLM.
- Contract version `1.0` is currently supported.

### Supported Range Sources

The SOC can ingest from the following range sources:

| Source Type | Description | Example Systems |
|-------------|-------------|-----------------|
| `static_json` | Static JSON/JSONL dataset export | Range export files |
| `webhook` | HTTP webhook from range | Range webhook endpoint |
| `api_poll` | API polling from range | Range API endpoints |
| `file_tail` | File tailing from range exports | Range export files |
| `stream` | Live stream from range | Range event stream |

### Integration Steps

1. **Configure the range profile**: Use `config/profiles/range.yaml` as a template.
2. **Configure range endpoint**: Set `config.profiles.range.range.base_url` to the range API endpoint.
3. **Configure authentication**: Set `${env:SOC_RANGE_API_KEY}` if authentication is required.
4. **Configure sources**: Add range sources to `config/profiles/range.yaml` under `range.sources`.
5. **Start the SOC**: Run `soc ingest --source range --source-id <source-id>` to start ingesting.

### Example Configuration

```yaml
# config/profiles/range.yaml
range:
  enabled: true
  base_url: "${env:SOC_RANGE_API_URL}"
  api_key_env: "SOC_RANGE_API_KEY"
  contract_version: "1.0"
  sources:
    - name: "win-01"
      source_type: "windows_event_log"
      endpoint: "${env:SOC_RANGE_WIN_01_ENDPOINT}"
      enabled: true
    - name: "ubuntu-01"
      source_type: "syslog"
      endpoint: "${env:SOC_RANGE_UBUNTU_01_ENDPOINT}"
      enabled: true
    - name: "suricata-01"
      source_type: "suricata_eve"
      endpoint: "${env:SOC_RANGE_SURICATA_01_ENDPOINT}"
      enabled: true
    - name: "wazuh-manager":
      source_type: "wazuh_alert"
      endpoint: "${env:SOC_RANGE_WAZUH_ENDPOINT}"
      enabled: true
```

### Range Sources

The following range sources are supported:

| Source Type | Description | Example Systems |
|-------------|-------------|-----------------|
| `windows_event_log` | Windows Event Logs | Windows 10/11 with WinRM |
| `syslog` | Linux syslog | Ubuntu 22.04, etc. |
| `auditd` | Linux auditd | Ubuntu 22.04 |
| `webhook` | HTTP webhook | Range webhook endpoint |
| `syslog` | Syslog | Various sensors |
| `cef` | CEF format | Various sensors |
| `leef` | LEEF format | Various sensors |
| `csv` | CSV bundles | Various exports |
| `json` | JSON bundles | Various exports |

### Example: Connecting to the Range

```bash
# Configure the range endpoint
export SOC_RANGE_API_URL=http://range:8080
export SOC_RANGE_API_KEY=your-api-key

# Start the SOC with range integration
soc ingest --source range --source-id win-01 --profile range
```

### Ground Truth Isolation

Ground truth from the Cyber Range is kept separate from live detection and LLM processing:
- Ground truth data is stored separately and used only for evaluation
- Live detection uses SOC-detected events only
- LLM reasoning uses evidence bundles, not ground truth

### Threat Intelligence

Local-first: bundled STIX/CSV bundles with a versioned offline cache. Optional MISP or remote providers via `ThreatIntelProvider` adapters. Remote unavailability never blocks processing.

### Response Targets

Controlled playbook integrations only (dry-run by default):
- Firewall (IP block, firewall rules)
- EDR (endpoint isolation, process termination)
- IAM (account disable, credential rotation, session revocation)
- Ticketing (create ticket)
- File quarantine

Each target is a `ResponseAction` adapter behind the decision + approval gate.

### LLM Providers

Local or remote OpenAI-compatible endpoints, selected by config alias. No hardcoded endpoints or keys.

### Health & Capability Discovery

Every adapter declares `health()` and `capabilities()` so the runtime can degrade safely when an external system is unavailable.

## Supported Live Transports

The following transports are supported for live ingestion:
- Static JSON/JSONL dataset import
- HTTP webhook ingestion
- File tailing (syslog, etc.)
- API polling
- Queue-based streaming (planned)
- Wazuh integration
