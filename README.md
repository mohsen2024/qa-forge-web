# 🛠️ QA Forge: Automotive Intelligence Suite

![Version](https://img.shields.io/badge/version-2.5.0-blue)
![ASIL](https://img.shields.io/badge/ASIL--D-Compliant-success)
![ISO 26262](https://img.shields.io/badge/ISO_26262-Validated-green)
![ISO 21434](https://img.shields.io/badge/ISO_21434-Security_Audit-orange)
![AI](https://img.shields.io/badge/AI--RCA-Streaming-purple)
![RAG](https://img.shields.io/badge/RAG-ChromaDB-teal)
![LLM](https://img.shields.io/badge/LLM-Ollama_%7C_OpenAI_%7C_Anthropic-blueviolet)

**QA Forge** is a professional-grade automotive diagnostic, security, and QA automation platform for the full ISO/OSI stack of modern embedded vehicle systems. It transforms raw network captures (`.pcap`/`.pcapng`), ECU logs, AUTOSAR databases (`.arxml`/`.xml`), Vector DBC files, and CI/CD pipeline definitions into expert-level, session-aware diagnostic intelligence.

> **Architecture:** Python 3.9+ FastAPI backend (async) · Vanilla ES-module SPA frontend · SQLite (via SQLModel) · ChromaDB for vector search · Plotly for in-browser visualisations.

---

## 🧠 Dual-Engine Forensics

QA Forge employs two complementary analysis engines that run together:

| Dimension | **Expert Protocol Audit** | **AI Root Cause Analysis (RCA)** |
| :--- | :--- | :--- |
| **Nature** | Deterministic / Rule-Based | Probabilistic / Heuristic |
| **Logic** | Validates against `protocols.json` — 100+ rules across 14+ protocols (ISO 26262, ISO 14229, AUTOSAR, ISO 13400, IEC 61508) | Uses pluggable LLMs (Ollama / OpenAI / Anthropic) with a token-budgeted context builder |
| **Goal** | Identifies **what** happened (e.g. "UDS Security Access Denied", "ISO-TP STmin Violation") | Explains **why** and suggests remediation (e.g. "Possible rogue diagnostic tool", "Sensor degradation pattern") |
| **Strength** | 100% precision for all standardised protocol violations · ASIL severity mapping | Human-readable root cause reports with streaming token output |
| **Specialisation** | Rule engine supports `pattern_match`, `threshold`, `state_machine`, `timeout`, `sequence`, `count_window` logic types | Optional `qa-audit-expert` Ollama persona trained via the built-in RAG pipeline |

---

## 🚀 The 8 Pillars of QA Forge

### 1. 📡 Automotive PCAP Analyzer
**The forensic heart of the suite.** Performs Deep Packet Inspection (DPI) on PCAP/PCAPNG captures up to 50 000 packets (configurable).

#### Protocol Coverage (Layer 2 → Layer 7)
| Layer | Protocols |
|:---|:---|
| L2 | CAN, CAN-FD, LIN, FlexRay, Ethernet (802.1Q VLAN), ARP, MACsec (802.1AE), TSN (802.1Qbv) |
| L3 | IP, ICMP, IPsec (ESP/AH), ISAKMP/IKEv2 |
| L4 | TCP, UDP |
| L5–L6 | TLS/DTLS (cipher-suite inspection), PTP/IEEE-1588v2 (jitter audit) |
| L7 | SOME/IP · SOME/IP-SD, DoIP (ISO 13400), UDS (ISO 14229), SecOC, XCP |

#### Analysis Capabilities
- **Jitter & Cycle-Time Audit** — sub-millisecond timing drift detection on cyclic messages (CAN, PTP sync intervals).
- **ISO-TP (ISO 15765-2) Reassembly** — stateful STmin, BlockSize (BS), and flow-control sequence validation. Detects incomplete multi-frame messages and buffer timeouts.
- **UDS State Machine** — tracks Default / Extended / Programming diagnostic sessions and security unlock sequences. Detects session confusion and brute-force seed/key attempts.
- **DoIP (ISO 13400) Routing** — validates Routing Activation Request/Response sequences, entity status, and vehicle identity.
- **SecOC Integrity Audit** — validates PDU MAC fields, replay counters, and freshness values against AUTOSAR SecOC specifications.
- **MACsec (802.1AE) Verification** — checks EtherType (0x88E5), ICV presence, and cipher-suite consistency.
- **SOME/IP Service Discovery** — tracks Offer/Find service sequences, malformed SD entries, and endpoint mismatches.
- **CAN-FD Compliance** — validates DLC vs data-length tables, BRS/ESI bit conformance per ISO 11898-1.
- **ASIL Severity Mapping** — every finding is automatically tagged QM / ASIL-A / ASIL-B / ASIL-C / ASIL-D using a protocol-and-severity heuristic.
- **ARXML/DBC Signal Injection** — attach an ARXML or DBC database to decode raw CAN IDs into named ECU signals, enabling cross-layer correlation (e.g. map a DoIP fault to a specific ECU name).
- **AIS Score** — Automotive Integrity Score (0–100) computed per session from finding severity distribution.
- **SSE Streaming RCA** — AI root-cause text streamed token-by-token to the browser via `text/event-stream`, eliminating long blank waits.
- **Packet Inspector** — interactive hex dump + field-decoded view for any selected packet.
- **Conversation Matrix** — groups packets into bilateral flows for connection-level analysis.
- **Full-Stack Endpoint** — single `/api/pcap/analyze-full-stack` call combines PCAP + ARXML + CI/CD pipeline in one ISO-21434 compliance pass.

---

### 2. 🤖 AI Test Case Generator
Generate high-coverage, ASIL-annotated test vectors using LLMs, augmented by a RAG knowledge base of automotive standards and past patterns.

- **Input sources:** OpenAPI/Swagger specs, plain-text requirement descriptions, attached source-code files, or freeform natural language.
- **Output frameworks:** pytest, Robot Framework, CAPL (CANalyzer), or custom JSON.
- **ASIL-level parameter** — constrains the LLM to generate tests appropriate for the selected integrity level (QM, ASIL-A … ASIL-D).
- **RAG augmentation** — retrieves relevant chunks from `protocols.json` and any indexed knowledge documents before building the LLM prompt, grounding outputs in real automotive standards.
- **Background job model** — generation runs as a persisted DB-backed job; the frontend polls `/api/test-gen/job/{id}` so the browser never blocks on a long inference run.
- **Hard timeout** — `ThreadPoolExecutor` wraps the LLM call with a configurable wall-clock timeout so hung model calls never leave a job in "running" state permanently.

---

### 3. 📉 Regression Suite
Compare diagnostic traces across firmware versions to catch quality regressions.

- Upload two PCAP, log, or structured JSON result files and get a **diff** of findings.
- Detects **"Zero Findings" regressions** — cases where critical alerts present in a baseline build silently disappear in a newer build.
- Uses `deepdiff` under the hood for structured comparison.

---

### 4. 🔍 Log Anomaly Detector
Analyse raw ECU / system `.log` or `.txt` files using entropy-based risk scoring.

- **Pattern Engine** — multi-regex rule set for crash signatures, assert failures, stack overflows, watchdog resets, memory errors, and OEM-specific error codes.
- **Entropy Scoring** — each log line receives an anomaly score; lines are ranked and deduplicated.
- **Drain3 Clustering** — log templates are mined using the Drain3 algorithm, grouping structurally similar lines into incident clusters.
- **Incident Correlation** — nearby anomalies within a configurable time window (`log_cluster_window_s`) are grouped into correlated incidents.
- **AI Expert Insight** — top-N anomalies are fed to the LLM for a plain-English diagnosis.
- **Background task model** — identical async polling pattern as Expert Audit (202 Accepted → poll `/api/log-anomaly/analyze/status/{task_id}`).
- Session incidents are persisted and included in subsequent Expert Audit reports.

---

### 5. 🗺️ Coverage Visualiser
Dual-mode test coverage analysis:

#### Mode A — Software Test Coverage (Cobertura XML)
- Accepts `coverage.xml` produced by `pytest-cov` / `coverage.py`.
- **Treemap Visualisation** — Plotly interactive treemap of package → module → line coverage, colour-coded by hit rate.
- **Gap Analysis** — ranked table of modules with the lowest coverage, sortable by uncovered lines.
- **ASIL Gap Report** — `/api/coverage/asil-gaps` endpoint. Safety-critical modules (braking, steering, airbag, ECU control) are auto-tagged **ASIL-D**; powertrain/gateway modules **ASIL-B**; all others **QM**. Returns per-ASIL uncovered line counts for ISO 26262 argument construction.

#### Mode B — Signal-Level Coverage (ARXML-backed)
- Requires an active ARXML catalogue in the session.
- Correlates live PCAP traffic against the signal database to identify **Ghost Signals** (signals present in the DB but never seen on the bus) and **Orphan Packets** (traffic with no matching database entry).
- Generates a diagnostic coverage heatmap and traceability status per ECU.

---

### 6. 🛡️ Expert Audit (Deep Stack Pipeline)
The end-to-end **stateful full-pipeline** audit that chains all tools into a single orchestrated run.

**Input:** PCAP file (required) + ARXML/DBC database (optional) + log files (optional) + freeform requirements text.

**Pipeline stages (with progress tracking):**
1. **DB Injection** — parse ARXML or DBC to build signal context (async, thread-pool offloaded).
2. **PCAP Deep Inspection** — full rule engine + ISO-TP reassembly + UDS state machine + SecOC + MACsec + DoIP routing validation.
3. **Log Analysis** — entropy scoring + Drain3 incident clustering on any attached log files.
4. **AI RCA** — token-budgeted context builder selects the most impactful findings + offending packets, builds a structured LLM prompt, and streams the expert analysis.
5. **Traceability Mapping** — links each finding to the originating requirement text.
6. **Report Generation** — produces downloadable PDF and HTML reports.
7. **RAG Staging** — completed audits can be staged for RAG training with a single click.

**Background task model:**
- `POST /api/expert-audit/run` → returns `task_id`
- `GET /api/expert-audit/status/{task_id}` → live `progress` (0–100 %) + `step_label`
- Supports up to 5 concurrent tasks (configurable); 429 returned when the cap is reached.
- Automatic stale-task eviction with a 1-hour TTL.
- Upload size limit enforced server-side (default 500 MB).

---

### 7. 🗄️ ARXML & FIBEX Explorer
Central management tool for AUTOSAR system descriptions.

- Accepts `.arxml` / `.xml` AUTOSAR system description files and `.dbc` Vector CAN database files.
- Parses the complete physical network topology: ECUs, I-PDUs, signals, clusters, and frames.
- Outputs a JSON graph payload rendered as an interactive network diagram in the browser.
- The parsed catalogue is **session-persistent** — once uploaded, every other tool (PCAP, Expert Audit, Coverage Viz) automatically inherits the signal context for cross-layer correlation.

---

### 8. 🔁 CI/CD Pipeline Security Analyzer (ISO 21434)
Security audit of GitHub Actions, GitLab CI, and CircleCI YAML pipeline definitions.

**Checks performed:**
- **Hardcoded secret detection** — regex scan for plaintext credentials, API keys, tokens, and passwords not wrapped in secrets managers.
- **Remote Code Execution** — flags `curl | sh` / `curl | bash` patterns.
- **Unpinned Docker/Action images** — enforces SHA or specific-tag pinning (no `latest`).
- **Interactive sudo** — flags un-flagged `sudo` invocations inside runners.
- **Structural topology** — extracts job graph with runner labels and step counts.
- Severity: CRITICAL / HIGH / MEDIUM / WARNING.
- Results are injected into the PCAP full-stack analysis for an ISO-21434 holistic compliance pass.

---

## 🧬 RAG (Retrieval-Augmented Generation) Knowledge Engine

QA Forge ships a complete, self-contained RAG pipeline powered by **ChromaDB** (local persistent vector store) and Ollama embeddings.

### Collections
| Collection | Content | Used by |
|:---|:---|:---|
| `audit_rules_v1` | All rules from `protocols.json` — chunked by protocol | Expert Audit RCA, Log Anomaly |
| `testgen_kb_v1` | Automotive QA knowledge docs + past test patterns | AI Test Case Generator |

### Training Workflow
1. Run an Expert Audit or Log Anomaly analysis.
2. Click **"Stage for Training"** — findings are queued in the SQLite training table.
3. Optionally upload PDF/Markdown documents (`/api/rag/training/stage-document`) — ISO 26262, AUTOSAR specs, OEM handbooks.
4. Click **"Build Index"** — `POST /api/rag/training/build` re-indexes `protocols.json`, ingests `knowledge_docs/`, and embeds all staged queue items.
5. All subsequent AI calls now retrieve from the enriched knowledge base.

### Expert Model Specialisation
A dedicated `qa-audit-expert` Ollama persona (Modelfile) can be created from the Settings panel. Once built, this model is automatically preferred for all RCA and test generation calls.

---

## 📊 Reporting Engine

All tools produce downloadable reports via `POST /api/reports/generate`.

| Format | Output |
|:---|:---|
| **PDF** | Professional FPDF2-generated report with findings table, severity badges, AI RCA section, and traceability matrix |
| **HTML** | Jinja2-templated standalone HTML with inline styling; rendered Markdown for LLM-generated sections |

Reports are served from `/api/reports/download/{filename}` and persisted in the `output/` directory.

---

## ⚙️ Architecture & Configuration

### Tech Stack
| Layer | Technology |
|:---|:---|
| **Backend API** | FastAPI 0.110+ with async lifespan, SSE streaming, background tasks |
| **Database** | SQLite via SQLModel; WAL mode; job and session tables |
| **Vector Store** | ChromaDB (local persistent) + Ollama `nomic-embed-text` embeddings |
| **LLM Integration** | Ollama (local), OpenAI (cloud), Anthropic (cloud) — unified `BaseLLMClient` abstraction |
| **PCAP Parsing** | Scapy |
| **ARXML/DBC** | lxml (ARXML), cantools (DBC) |
| **Log Analysis** | Drain3, scikit-learn, numpy |
| **Visualisation** | Plotly (server-side data, browser-side render) |
| **Reporting** | FPDF2 (PDF), Jinja2 (HTML), markdown (Markdown→HTML) |
| **Frontend** | Vanilla ES Modules, `app_main.js` orchestrator, per-tool manager modules, single `renderer.js` |

### Environment Variables (`.env` with `QAF_` prefix)

| Variable | Default | Description |
|:---|:---|:---|
| `QAF_LLM_PROVIDER` | `ollama` | `ollama` \| `openai` \| `anthropic` |
| `QAF_LLM_MODEL` | `mistral:7b` | Model tag for Ollama; ignored for cloud providers |
| `QAF_LLM_BASE_URL` | `http://localhost:11434` | Ollama base URL |
| `QAF_OPENAI_API_KEY` | _(empty)_ | OpenAI API key |
| `QAF_ANTHROPIC_API_KEY` | _(empty)_ | Anthropic API key |
| `QAF_LLM_TIMEOUT` | `900.0` | Max seconds per LLM inference call |
| `QAF_LLM_MAX_RETRIES` | `2` | Retries on timeout/connection error |
| `QAF_MAX_UPLOAD_MB` | `500` | Max file upload size |
| `QAF_MAX_PCAP_PACKETS` | `50000` | Packet cap per PCAP analysis |
| `QAF_MAX_ACTIVE_TASKS` | `5` | Max concurrent Expert Audit tasks |
| `QAF_TASK_TTL_S` | `3600` | Seconds before completed tasks are evicted |
| `QAF_LOG_LEVEL` | `INFO` | Logging verbosity |
| `QAF_ALLOWED_ORIGINS` | _(empty)_ | Comma-separated extra CORS origins for production |

### Rotating Log Files
Structured logs are written to `logs/audit.log` with 10 MB rotation and 3 backup files. The old `audit_log.txt` and `audit_debug.log` in the project root are superseded and can be removed.

---

## 🚀 Getting Started

### Prerequisites
- **Python 3.9+**
- **Ollama** (for local AI features) — download from [ollama.com](https://ollama.com)
  ```powershell
  ollama pull mistral:7b          # or any supported model
  ollama pull nomic-embed-text    # required for RAG embeddings
  ```
- **SSL Certificates** — self-signed for local development (generated automatically by `start_qa_forge.bat`)

### Installation

```powershell
# 1. Clone
git clone https://github.com/your-org/qa-forge-web.git
cd qa-forge-web

# 2. Virtual environment
python -m venv venv
.\venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) Generate self-signed TLS certs
python generate_certs.py
```

### Running the Application

```powershell
.\start_qa_forge.bat
```

Navigate to **`https://127.0.0.1:8000`**.

> **Note:** Accept the self-signed certificate warning in your browser on first launch. Click *Advanced → Proceed to 127.0.0.1*.

---

## 🛠️ Advanced Configuration

### Updating Diagnostic Rules (Zero-Code)
All protocol validation rules live in the centralized knowledge base:
**`backend/knowledge/protocols.json`**

Rules support the following logic types:

| Logic Type | Description |
|:---|:---|
| `pattern_match` | Match a packet field against an expected value or regex |
| `threshold` | Trigger when a numeric value exceeds a limit |
| `state_machine` | Validate ordered protocol state transitions |
| `timeout` | Trigger when a response doesn't arrive within a configured window |
| `sequence` | Validate that specific messages appear in a required order |
| `count_window` | Rate-based detection (e.g. ICMP flood within N seconds) |

**Example — LIN Sync Error (LIN_V001):**
```json
{
  "id": "LIN_V001",
  "logic": "pattern_match",
  "params": { "field": "sync_byte", "expected": "0x55", "negate": true },
  "severity": "ERROR",
  "asil": "ASIL-B"
}
```

After editing `protocols.json`, click **Settings → Re-Index Protocols** (or `POST /api/rag/training/ingest-protocols`) to update the RAG knowledge base without a full re-index.

### RAG Knowledge Base
Drop PDF or Markdown documents (ISO 26262 excerpts, OEM handbooks, AUTOSAR specs) into `backend/rag/knowledge_docs/`. They will be ingested on the next **Build Index** run.

---

## 📁 Project Layout

```
qa-forge-web/
├── backend/
│   ├── core/              # Shared services (LLM client, config, prompts, reporting, session)
│   ├── knowledge/         # protocols.json — the central rule knowledge base
│   ├── rag/               # RAG pipeline (embedder, chunker, vector store, training manager)
│   │   ├── ingestion/     # PDF + protocol ingestion pipelines
│   │   └── knowledge_docs/# Drop your PDF/MD docs here for RAG ingestion
│   ├── routers/           # FastAPI route handlers (one per tool)
│   └── tools/
│       ├── ai/            # Ollama manager, RCA analyser
│       ├── arxml_fibex/   # ARXML & DBC parser / signal decoder
│       ├── automotive_pcap/ # PCAP reader, expert engine, ISO-stack, rule interpreter
│       ├── cicd_analyzer/ # CI/CD pipeline linter
│       ├── coverage_viz/  # Coverage XML parser + Plotly visualiser
│       ├── log_anomaly/   # Drain3-based log detector
│       └── regression_builder/ # Regression diff engine
├── frontend/
│   ├── index.html         # SPA shell (sidebar, modals, script tags)
│   └── static/
│       ├── css/index.css  # Single-file design system (CSS custom properties)
│       └── js/
│           ├── app_main.js        # ES Module entry point
│           └── modules/
│               ├── api/client.js  # Fetch wrapper
│               ├── ui/renderer.js # All HTML template functions
│               └── managers/      # Per-tool logic (pcap, settings, expert_audit, …)
├── tests/                 # pytest test suite
├── requirements.txt       # Python dependencies
├── start_qa_forge.bat     # Windows one-click launcher
└── generate_certs.py      # Self-signed TLS certificate generator
```

---

## 🧪 Testing

```powershell
# Activate venv first
pytest tests/ -v
```

The test suite covers PCAP parsing, rule-engine logic, ARXML signal decoding, log anomaly detection, and API endpoint smoke tests.

---

## 🌟 Why QA Forge?

| Capability | Detail |
|:---|:---|
| **Zero-Code Scalability** | Add new OEM UDS services, LIN frames, or SOME/IP methods via JSON — no Python required |
| **Forensic Precision** | Full stateful tracking: ISO-TP reassembly, UDS session state, DoIP routing activation, SecOC replay counters |
| **Security-First** | Validates MACsec integrity, IPsec key exchange (ISAKMP/IKEv2), SecOC MAC matching, CI/CD pipeline supply-chain security |
| **AI-Augmented** | Three LLM providers, streaming RCA, RAG-grounded test generation, self-improving expert model |
| **Standards Coverage** | ISO 26262, ISO 14229 (UDS), ISO 13400 (DoIP), ISO 15765 (ISO-TP), ISO 21434, AUTOSAR, IEC 61508 |
| **Production-Hardened** | Async background tasks, rotating logs, upload size limits, task concurrency cap, filename sanitisation, CORS config |

---

*QA Forge — Automotive Intelligence Suite. Built for the exacting standards of modern vehicle software engineering.*
