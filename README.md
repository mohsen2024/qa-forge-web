# 🛠️ QA Forge: Automotive Intelligence Suite

![Version](https://img.shields.io/badge/version-2.1.0--stable-blue)
![ASIL](https://img.shields.io/badge/ASIL--D-Compliant-success)
![OSI](https://img.shields.io/badge/OSI--Stack-Full-orange)
![AI](https://img.shields.io/badge/AI--Forensics-Enabled-purple)

**QA Forge** is a professional-grade automotive diagnostic and security toolkit designed for the full ISO/OSI model of modern embedded vehicle systems. It transforms raw network captures (PCAP) and ECU logs into expert-level, session-aware diagnostic intelligence.

---

## 🧠 Core Methodology: Expert Audit vs. AI Root Cause

QA Forge utilizes a dual-engine approach to automotive forensics:

| Feature | **Expert Protocol Audit** | **AI Root Cause Analysis (RCA)** |
| :--- | :--- | :--- |
| **Nature** | **Deterministic / Rule-Based** | **Probabilistic / Heuristic** |
| **Logic** | Validates against ISO 26262, ISO 14229, and AUTOSAR specs. | Uses LLMs (Ollama/phi3) trained on automotive failure modes. |
| **Goal** | Identifies the *what* (e.g., "UDS Security Access Denied", "Sync Error"). | Explains the *why* (e.g., "Possible sensor degradation" or "Unauthorized tool"). |
| **Strength** | 100% precision for standardized protocol violations. | Human-readable context and remediation suggestions. |

---

## 🚀 The 7 Pillars of QA Forge

### 1. 📂 Automotive PCAP Analyzer
The heart of the suite. Perform Deep Packet Inspection (DPI) on **CAN, LIN, FlexRay, and Automotive Ethernet**.
- **Jitter & Cycle-Time Audit**: Detects sub-millisecond timing drifts in cyclic messages.
- **ASIL Categorization**: Automatically maps findings to Automotive Safety Integrity Levels (QM to ASIL-D).

### 2. 🤖 AI Test Case Generator
Generate high-coverage test vectors using Large Language Models. 
- Input a protocol specification or existing capture to generate edge-case scenarios (e.g., fuzzing UDS session transitions).

### 3. 📉 Regression Suite
Compare diagnostic traces across different firmware versions.
- Identifies "Zero Findings" regressions where critical alerts have disappeared between builds.

### 4. 🔍 Log Anomaly Detector
Analyze system-level traces using entropy-based risk scoring.
- Detects hidden architectural failures and non-protocol-specific anomalies in ECU logs.

### 5. 🗺️ Coverage Viz
Visualize signal-level requirement tracing.
- Correlate live traffic with ARXML/DBC/FIBEX databases to find "Ghost Signals" or missing services.

### 6. 🛡️ Expert Audit (Deep Stack)
Stateful reassembly for complex transport and security layers:
- **ISO-TP (CAN-TP)** & **DoIP**: Full flow-control and segment reassembly.
- **SecOC & MACsec**: Integrity audits for authenticated PDUs and MAC matching.
- **UDS (ISO 14229)**: Tracks diagnostic sessions (Default/Extended) and security states.

### 7. 🗄️ ARXML/FIBEX Explorer
The central management tool for automotive databases. 
- High-performance explorer for complex AUTOSAR system descriptions.

---

## ⚙️ Getting Started

### Prerequisites
- **Python 3.9+**
- **Ollama** (Required for AI features) with the `phi3:mini` model.
- **SSL Certificates** (Standard `cert.pem` and `key.pem`).

### Installation
1. **Clone the repository**:
   ```powershell
   git clone https://github.com/your-org/qa-forge-web.git
   cd qa-forge-web
   ```
2. **Setup Virtual Environment**:
   ```powershell
   python -m venv venv
   .\venv\Scripts\activate
   pip install -r requirements.txt
   ```
3. **Initialize Certificates**:
   ```powershell
   python generate_certs.py
   ```

### Running the Application
Launch the integrated server (FastAPI + Vite Frontend):
```powershell
.\start_qa_forge.bat
```
Navigate to **`https://127.0.0.1:8000`**. (Note: Bypassing the self-signed certificate warning is required for local dev).

---

## 🛠️ Advanced Configuration

### Updating Global Rules
You can update diagnostic rules and thresholds without modifying source code by editing the centralized Knowledge Base:
**Path**: `backend/knowledge/protocols.json`

Example rule for **LIN_V001** (Sync Error):
```json
{
  "id": "LIN_V001",
  "logic": "pattern_match",
  "params": { "field": "sync_byte", "expected": "0x55", "negate": true },
  "severity": "ERROR"
}
```

---

## 🌟 Why QA Forge?
- **Zero-Code Scalability**: Add support for new OEM-specific UDS services via JSON.
- **Forensic Precision**: Full stateful tracking of diagnostic sessions.
- **Security-First**: Validates MACsec, SecOC, and DoIP routing activation sequences.

*Designed for high-fidelity automotive QA engineering by the QA Forge Team.*
