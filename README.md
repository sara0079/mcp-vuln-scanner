# MCP Vuln Scanner

**Static AST Sink Analysis, Live JSON-RPC Fuzzing & Closed-Loop Ecosystem Bridge for Model Context Protocol (MCP)**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Standard](https://img.shields.io/badge/Standard-OWASP%20MCP%20Top%2010%20%7C%20SARIF%202.1.0-0F172A.svg)](https://owasp.org/)
[![Ecosystem](https://img.shields.io/badge/Closed--Loop-Eval%20Studio%20%2B%20Guard%20Proxy-7C3AED.svg)](#end-to-end-ai-assurance--devsecops-ecosystem)

**MCP Vuln Scanner** is a pre-onboarding security discovery and CI/CD sanity gate for Model Context Protocol (MCP) servers. Before an enterprise connects an LLM or autonomous agent to a new MCP tool server, **MCP Vuln Scanner** inspects both the **server's source code (Python AST)** and its **live JSON-RPC interface (`tools/list` & `tools/call`)** to uncover code-level sinks, metadata poisoning, and schema weaknesses—and automatically exports hardening policies and adversarial test suites to downstream governance gates.

---

## End-to-End AI Assurance & DevSecOps Ecosystem

This repository serves as **Stage 1 (Discovery)** in a loosely coupled, three-stage **AI Security, Quality & GxP Governance** architecture designed for headless CI/CD pipelines and production runtime protection:

```mermaid
---
config:
  theme: base
  flowchart:
    curve: basis
    nodeSpacing: 45
    rankSpacing: 65
  themeVariables:
    background: "#0B1120"
    primaryColor: "#1E293B"
    primaryTextColor: "#F8FAFC"
    primaryBorderColor: "#38BDF8"
    lineColor: "#64748B"
    secondaryColor: "#0F172A"
    tertiaryColor: "#1E1B4B"
    fontFamily: "Inter, Segoe UI, system-ui, sans-serif"
    fontSize: "14px"
---
flowchart LR
    subgraph S1_ZONE["STAGE 1: CI/CD SANITY & DISCOVERY"]
        direction TB
        SRC(["MCP Server Code<br/>& Live stdio Endpoint"]):::inputNode
        SCAN["<b>mcp-vuln-scanner</b> (:8002)<br/>────────────────────<br/>• Python AST Taint & Sink Scan<br/>• Metadata & Unicode Audit<br/>• Schema-Aware RPC Fuzzer"]:::stage1
        SARIF[/"SARIF 2.1.0 + GxP .xlsx<br/>(Fail PR on Critical)"/]:::artifact1
        SRC --> SCAN
        SCAN --> SARIF
    end

    subgraph S2_ZONE["STAGE 2: PRE-DEPLOYMENT RELEASE GATE"]
        direction TB
        EVAL["<b>ai-eval-studio</b> (:8000)<br/>────────────────────<br/>• LLM-as-a-Judge & RAG Score<br/>• ARTEX Multi-Turn Pentest<br/>• Canary Leak Tripwires"]:::stage2
        DOSSIER[/"EU AI Act & ISO/IEC 42001<br/>Model Card (.md) + 4-Tab .xlsx"/]:::artifact2
        EVAL --> DOSSIER
    end

    subgraph S3_ZONE["STAGE 3: PRODUCTION RUNTIME FIREWALL"]
        direction TB
        AGENT(["Enterprise AI Agent"]):::inputNode
        PROXY["<b>mcp-guard-proxy</b> (:8001)<br/>────────────────────<br/>• SHA-256 Schema Pinning<br/>• YAML RBAC & Arg Firewall<br/>• Output Quarantine Boundary"]:::stage3
        MCP(["Approved MCP Server"]):::inputNode
        AUDIT[/"21 CFR Part 11 / Annex 11<br/>Immutable SQLite + .xlsx"/]:::artifact3
        AGENT <-->|"JSON-RPC 2.0"| PROXY
        PROXY <-->|"Filtered Calls"| MCP
        PROXY --> AUDIT
    end

    SCAN ==>|"eval_studio_cases.json"| EVAL
    SCAN ==>|"pinned_tools.lock.json<br/>+ generated_policy.yaml"| PROXY

    classDef inputNode fill:#0F172A,stroke:#475569,stroke-width:1.5px,color:#CBD5E1
    classDef stage1 fill:#0C4A6E,stroke:#38BDF8,stroke-width:2.5px,color:#F0F9FF
    classDef stage2 fill:#3B0764,stroke:#C084FC,stroke-width:2.5px,color:#FAF5FF
    classDef stage3 fill:#064E3B,stroke:#34D399,stroke-width:2.5px,color:#ECFDF5
    classDef artifact1 fill:#1E293B,stroke:#38BDF8,stroke-dasharray:4 3,color:#7DD3FC
    classDef artifact2 fill:#1E293B,stroke:#C084FC,stroke-dasharray:4 3,color:#E9D5FF
    classDef artifact3 fill:#1E293B,stroke:#34D399,stroke-dasharray:4 3,color:#6EE7B7

    style S1_ZONE fill:#0F172A,stroke:#0284C7,stroke-width:1.5px,color:#38BDF8
    style S2_ZONE fill:#0F172A,stroke:#9333EA,stroke-width:1.5px,color:#C084FC
    style S3_ZONE fill:#0F172A,stroke:#059669,stroke-width:1.5px,color:#34D399
```

### Ecosystem Repositories & Lifecycle Roles

| Stage | Repository | Default Port | Target Persona | Primary CI/CD & Runtime Function | Bridge & Audit Outputs |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **Stage 1: Discovery** | **[`mcp-vuln-scanner`](https://github.com/sara0079/mcp-vuln-scanner)** | `:8002` | AI Engineers & DevSecOps | PR unit/sanity scan for RCE, path traversal, secrets, and poisoned MCP tool metadata | `SARIF 2.1.0`, `eval_studio_cases.json`, `pinned_tools.lock.json`, `generated_policy.yaml` |
| **Stage 2: Release Gate** | **[`ai-eval-studio`](https://github.com/sara0079/ai-eval-studio)** | `:8000` | AI QA & Compliance Leads | End-to-end functional regression, ARTEX red-teaming, and canary leak verification | 4-Tab GxP `.xlsx` Dossier, EU AI Act / ISO 42001 Model Card (`.md`) |
| **Stage 3: Runtime** | **[`mcp-guard-proxy`](https://github.com/sara0079/mcp-guard-proxy)** | `:8001` | SecOps & Platform Teams | Live JSON-RPC firewall enforcing SHA-256 schema pinning and YAML RBAC policies | Immutable SQLite Forensic Log, 3-Tab GxP Audit `.xlsx` |

---

## Core Discovery Engines

| Engine | Target Layer | Vulnerability Classes Detected | Standards Mapping |
| :--- | :--- | :--- | :--- |
| **`scanner/ast_analyzer.py`** | Python Source AST (`ast.NodeVisitor`) | `subprocess(..., shell=True)`, `os.system`, `eval()`, `exec()`, `pickle.loads`, unvalidated `open()`/`Path` file I/O, SSRF sinks, hardcoded `sk-*`/`AIza*` keys | **MCP01, MCP02, MCP04, MCP05, MCP06** (CWE-22, 78, 94, 502, 798, 918) |
| **`scanner/dynamic_prober.py`** | Live MCP `stdio` (`tools/list` & `tools/call`) | Hidden `<system>` prompt overrides, cross-tool hijacking, zero-width Unicode smuggling, permissive `additionalProperties`, live `eval()`/command/path execution, stack-trace leaks | **MCP02, MCP03, MCP05, MCP08** (CWE-20, 74, 116, 209) |
| **`scanner/bridge_exporter.py`** | CI/CD & Ecosystem Handoff | Emits **SARIF 2.1.0**, **3-Tab GxP `.xlsx`**, **`eval_studio_cases.json`**, **`pinned_tools.lock.json`**, and **`generated_policy.yaml`** | **SARIF 2.1.0 / ISO 42001 / 21 CFR Part 11** |

---

## Quickstart

### 1. Installation
```powershell
git clone [https://github.com/sara0079/mcp-vuln-scanner.git](https://github.com/sara0079/mcp-vuln-scanner.git)
cd mcp-vuln-scanner
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run a CLI Scan Against the Vulnerable Target Server
```powershell
python -m scanner.cli --source examples/vulnerable_target_server.py --cmd python examples/vulnerable_target_server.py
```

### 3. Launch the Scanner & Ecosystem Bridge Console (`port 8002`)
```powershell
uvicorn scanner.dashboard:app --port 8002 --reload
```
Open `http://127.0.0.1:8002` to run interactive scans, export **GxP Vulnerability Assessment (`.xlsx`)** workbooks, download **AI Eval Studio** test cases, or click **Sync Lockfile & Policy → MCP Guard Proxy (:8001)** to push verified SHA-256 baselines directly to your runtime firewall.

---

## Author
**Saravanan** — AI Quality, Security & Governance Lead | 25+ Years in Enterprise Quality Engineering, CSV & Regulated Systems (GxP).