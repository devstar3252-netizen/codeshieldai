# 🔐 Shift-Left Security Guardian

**AI Agent for Secure PR Review in SAP Extension Lifecycle**

## 🎯 Problem Statement

Developers push PRs with hardcoded credentials, SQL injection risks, unsafe API usage, misconfigured destinations, insecure headers, etc. Security review happens late → delays, rework, production risks.

### Our Solution

An intelligent multi-agent system that:
- ✅ Triggers on Pull Request
- ✅ Analyzes code for security vulnerabilities
- ✅ Auto-rewrites vulnerable code
- ✅ Generates secure patches
- ✅ Adds compliance explanations
- ✅ Comments back on PR with actionable insights

**This is a FORCE MULTIPLIER for security automation.**

---

## 🏗️ Architecture

```
GitHub PR Trigger
        ↓
Cloud Function / Cloud Run
        ↓
Shift-Left Security Agent (Google ADK)
        ↓
Multi-Agent Workflow:
    1. Code Analyzer Agent
    2. Vulnerability Classifier Agent
    3. Secure Refactor Agent
    4. Compliance Reporter Agent
        ↓
PR Comment + Patch File
        ↓
BigQuery (Audit Logs)
```

---

## 🧠 Multi-Agent System

### Agent 1: Code Analyzer Agent
**Purpose:** Detect security vulnerabilities
- Hardcoded credentials
- SQL Injection
- XSS, Command Injection
- Insecure deserialization
- Missing input validation
- Unsafe logging
- Insecure SAP RFC destinations

### Agent 2: Vulnerability Classifier
**Purpose:** Map vulnerabilities to compliance standards
- OWASP Category
- CWE ID
- SAP Secure Coding Guidelines
- CVSS Score Estimation

### Agent 3: Secure Refactor Agent
**Purpose:** Auto-rewrite vulnerable code
- Rewrites vulnerable sections
- Maintains business logic
- Ensures code compiles
- Follows SAP coding standards

### Agent 4: Compliance Reporter Agent
**Purpose:** Generate actionable reports
- Human-readable explanations
- Severity summaries
- Mitigation suggestions
- Risk impact analysis

---

## 📁 Project Structure

```
shift-left-security-guardian/
├── .github/
│   └── workflows/
│       └── security-guardian.yml   ← GitHub Actions PR trigger
├── agents/
│   ├── code_analyzer_agent.py
│   ├── vulnerability_classifier_agent.py
│   ├── secure_refactor_agent.py
│   └── compliance_reporter_agent.py
├── tools/
│   ├── static_code_scanner.py
│   ├── ast_parser.py
│   └── github_integration.py
├── orchestrator/
│   └── security_guardian.py
├── scripts/
│   └── scan_pr.py                  ← PR scanner (called by Actions)
├── api/
│   └── server.py                   ← FastAPI webhook server (optional)
├── demo/
│   ├── vulnerable_code_samples/
│   └── demo_script.md
├── config/
│   └── config.yaml
├── tests/
│   └── test_agents.py
├── requirements.txt
└── README.md
```

---

## 🚀 Quick Start

### Prerequisites
```bash
pip install google-cloud-aiplatform
pip install google-genai
pip install fastapi uvicorn
pip install python-dotenv
```

### Local Demo
1. Clone the repository
2. Copy `.env.example` → `.env` and fill in your keys
3. Run the orchestrator:
```bash
python orchestrator/security_guardian.py
```

---

## ⚡ GitHub Actions — Auto-Scan on PRs

The agent automatically scans every Pull Request for security
vulnerabilities via **GitHub Actions**.

### One-Time Setup

1. **Add a secret** in your repo → *Settings → Secrets and variables → Actions*:

   | Secret Name      | Description                              |
   |------------------|------------------------------------------|
   | `GEMINI_API_KEY`  | Your Google Gemini / AI Studio API key   |

   > `GITHUB_TOKEN` is automatically provided by GitHub Actions.

2. **Push / merge** the `.github/workflows/security-guardian.yml` file to the `main` branch.

3. That's it! Every future PR will trigger the scan.

### What Happens on a PR

```
PR opened / updated
       ↓
GitHub Actions triggers security-guardian.yml
       ↓
scripts/scan_pr.py scans every changed source file
       ↓
Multi-Agent Pipeline:
  1. Code Analyzer Agent     → detects vulnerabilities
  2. Vulnerability Classifier → maps to OWASP / CWE / CVSS
  3. Secure Refactor Agent   → generates safe rewrites
  4. Compliance Reporter     → builds the report
       ↓
Results posted as:
  • PR comment with full report
  • GitHub Check Run (pass / fail)
  • Downloadable scan artifacts
       ↓
PR is blocked if critical / high-severity issues found
```

---

## 🎯 Key Features

✅ **Multi-Agent Architecture** - Specialized agents for different security tasks
✅ **Hybrid AI + Static Analysis** - Best of both worlds
✅ **Compliance Mapping** - OWASP, CWE, SAP Guidelines
✅ **Secure Auto-Refactor** - Intelligent code rewriting
✅ **Enterprise Logging** - BigQuery integration
✅ **Risk Scoring** - Quantifiable security metrics
✅ **SAP Lifecycle Integration** - Built for SAP BTP Extensions

---

## 📊 Enterprise Enhancements

### 1. Risk Scoring Engine
```
Risk Score = (Severity × Exploitability × Exposure)
```

### 2. BigQuery Logging
Tracks:
- PR ID, Developer, Vulnerability Type
- Severity, Fix Applied, Time Saved

### 3. False Positive Reduction
- Confidence thresholds
- Dual-agent agreement
- Confidence scoring

### 4. Auto-Approval Mode
Auto-approve PRs with only low-risk issues and all fixes applied

---

## 🧪 Demo Scenario

1. Push vulnerable PR with:
   - Hardcoded password
   - SQL injection
   - Missing HTTPS verification
   - Insecure token logging

2. Trigger Security Guardian

3. Watch it:
   - Analyze vulnerabilities
   - Generate secure patches
   - Add PR comments
   - Log to BigQuery

---

## 🏆 Winning Pitch

> "We moved security from audit time to coding time.
> Every pull request is now protected by an AI Security Architect."

---

## 📅 Development Timeline

- **Day 1:** PR trigger + Single agent analyzer
- **Day 2:** Refactor agent + Structured JSON
- **Day 3:** Compliance mapping + Risk scoring
- **Day 4:** BigQuery logging + Demo polish

---

## 🎓 Technologies Used

- Google ADK (Agent Development Kit)
- Gemini AI
- Vertex AI
- FastAPI
- BigQuery
- GitHub API

---

## 📄 License

MIT License

---

## 👥 Team

Built for SAP Hackathon 2025

