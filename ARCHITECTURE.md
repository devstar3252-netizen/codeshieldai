# 🏗️ Architecture Overview

## Shift-Left Security Guardian - System Architecture

---

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         GitHub Pull Request                      │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             │ Webhook Trigger
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                      FastAPI Web Server                          │
│                    (Webhook Handler)                             │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             │ Initiates Scan
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                  Security Guardian Orchestrator                  │
│                   (Multi-Agent Coordinator)                      │
└────────────────────────────┬────────────────────────────────────┘
                             │
                ┌────────────┼────────────┐
                │            │            │
                ▼            ▼            ▼
┌──────────────────┐  ┌──────────────┐  ┌──────────────────┐
│  Static Scanner  │  │  AST Parser  │  │ Secret Detector  │
│   (Regex-based)  │  │  (Structural)│  │  (Entropy-based) │
└──────────────────┘  └──────────────┘  └──────────────────┘
                             │
                             │ Findings
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Agent 1: Code Analyzer                        │
│                      (Gemini AI)                                 │
│  • Detects vulnerabilities                                       │
│  • Analyzes code patterns                                        │
│  • Generates structured findings                                 │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             │ Vulnerabilities
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│              Agent 2: Vulnerability Classifier                   │
│                      (Gemini AI)                                 │
│  • Maps to OWASP Top 10                                          │
│  • Assigns CWE IDs                                               │
│  • Calculates CVSS scores                                        │
│  • Links SAP guidelines                                          │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             │ Classifications
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│               Agent 3: Secure Refactor Agent                     │
│                      (Gemini AI)                                 │
│  • Rewrites vulnerable code                                      │
│  • Preserves business logic                                      │
│  • Generates secure patches                                      │
│  • Explains changes                                              │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             │ Refactored Code
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│             Agent 4: Compliance Reporter                         │
│                      (Gemini AI)                                 │
│  • Generates reports                                             │
│  • Calculates risk scores                                        │
│  • Creates PR comments                                           │
│  • Provides recommendations                                      │
└────────────────────────────┬────────────────────────────────────┘
                             │
                ┌────────────┼────────────┐
                │            │            │
                ▼            ▼            ▼
┌──────────────────┐  ┌──────────────┐  ┌──────────────────┐
│  GitHub PR       │  │  BigQuery    │  │  Local Files     │
│  Comment         │  │  Logs        │  │  (JSON/Patches)  │
└──────────────────┘  └──────────────┘  └──────────────────┘
```

---

## Component Details

### 1. **GitHub Integration Layer**

**Purpose**: Receive and respond to GitHub events

**Components**:
- Webhook handler (FastAPI)
- GitHub API client (PyGithub)
- Signature verification
- PR diff extraction

**Flow**:
1. Developer pushes PR
2. GitHub sends webhook
3. Server validates signature
4. Extracts PR metadata and diff

---

### 2. **Orchestrator Layer**

**Purpose**: Coordinate multi-agent workflow

**Components**:
- SecurityGuardianOrchestrator
- Agent initialization
- Workflow management
- Result aggregation

**Flow**:
1. Receives code/diff
2. Initializes all agents
3. Coordinates sequential execution
4. Aggregates results
5. Saves outputs

---

### 3. **Detection Tools Layer**

**Purpose**: Deterministic vulnerability detection

**Components**:

**a) Static Code Scanner**
- Regex-based pattern matching
- Detects: hardcoded secrets, API keys, passwords
- Fast, high confidence

**b) AST Parser**
- Abstract Syntax Tree analysis
- Detects: SQL injection, command injection, dangerous functions
- Structural analysis

**c) Secret Detector**
- Entropy-based detection
- Identifies high-entropy strings
- Catches obfuscated secrets

---

### 4. **AI Agent Layer**

**Purpose**: Intelligent analysis and remediation

**Agents**:

#### **Agent 1: Code Analyzer**
- **Input**: Source code
- **Process**: 
  - Uses Gemini AI
  - Analyzes with security context
  - Structured JSON output
- **Output**: List of vulnerabilities with confidence scores

#### **Agent 2: Vulnerability Classifier**
- **Input**: Detected vulnerabilities
- **Process**:
  - Maps to OWASP Top 10 2021
  - Assigns CWE IDs
  - Calculates CVSS scores
  - Links compliance standards
- **Output**: Enhanced vulnerability metadata

#### **Agent 3: Secure Refactor Agent**
- **Input**: Vulnerable code snippets
- **Process**:
  - Rewrites code securely
  - Preserves business logic
  - Follows best practices
  - Generates explanations
- **Output**: Secure code + patches

#### **Agent 4: Compliance Reporter**
- **Input**: All findings and refactors
- **Process**:
  - Calculates risk scores
  - Generates reports
  - Creates PR comments
  - Provides recommendations
- **Output**: Comprehensive report

---

### 5. **Output Layer**

**Purpose**: Deliver results to stakeholders

**Outputs**:

**a) GitHub PR Comment**
- Markdown-formatted
- Vulnerability breakdown
- Risk score
- Remediation steps
- Code examples

**b) BigQuery Logs**
- Audit trail
- Metrics tracking
- Trend analysis
- Compliance records

**c) Local Files**
- JSON reports
- Patch files
- Detailed logs

---

## Data Flow

```
1. PR Created
   ↓
2. Webhook → FastAPI Server
   ↓
3. Extract PR Diff
   ↓
4. Orchestrator Initialized
   ↓
5. Static Tools Scan (parallel)
   ├─ Static Scanner
   ├─ AST Parser
   └─ Secret Detector
   ↓
6. Agent 1: Analyze Code
   ↓
7. Agent 2: Classify Vulnerabilities
   ↓
8. Agent 3: Refactor Code
   ↓
9. Agent 4: Generate Report
   ↓
10. Post Results
    ├─ GitHub Comment
    ├─ BigQuery Log
    └─ Local Files
```

---

## Technology Stack

### **Backend**
- **Language**: Python 3.9+
- **Framework**: FastAPI
- **AI**: Google Gemini (via ADK)
- **Cloud**: Google Cloud Platform

### **AI & ML**
- **LLM**: Gemini 2.0 Flash
- **Framework**: Google ADK
- **Vertex AI**: For production deployment

### **Integrations**
- **GitHub**: PyGithub, Webhooks
- **Database**: BigQuery (logging)
- **Storage**: Local filesystem, Cloud Storage

### **Security Tools**
- **Static Analysis**: Custom regex patterns
- **AST Analysis**: Python ast module
- **Secret Detection**: Entropy analysis

---

## Deployment Architecture

### **Development**
```
Local Machine
├── Python Virtual Environment
├── .env configuration
└── Local testing
```

### **Production (Recommended)**
```
Google Cloud Platform
├── Cloud Run (FastAPI server)
├── Vertex AI (Gemini models)
├── BigQuery (logging)
├── Secret Manager (credentials)
└── Cloud Storage (artifacts)
```

---

## Security Considerations

### **Authentication**
- GitHub webhook signature verification
- API key management via environment variables
- Service account for GCP

### **Data Privacy**
- Code is processed in-memory
- No persistent storage of source code
- Logs sanitized of sensitive data

### **Rate Limiting**
- Gemini API rate limits respected
- Exponential backoff on failures
- Queue management for high volume

---

## Scalability

### **Horizontal Scaling**
- Stateless API design
- Background task processing
- Multiple worker instances

### **Performance Optimization**
- Parallel tool execution
- Caching of common patterns
- Batch processing support

---

## Monitoring & Observability

### **Metrics**
- Scan duration
- Vulnerabilities detected
- False positive rate
- API latency

### **Logging**
- Structured JSON logs
- BigQuery analytics
- Error tracking
- Audit trails

---

## Future Enhancements

1. **Machine Learning**
   - Custom vulnerability models
   - False positive reduction
   - Pattern learning

2. **Multi-Language Support**
   - JavaScript/TypeScript
   - Java
   - Go

3. **IDE Integration**
   - VS Code extension
   - Real-time scanning
   - Inline suggestions

4. **Advanced Features**
   - Dependency scanning
   - License compliance
   - Performance analysis

---

## Key Design Principles

1. **Modularity**: Each agent is independent
2. **Extensibility**: Easy to add new agents/tools
3. **Reliability**: Graceful degradation
4. **Transparency**: Clear explanations
5. **Actionability**: Concrete fixes, not just detection

---

This architecture enables:
- ✅ Fast, accurate vulnerability detection
- ✅ Intelligent code refactoring
- ✅ Comprehensive compliance reporting
- ✅ Seamless GitHub integration
- ✅ Enterprise-grade scalability
