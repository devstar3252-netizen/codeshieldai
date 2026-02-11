# 🚀 Quick Start Guide

## Shift-Left Security Guardian - Setup Instructions

---

## Prerequisites

1. **Python 3.9+** installed
2. **Google Cloud Account** with Vertex AI enabled
3. **GitHub Account** (for PR integration)
4. **Git** installed

---

## Step 1: Install Dependencies

```bash
# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

---

## Step 2: Configure Environment Variables

Create a `.env` file in the project root:

```bash
# Copy the example file
copy .env.example .env
```

Edit `.env` and add your credentials:

```env
# Google Cloud Configuration
GOOGLE_CLOUD_PROJECT=your-project-id
GOOGLE_APPLICATION_CREDENTIALS=path/to/service-account-key.json
VERTEX_AI_LOCATION=us-central1

# Gemini API
GEMINI_API_KEY=your-gemini-api-key

# GitHub Configuration (optional, for PR integration)
GITHUB_TOKEN=your-github-token
GITHUB_WEBHOOK_SECRET=your-webhook-secret
```

---

## Step 3: Get Google Cloud Credentials

### Option A: Using Gemini API Key (Easiest)

1. Go to [Google AI Studio](https://makersuite.google.com/app/apikey)
2. Create an API key
3. Add to `.env` as `GEMINI_API_KEY`

### Option B: Using Vertex AI (Production)

1. Create a Google Cloud project
2. Enable Vertex AI API
3. Create a service account
4. Download the JSON key file
5. Set `GOOGLE_APPLICATION_CREDENTIALS` in `.env`

---

## Step 4: Test the Installation

Run the demo:

```bash
python orchestrator/security_guardian.py
```

You should see:
```
🚀 Initializing Security Guardian Agents...
  ✓ Code Analyzer Agent initialized
  ✓ Vulnerability Classifier Agent initialized
  ✓ Secure Refactor Agent initialized
  ✓ Compliance Reporter Agent initialized
✅ All agents ready!
```

---

## Step 5: Run a Security Scan

### Option A: Use the Demo Script

```bash
python orchestrator/security_guardian.py
```

This will scan the built-in vulnerable code samples.

### Option B: Scan Your Own Code

```python
from orchestrator.security_guardian import SecurityGuardianOrchestrator

# Initialize
orchestrator = SecurityGuardianOrchestrator()

# Your code to scan
code = '''
def get_user(user_id):
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
'''

# Run scan
result = orchestrator.scan_code(code, "my_file.py")

# View results
print(f"Found {result.vulnerabilities_found} vulnerabilities")
print(f"Risk Score: {result.risk_score}/10.0")
```

---

## Step 6: Start the API Server (Optional)

For GitHub webhook integration:

```bash
python api/server.py
```

The server will start on `http://localhost:8000`

Test it:
```bash
curl http://localhost:8000/health
```

---

## Step 7: Configure GitHub Webhook (Optional)

1. Go to your GitHub repository settings
2. Navigate to **Webhooks** → **Add webhook**
3. Set:
   - **Payload URL**: `https://your-domain.com/webhook/github`
   - **Content type**: `application/json`
   - **Secret**: Your webhook secret from `.env`
   - **Events**: Select "Pull requests"
4. Save

Now every PR will trigger an automatic security scan!

---

## Project Structure

```
shift-left-security-guardian/
├── agents/                    # AI agents
│   ├── code_analyzer_agent.py
│   ├── vulnerability_classifier_agent.py
│   ├── secure_refactor_agent.py
│   └── compliance_reporter_agent.py
├── tools/                     # Security tools
│   ├── static_code_scanner.py
│   ├── ast_parser.py
│   └── github_integration.py
├── orchestrator/              # Main orchestrator
│   └── security_guardian.py
├── api/                       # Web API
│   └── server.py
├── demo/                      # Demo files
│   ├── vulnerable_code_samples/
│   └── demo_script.md
├── config/                    # Configuration
│   └── config.yaml
└── requirements.txt
```

---

## Usage Examples

### Example 1: Scan a Single File

```bash
python -c "
from orchestrator.security_guardian import SecurityGuardianOrchestrator
import sys

orchestrator = SecurityGuardianOrchestrator()

with open('demo/vulnerable_code_samples/vulnerable_api.py', 'r') as f:
    code = f.read()

result = orchestrator.scan_code(code, 'vulnerable_api.py')
print(f'Vulnerabilities: {result.vulnerabilities_found}')
print(f'Risk Score: {result.risk_score:.1f}/10.0')
"
```

### Example 2: API Request

```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{
    "code": "password = \"admin123\"",
    "file_path": "test.py"
  }'
```

---

## Troubleshooting

### Issue: "GEMINI_API_KEY not found"

**Solution**: Make sure you've created a `.env` file and added your API key.

### Issue: "Module not found"

**Solution**: Make sure you've activated the virtual environment and installed dependencies:
```bash
pip install -r requirements.txt
```

### Issue: "Rate limit exceeded"

**Solution**: Gemini has rate limits. Wait a few seconds between requests or upgrade your quota.

---

## Next Steps

1. ✅ Run the demo
2. ✅ Scan your own code
3. ✅ Set up GitHub integration
4. ✅ Customize the configuration in `config/config.yaml`
5. ✅ Review the demo script for your hackathon presentation

---

## Demo for Hackathon

1. Start the orchestrator:
   ```bash
   python orchestrator/security_guardian.py
   ```

2. Show the vulnerable code samples in `demo/vulnerable_code_samples/`

3. Watch it detect, classify, and fix vulnerabilities

4. Show the generated PR comment in `results/`

---

## Support

For issues or questions:
- Check the README.md
- Review the demo script
- Check configuration in config/config.yaml

---

**You're ready to go! 🚀**

Run the demo and prepare to wow the judges! 🏆
