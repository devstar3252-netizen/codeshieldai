# Demo Vulnerable Code Samples

This directory contains intentionally vulnerable code samples for demonstrating the Security Guardian's capabilities.

## ⚠️ WARNING
These code samples contain INTENTIONAL security vulnerabilities for demonstration purposes only.
**DO NOT use this code in production!**

## Sample Files

### 1. `vulnerable_api.py`
Demonstrates:
- SQL Injection
- Hardcoded credentials
- Missing authentication
- Unsafe logging

### 2. `vulnerable_web.py`
Demonstrates:
- Cross-Site Scripting (XSS)
- Command Injection
- Path Traversal
- Insecure deserialization

### 3. `vulnerable_sap.py`
Demonstrates:
- Insecure SAP RFC destinations
- Missing authorization checks
- Hardcoded SAP credentials
- Unsafe CAP service configurations

## Usage

These samples are used in the demo to show:
1. How vulnerabilities are detected
2. How they're classified (OWASP, CWE, CVSS)
3. How secure refactoring works
4. How compliance reports are generated

## Demo Flow

```bash
# Run the orchestrator with sample code
python ../orchestrator/security_guardian.py

# Or test individual samples
python test_vulnerable_api.py
```

## Expected Results

Each sample should trigger multiple security findings with:
- High confidence detection
- Accurate classification
- Secure code refactoring
- Comprehensive compliance report
