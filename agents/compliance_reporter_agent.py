"""
Compliance Reporter Agent - Generates comprehensive security reports

This agent generates:
- Human-readable vulnerability explanations
- Severity summaries
- Mitigation suggestions
- Risk impact analysis
- Compliance references
"""

import sys
import json
from typing import Dict, List, Any
from dataclasses import dataclass
from datetime import datetime
import google.generativeai as genai

# Fix Windows console encoding for emojis
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding='utf-8')


@dataclass
class ComplianceReport:
    """Comprehensive compliance and security report"""
    summary: str
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    overall_risk_score: float
    vulnerabilities: List[Dict[str, Any]]
    recommendations: List[str]
    compliance_status: Dict[str, str]
    generated_at: str


class ComplianceReporterAgent:
    """Agent responsible for generating compliance and security reports"""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.model_name = config.get('gemini', {}).get('model_name', 'gemini-2.0-flash-exp')
        self.temperature = config.get('gemini', {}).get('temperature', 0.2)
        
        # Initialize Gemini
        genai.configure(api_key=config.get('gemini_api_key'))
        self.model = genai.GenerativeModel(self.model_name)
    
    def calculate_risk_score(self, vulnerabilities: List[Dict[str, Any]]) -> float:
        """
        Calculate overall risk score based on vulnerabilities
        
        Formula: Risk Score = (Severity × Exploitability × Exposure)
        """
        if not vulnerabilities:
            return 0.0
        
        severity_weights = {
            'Critical': 10.0,
            'High': 7.5,
            'Medium': 5.0,
            'Low': 2.5
        }
        
        total_score = 0.0
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'Medium')
            confidence = vuln.get('confidence', 0.5)
            cvss_score = vuln.get('cvss_score', 5.0)
            
            # Weighted calculation
            score = (
                severity_weights.get(severity, 5.0) * 0.4 +
                cvss_score * 0.35 +
                confidence * 10 * 0.25
            )
            total_score += score
        
        # Normalize to 0-10 scale
        avg_score = total_score / len(vulnerabilities)
        return min(10.0, avg_score)
    
    def get_report_prompt(self, vulnerabilities: List[Dict[str, Any]], 
                         pr_info: Dict[str, Any]) -> str:
        """Generate report generation prompt"""
        vuln_summary = json.dumps(vulnerabilities, indent=2)
        
        return f"""You are a security compliance officer generating a comprehensive security report for a pull request.

**Pull Request Information**:
- PR ID: {pr_info.get('pr_id', 'N/A')}
- Author: {pr_info.get('author', 'N/A')}
- Branch: {pr_info.get('branch', 'N/A')}

**Detected Vulnerabilities**:
```json
{vuln_summary}
```

**Task**: Generate a professional, actionable security report that includes:

1. **Executive Summary**: High-level overview of security findings
2. **Detailed Findings**: Each vulnerability with:
   - Clear explanation for developers
   - Business impact
   - Remediation steps
   - Code examples (before/after)
3. **Risk Assessment**: Overall security posture
4. **Recommendations**: Prioritized action items
5. **Compliance Status**: OWASP, CWE, SAP guidelines adherence

**Output Format** (JSON):
{{
  "executive_summary": "Clear, non-technical summary for stakeholders",
  "detailed_findings": [
    {{
      "vulnerability": "SQL Injection",
      "severity": "High",
      "explanation": "Developer-friendly explanation",
      "business_impact": "What could go wrong",
      "remediation": "Step-by-step fix",
      "code_example": "Before/after code"
    }}
  ],
  "risk_assessment": {{
    "overall_risk": "High",
    "key_concerns": ["List of main concerns"],
    "positive_aspects": ["What's done well"]
  }},
  "recommendations": [
    "Prioritized list of actions"
  ],
  "compliance_status": {{
    "owasp_compliant": "No - A03 violations found",
    "sap_guidelines": "Partial compliance",
    "industry_standards": "PCI DSS 6.5.1 non-compliant"
  }},
  "next_steps": [
    "Immediate actions required"
  ]
}}

Make it actionable, clear, and professional.
"""
    
    def generate_report(self, vulnerabilities: List[Dict[str, Any]], 
                       pr_info: Dict[str, Any] = None) -> ComplianceReport:
        """
        Generate comprehensive compliance report
        
        Args:
            vulnerabilities: List of detected vulnerabilities
            pr_info: Pull request information
            
        Returns:
            ComplianceReport object
        """
        if pr_info is None:
            pr_info = {}
        
        # Calculate severity counts
        critical_count = sum(1 for v in vulnerabilities if v.get('severity') == 'Critical')
        high_count = sum(1 for v in vulnerabilities if v.get('severity') == 'High')
        medium_count = sum(1 for v in vulnerabilities if v.get('severity') == 'Medium')
        low_count = sum(1 for v in vulnerabilities if v.get('severity') == 'Low')
        
        # Calculate risk score
        risk_score = self.calculate_risk_score(vulnerabilities)
        
        # Generate detailed report using LLM
        prompt = self.get_report_prompt(vulnerabilities, pr_info)
        
        try:
            response = self.model.generate_content(
                prompt,
                generation_config={
                    'temperature': self.temperature,
                    'max_output_tokens': 8192,
                }
            )
            
            response_text = response.text.strip()
            
            # Robust JSON extraction
            import re
            json_match = re.search(r'\{.*\}', response_text, re.DOTALL)
            if json_match:
                response_text = json_match.group(0)
            elif response_text.startswith('```'):
                response_text = response_text.split('```')[1]
                if response_text.startswith('json'):
                    response_text = response_text[4:]
            
            response_text = response_text.strip()
            
            result = json.loads(response_text)
            
            return ComplianceReport(
                summary=result.get('executive_summary', ''),
                total_vulnerabilities=len(vulnerabilities),
                critical_count=critical_count,
                high_count=high_count,
                medium_count=medium_count,
                low_count=low_count,
                overall_risk_score=risk_score,
                vulnerabilities=vulnerabilities,
                recommendations=result.get('recommendations', []),
                compliance_status=result.get('compliance_status', {}),
                generated_at=datetime.now().isoformat()
            )
            
        except Exception as e:
            print(f"Error generating report: {e}")
            return ComplianceReport(
                summary=f"Security scan completed. Found {len(vulnerabilities)} vulnerabilities.",
                total_vulnerabilities=len(vulnerabilities),
                critical_count=critical_count,
                high_count=high_count,
                medium_count=medium_count,
                low_count=low_count,
                overall_risk_score=risk_score,
                vulnerabilities=vulnerabilities,
                recommendations=["Review and fix identified vulnerabilities"],
                compliance_status={},
                generated_at=datetime.now().isoformat()
            )
    
    def format_pr_comment(self, report: ComplianceReport) -> str:
        """
        Format report as a GitHub PR comment
        
        Args:
            report: ComplianceReport object
            
        Returns:
            Markdown-formatted PR comment
        """
        comment = f"""## 🔐 Shift-Left Security Guardian Report

**Scan Date**: {report.generated_at}

### 📊 Summary

{report.summary}

### 🎯 Vulnerability Breakdown

| Severity | Count |
|----------|-------|
| 🔴 Critical | {report.critical_count} |
| 🟠 High | {report.high_count} |
| 🟡 Medium | {report.medium_count} |
| 🟢 Low | {report.low_count} |
| **Total** | **{report.total_vulnerabilities}** |

**Overall Risk Score**: {report.overall_risk_score:.1f}/10.0

---

### 🔍 Detailed Findings

"""
        
        for i, vuln in enumerate(report.vulnerabilities, 1):
            severity_emoji = {
                'Critical': '🔴',
                'High': '🟠',
                'Medium': '🟡',
                'Low': '🟢'
            }.get(vuln.get('severity', 'Medium'), '⚪')
            
            comment += f"""
#### {i}. {severity_emoji} {vuln.get('type', 'Unknown Vulnerability')}

- **Severity**: {vuln.get('severity', 'Medium')}
- **Line**: {vuln.get('line', 'N/A')}
- **Confidence**: {vuln.get('confidence', 0) * 100:.0f}%
- **OWASP**: {vuln.get('owasp_category', 'N/A')}
- **CWE**: {vuln.get('cwe_id', 'N/A')}

**Description**: {vuln.get('description', 'No description available')}

**Code Snippet**:
```python
{vuln.get('code_snippet', '')}
```

---
"""
        
        comment += f"""
### 💡 Recommendations

"""
        for i, rec in enumerate(report.recommendations, 1):
            comment += f"{i}. {rec}\n"
        
        comment += f"""
---

### 📋 Compliance Status

"""
        for standard, status in report.compliance_status.items():
            comment += f"- **{standard}**: {status}\n"
        
        comment += """
---

*Generated by Shift-Left Security Guardian* 🛡️
"""
        
        return comment


if __name__ == "__main__":
    import yaml
    
    with open('../config/config.yaml', 'r') as f:
        config = yaml.safe_load(f)
    
    agent = ComplianceReporterAgent(config)
    
    # Sample vulnerabilities
    sample_vulns = [
        {
            'type': 'SQL Injection',
            'severity': 'High',
            'line': 42,
            'confidence': 0.95,
            'description': 'Unsafe SQL query construction',
            'code_snippet': 'query = "SELECT * FROM users WHERE id = " + user_id',
            'owasp_category': 'A03:2021-Injection',
            'cwe_id': 'CWE-89',
            'cvss_score': 8.8
        },
        {
            'type': 'Hardcoded Credentials',
            'severity': 'Critical',
            'line': 15,
            'confidence': 1.0,
            'description': 'API key hardcoded in source',
            'code_snippet': 'api_key = "sk-1234567890"',
            'owasp_category': 'A07:2021-Authentication',
            'cwe_id': 'CWE-798',
            'cvss_score': 9.1
        }
    ]
    
    pr_info = {
        'pr_id': '#123',
        'author': 'developer@example.com',
        'branch': 'feature/user-authentication'
    }
    
    report = agent.generate_report(sample_vulns, pr_info)
    
    print("📄 Compliance Report Generated:\n")
    print(f"Risk Score: {report.overall_risk_score:.1f}/10.0")
    print(f"Total Vulnerabilities: {report.total_vulnerabilities}")
    print(f"\nPR Comment Preview:\n")
    print(agent.format_pr_comment(report))
