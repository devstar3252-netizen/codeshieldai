"""
Security Guardian Orchestrator - Main Multi-Agent Workflow

This orchestrator coordinates all security agents:
1. Code Analyzer Agent
2. Vulnerability Classifier Agent
3. Secure Refactor Agent
4. Compliance Reporter Agent
"""

import os
import sys
import yaml
import json
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
from dotenv import load_dotenv

# Fix Windows console encoding for emojis
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding='utf-8')

# Load environment variables
load_dotenv()

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.code_analyzer_agent import CodeAnalyzerAgent, Vulnerability
from agents.vulnerability_classifier_agent import VulnerabilityClassifierAgent
from agents.secure_refactor_agent import SecureRefactorAgent
from agents.compliance_reporter_agent import ComplianceReporterAgent


@dataclass
class SecurityScanResult:
    """Complete security scan result"""
    pr_id: str
    author: str
    branch: str
    vulnerabilities_found: int
    risk_score: float
    scan_status: str
    vulnerabilities: List[Dict[str, Any]]
    refactored_code: List[Dict[str, Any]]
    compliance_report: Dict[str, Any]
    pr_comment: str
    patches: List[str]


class SecurityGuardianOrchestrator:
    """Main orchestrator for the multi-agent security system"""
    
    def __init__(self, config_path: str = None):
        """Initialize the orchestrator with all agents"""
        if config_path is None:
            config_path = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                'config', 'config.yaml'
            )
        
        # Load configuration
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        # Add API key from environment
        self.config['gemini_api_key'] = os.getenv('GEMINI_API_KEY')
        
        # Initialize all agents
        model_name = self.config.get('gemini', {}).get('model_name', 'NOT SET')
        api_key_set = bool(self.config.get('gemini_api_key'))
        print(f"🚀 Initializing Security Guardian Agents...")
        print(f"  📌 Model: {model_name}")
        print(f"  🔑 API Key: {'SET' if api_key_set else '❌ MISSING!'}")
        self.code_analyzer = CodeAnalyzerAgent(self.config)
        print("  ✓ Code Analyzer Agent initialized")
        
        self.classifier = VulnerabilityClassifierAgent(self.config)
        print("  ✓ Vulnerability Classifier Agent initialized")
        
        self.refactor_agent = SecureRefactorAgent(self.config)
        print("  ✓ Secure Refactor Agent initialized")
        
        self.reporter = ComplianceReporterAgent(self.config)
        print("  ✓ Compliance Reporter Agent initialized")
        
        print("✅ All agents ready!\n")
    
    def scan_code(self, code: str, file_path: str = "unknown.py") -> SecurityScanResult:
        """
        Run complete security scan on code
        
        Args:
            code: Source code to scan
            file_path: Path to the file
            
        Returns:
            SecurityScanResult with complete analysis
        """
        print(f"🔍 Scanning {file_path}...\n")
        
        # Step 1: Analyze code for vulnerabilities
        print("📊 Step 1: Analyzing code for vulnerabilities...")
        vulnerabilities = self.code_analyzer.analyze_code(code, file_path)
        print(f"  Found {len(vulnerabilities)} potential vulnerabilities\n")
        
        if not vulnerabilities:
            print("✅ No vulnerabilities detected!")
            return SecurityScanResult(
                pr_id="N/A",
                author="N/A",
                branch="N/A",
                vulnerabilities_found=0,
                risk_score=0.0,
                scan_status="PASSED",
                vulnerabilities=[],
                refactored_code=[],
                compliance_report={},
                pr_comment="✅ No security vulnerabilities detected!",
                patches=[]
            )
        
        # Step 2: Classify vulnerabilities
        print("🏷️  Step 2: Classifying vulnerabilities...")
        classified_vulns = []
        for vuln in vulnerabilities:
            classification = self.classifier.classify_vulnerability(
                vulnerability_type=vuln.type,
                description=vuln.description,
                code_snippet=vuln.code_snippet
            )
            
            classified_vulns.append({
                'type': vuln.type,
                'severity': vuln.severity,
                'line': vuln.line,
                'description': vuln.description,
                'confidence': vuln.confidence,
                'code_snippet': vuln.code_snippet,
                'owasp_category': classification.owasp_category,
                'cwe_id': classification.cwe_id,
                'cwe_name': classification.cwe_name,
                'cvss_score': classification.cvss_score,
                'sap_guideline': classification.sap_guideline
            })
        print(f"  Classified {len(classified_vulns)} vulnerabilities\n")
        
        # Step 3: Refactor vulnerable code
        print("🔧 Step 3: Generating secure code refactors...")
        refactored_results = []
        patches = []
        
        for vuln in classified_vulns:
            refactor_result = self.refactor_agent.refactor_code(
                vulnerability_type=vuln['type'],
                vulnerable_code=vuln['code_snippet'],
                description=vuln['description'],
                language="python"
            )
            
            refactored_results.append({
                'vulnerability_type': vuln['type'],
                'original_code': refactor_result.original_code,
                'refactored_code': refactor_result.refactored_code,
                'explanation': refactor_result.explanation,
                'changes_made': refactor_result.changes_made,
                'security_improvements': refactor_result.security_improvements
            })
            
            # Generate patch
            patch = self.refactor_agent.generate_patch(
                file_path=file_path,
                line_number=vuln['line'],
                original_code=refactor_result.original_code,
                refactored_code=refactor_result.refactored_code
            )
            patches.append(patch)
        
        print(f"  Generated {len(refactored_results)} secure refactors\n")
        
        # Save refactored code to files
        secure_output_dir = os.path.join(os.path.dirname(file_path), "secure_code")
        if not os.path.exists(secure_output_dir):
            try:
                os.makedirs(secure_output_dir)
            except Exception:
                # Fallback if we can't create in the source dir (e.g. read only)
                secure_output_dir = "secure_code"
                os.makedirs(secure_output_dir, exist_ok=True)
                
        for idx, refactor in enumerate(refactored_results):
            # Create a filename for the secure version
            base_name = os.path.basename(file_path)
            name, ext = os.path.splitext(base_name)
            vuln_type_slug = refactor['vulnerability_type'].lower().replace(' ', '_').replace('/', '_')
            secure_filename = f"{name}_secure_{vuln_type_slug}{ext}"
            secure_path = os.path.join(secure_output_dir, secure_filename)
            
            with open(secure_path, 'w') as f:
                f.write(f"# Secure Refactor for: {refactor['vulnerability_type']}\n")
                f.write(f"# Explanation: {refactor['explanation']}\n\n")
                f.write(refactor['refactored_code'])
            
            print(f"  💾 Saved secure code to: {secure_path}")
            refactor['secure_file_path'] = secure_path
        
        # Step 4: Generate compliance report
        print("📄 Step 4: Generating compliance report...")
        pr_info = {
            'pr_id': 'N/A',
            'author': 'N/A',
            'branch': 'N/A'
        }
        
        report = self.reporter.generate_report(classified_vulns, pr_info)
        pr_comment = self.reporter.format_pr_comment(report)
        
        print(f"  Report generated with risk score: {report.overall_risk_score:.1f}/10.0\n")
        
        # Determine scan status
        if report.critical_count > 0:
            scan_status = "FAILED - CRITICAL"
        elif report.high_count > 0:
            scan_status = "FAILED - HIGH RISK"
        elif report.medium_count > 0:
            scan_status = "WARNING"
        else:
            scan_status = "PASSED"
        
        return SecurityScanResult(
            pr_id=pr_info['pr_id'],
            author=pr_info['author'],
            branch=pr_info['branch'],
            vulnerabilities_found=len(classified_vulns),
            risk_score=report.overall_risk_score,
            scan_status=scan_status,
            vulnerabilities=classified_vulns,
            refactored_code=refactored_results,
            compliance_report=asdict(report),
            pr_comment=pr_comment,
            patches=patches
        )
    
    def scan_pr_diff(self, diff: str, pr_info: Dict[str, Any]) -> SecurityScanResult:
        """
        Scan a GitHub PR diff
        
        Args:
            diff: Git diff content
            pr_info: PR metadata (id, author, branch)
            
        Returns:
            SecurityScanResult
        """
        print(f"🔍 Scanning PR #{pr_info.get('pr_id', 'N/A')}...\n")
        
        # Extract code from diff
        # For now, just scan the diff as code
        # In production, you'd parse the diff properly
        return self.scan_code(diff, f"PR-{pr_info.get('pr_id', 'unknown')}")
    
    def save_results(self, result: SecurityScanResult, output_dir: str = "results"):
        """Save scan results to files"""
        os.makedirs(output_dir, exist_ok=True)
        
        # Sanitize pr_id for filename
        safe_pr_id = result.pr_id.replace('/', '_').replace('\\', '_') if result.pr_id != "N/A" else "demo"
        
        # Save JSON report
        json_path = os.path.join(output_dir, f"scan_result_{safe_pr_id}.json")
        with open(json_path, 'w') as f:
            json.dump(asdict(result), f, indent=2)
        print(f"💾 Saved JSON report to {json_path}")
        
        # Save PR comment
        comment_path = os.path.join(output_dir, f"pr_comment_{safe_pr_id}.md")
        with open(comment_path, 'w') as f:
            f.write(result.pr_comment)
        print(f"💾 Saved PR comment to {comment_path}")
        
        # Save patches
        for i, patch in enumerate(result.patches):
            patch_path = os.path.join(output_dir, f"patch_{safe_pr_id}_{i+1}.patch")
            with open(patch_path, 'w') as f:
                f.write(patch)
            print(f"💾 Saved patch to {patch_path}")


def main():
    """Main entry point for demo"""
    print("=" * 70)
    print("🔐 SHIFT-LEFT SECURITY GUARDIAN")
    print("   AI-Powered Security Analysis for Pull Requests")
    print("=" * 70)
    print()
    
    # Initialize orchestrator
    orchestrator = SecurityGuardianOrchestrator()
    
    # Sample vulnerable code for demo
    vulnerable_code = '''
import sqlite3
import os

def get_user(user_id):
    """Fetch user from database - VULNERABLE!"""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # SQL Injection vulnerability
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
    return cursor.fetchone()

def authenticate(username, password):
    """Authenticate user - VULNERABLE!"""
    # Hardcoded credentials
    admin_password = "admin123"
    api_key = "sk-1234567890abcdef"
    
    if password == admin_password:
        print(f"User {username} authenticated with password: {password}")  # Unsafe logging
        return api_key
    return None

def execute_command(user_input):
    """Execute system command - VULNERABLE!"""
    # Command injection
    os.system("ping " + user_input)

def render_html(user_input):
    """Render user input - VULNERABLE!"""
    # XSS vulnerability
    html = f"<div>Welcome {user_input}</div>"
    return html
'''
    
    # Run security scan
    result = orchestrator.scan_code(vulnerable_code, "example_vulnerable.py")
    
    # Display results
    print("\n" + "=" * 70)
    print("📊 SCAN RESULTS")
    print("=" * 70)
    print(f"Status: {result.scan_status}")
    print(f"Vulnerabilities Found: {result.vulnerabilities_found}")
    print(f"Risk Score: {result.risk_score:.1f}/10.0")
    print()
    
    print("🔍 Vulnerabilities Detected:")
    for vuln in result.vulnerabilities:
        print(f"  • [{vuln['severity']}] {vuln['type']} (Line {vuln['line']})")
        print(f"    {vuln['owasp_category']} | {vuln['cwe_id']}")
    
    print("\n🔧 Secure Refactors Generated:")
    for refactor in result.refactored_code:
        print(f"  • {refactor['vulnerability_type']}")
        print(f"    Changes: {len(refactor['changes_made'])}")
    
    # Save results
    print()
    orchestrator.save_results(result)
    
    print("\n" + "=" * 70)
    print("✅ Security scan complete!")
    print("=" * 70)


if __name__ == "__main__":
    main()
