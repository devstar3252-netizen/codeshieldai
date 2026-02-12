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
import asyncio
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
from agents.cve_verifier_agent import CVEVerifierAgent
from agents.secure_refactor_agent import SecureRefactorAgent
from agents.compliance_reporter_agent import ComplianceReporterAgent
from agents.research_agent import SecurityResearchAgent
from agents.mock_compiler_agent import MockCompilerAgent
from agents.mwdb_integration_agent import MWDBIntegrationAgent
from tools.golang_scanner import GolangSecurityScanner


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
    verification_results: List[Dict[str, Any]] = None  # CVE verification results
    golang_vulnerabilities: List[Dict[str, Any]] = None  # Golang-specific issues
    mwdb_analysis: Dict[str, Any] = None  # MWDB malware analysis
    test_results: Dict[str, Any] = None  # Mock compiler test results
    intelligence_matches: List[Dict[str, Any]] = None  # Security intel matches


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
        
        self.verifier = CVEVerifierAgent(self.config)
        print("  ✓ CVE Verifier Agent initialized")
        
        self.refactor_agent = SecureRefactorAgent(self.config)
        print("  ✓ Secure Refactor Agent initialized")
        
        self.reporter = ComplianceReporterAgent(self.config)
        print("  ✓ Compliance Reporter Agent initialized")
        
        # Initialize optional agents (may not be available without extra dependencies)
        try:
            self.research_agent = SecurityResearchAgent(self.config)
            print("  ✓ Security Research Agent initialized")
        except Exception as e:
            self.research_agent = None
            print(f"  ⚠️  Security Research Agent unavailable (requires aiohttp, feedparser)")
        
        try:
            self.mock_compiler = MockCompilerAgent(self.config)
            print("  ✓ Mock Compiler Agent initialized")
        except Exception as e:
            self.mock_compiler = None
            print(f"  ⚠️  Mock Compiler Agent unavailable (requires docker)")
        
        try:
            self.mwdb_agent = MWDBIntegrationAgent(self.config)
            print("  ✓ MWDB Integration Agent initialized")
        except Exception as e:
            self.mwdb_agent = None
            print(f"  ⚠️  MWDB Integration Agent unavailable")
        
        try:
            self.golang_scanner = GolangSecurityScanner()
            print("  ✓ Golang Security Scanner initialized")
        except Exception as e:
            self.golang_scanner = None
            print(f"  ⚠️  Golang Security Scanner unavailable")
        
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
                patches=[],
                verification_results=[]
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
        
        # Step 2.5: Verify classifications to reduce hallucinations
        print("✅ Step 2.5: Verifying classifications against CVE/CWE databases...")
        verified_vulns = []
        verification_results = []
        
        for vuln in classified_vulns:
            verification = self.verifier.verify_classification(
                classification=vuln,
                vulnerability_context=f"{vuln['description']} in code: {vuln['code_snippet'][:100]}..."
            )
            
            verification_results.append({
                'vulnerability_type': vuln['type'],
                'confidence_score': verification.confidence_score,
                'is_verified': verification.is_verified,
                'should_publish': verification.should_publish,
                'discrepancies': verification.discrepancies,
                'verification_notes': verification.verification_notes
            })
            
            # Add verification info to vulnerability
            vuln['verification'] = {
                'confidence': verification.confidence_score,
                'verified': verification.is_verified,
                'should_publish': verification.should_publish,
                'notes': verification.verification_notes
            }
            
            # Only include high-confidence vulnerabilities
            if verification.should_publish:
                verified_vulns.append(vuln)
            else:
                print(f"  ⚠️  Filtered out {vuln['type']} (low confidence: {verification.confidence_score*100:.0f}%)")
        
        print(f"  Verified {len(verified_vulns)}/{len(classified_vulns)} vulnerabilities\n")
        
        # Use verified vulnerabilities for further processing
        classified_vulns = verified_vulns
        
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
            patches=patches,
            verification_results=verification_results
        )
    
    async def scan_golang_code_async(self, code: str, file_path: str) -> List[Dict[str, Any]]:
        """Scan Golang code for language-specific vulnerabilities"""
        if not file_path.endswith('.go'):
            return []
        
        if not self.golang_scanner:
            return []
        
        golang_vulns = self.golang_scanner.scan_code(code, file_path)
        results = []
        for vuln in golang_vulns:
            results.append({
                'type': vuln.type,
                'line': vuln.line,
                'severity': vuln.severity,
                'description': vuln.description,
                'code_snippet': vuln.code_snippet,
                'recommendation': vuln.recommendation,
                'cwe_id': vuln.cwe_id
            })
        return results
    
    async def check_security_intelligence_async(self, code: str, file_path: str) -> List[Dict[str, Any]]:
        """Check code against security intelligence database"""
        if not self.research_agent:
            return []
        
        matches = []
        file_ext = file_path.split('.')[-1] if '.' in file_path else 'unknown'
        language_map = {'py': 'Python', 'go': 'Go', 'js': 'Node.js', 'java': 'Java'}
        language = language_map.get(file_ext, 'unknown')
        
        if language != 'unknown':
            recent_vulns = self.research_agent.search_vulnerabilities(
                query=language, severity='CRITICAL', days=90
            )
            for vuln in recent_vulns[:10]:
                if any(product.lower() in code.lower() for product in vuln.affected_products):
                    matches.append({
                        'vuln_id': vuln.vuln_id,
                        'title': vuln.title,
                        'severity': vuln.severity,
                        'cve_ids': vuln.cve_ids,
                        'source': vuln.source
                    })
        return matches
    
    async def analyze_with_mwdb_async(self, code: str, file_path: str) -> Dict[str, Any]:
        """Analyze code with MWDB malware database"""
        if not self.mwdb_agent:
            return {'status': 'unavailable', 'message': 'MWDB agent not initialized'}
        
        try:
            result = await self.mwdb_agent.submit_code(code, file_path)
            iocs = await self.mwdb_agent.check_iocs(code)
            return {
                'status': result.status,
                'malware_family': result.malware_family,
                'confidence': result.confidence,
                'tags': result.tags,
                'iocs': iocs,
                'sha256': result.sha256
            }
        except Exception as e:
            return {'status': 'error', 'error': str(e), 'iocs': []}
    
    def scan_code_enhanced(self, code: str, file_path: str = "unknown.py") -> SecurityScanResult:
        """Enhanced scan with Golang, MWDB, and intelligence checks"""
        standard_result = self.scan_code(code, file_path)
        
        # Run enhanced scans asynchronously
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        
        try:
            # Golang scan
            golang_vulns = loop.run_until_complete(
                self.scan_golang_code_async(code, file_path)
            ) if file_path.endswith('.go') else []
            
            # Intelligence check
            intel_matches = loop.run_until_complete(
                self.check_security_intelligence_async(code, file_path)
            )
            
            # MWDB analysis
            mwdb_analysis = loop.run_until_complete(
                self.analyze_with_mwdb_async(code, file_path)
            ) if self.mwdb_agent.enabled else None
            
            # Update result
            standard_result.golang_vulnerabilities = golang_vulns
            standard_result.intelligence_matches = intel_matches
            standard_result.mwdb_analysis = mwdb_analysis
            
            # Adjust risk score
            if mwdb_analysis and mwdb_analysis.get('status') == 'malicious':
                standard_result.risk_score = 10.0
                standard_result.scan_status = "FAILED - MALWARE DETECTED"
            
        finally:
            loop.close()
        
        return standard_result
    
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
