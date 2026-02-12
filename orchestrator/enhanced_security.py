"""
Enhanced Security Guardian with Advanced Features

This module extends the orchestrator with new capabilities:
- Golang vulnerability detection
- Security intelligence research
- Safe code testing in sandboxes
- MWDB malware analysis
"""

import asyncio
from typing import Dict, List, Any


class EnhancedSecurityMixin:
    """Mixin class for enhanced security features"""
    
    async def scan_golang_code(self, code: str, file_path: str) -> List[Dict[str, Any]]:
        """Scan Golang code for language-specific vulnerabilities"""
        if not file_path.endswith('.go'):
            return []
        
        print("🔍 Running Golang-specific security scan...")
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
        
        print(f"  Found {len(results)} Golang-specific issues")
        return results
    
    async def check_security_intelligence(self, code: str, file_path: str) -> List[Dict[str, Any]]:
        """Check code against security intelligence database"""
        print("🔬 Checking security intelligence database...")
        
        matches = []
        
        # Search for relevant vulnerabilities in research database
        file_ext = file_path.split('.')[-1] if '.' in file_path else 'unknown'
        language_map = {
            'py': 'Python',
            'go': 'Go',
            'js': 'Node.js',
            'java': 'Java',
            'rb': 'Ruby',
            'php': 'PHP'
        }
        
        language = language_map.get(file_ext, 'unknown')
        if language != 'unknown':
            # Search recent vulnerabilities for this language
            recent_vulns = self.research_agent.search_vulnerabilities(
                query=language,
                severity='CRITICAL',
                days=90
            )
            
            # Check if code matches patterns
            for vuln in recent_vulns[:10]:  # Check top 10
                if any(product.lower() in code.lower() for product in vuln.affected_products):
                    matches.append({
                        'vuln_id': vuln.vuln_id,
                        'title': vuln.title,
                        'severity': vuln.severity,
                        'cve_ids': vuln.cve_ids,
                        'description': vuln.description[:200],
                        'source': vuln.source,
                        'published_date': vuln.published_date
                    })
        
        print(f"  Found {len(matches)} intelligence matches")
        return matches
    
    async def test_refactored_code(
        self,
        original_code: str,
        refactored_code: str,
        language: str
    ) -> Dict[str, Any]:
        """Test refactored code in safe environment"""
        print("🧪 Testing refactored code in sandbox...")
        
        try:
            result = await self.mock_compiler.test_code(
                refactored_code,
                language=language,
                dependencies=[],
                test_cases=None
            )
            
            return {
                'success': result.success,
                'execution_time': result.execution_time,
                'output': result.output[:500],  # Truncate output
                'errors': result.errors[:500],
                'security_issues': result.security_issues,
                'environment': result.environment
            }
        except Exception as e:
            print(f"  Error testing code: {e}")
            return {
                'success': False,
                'error': str(e),
                'execution_time': 0,
                'security_issues': [str(e)]
            }
    
    async def analyze_with_mwdb(self, code: str, file_path: str) -> Dict[str, Any]:
        """Analyze code with MWDB malware database"""
        print("🦠 Analyzing with MWDB...")
        
        try:
            # Submit to MWDB
            result = await self.mwdb_agent.submit_code(code, file_path)
            
            # Check for IOCs
            iocs = await self.mwdb_agent.check_iocs(code)
            
            return {
                'status': result.status,
                'malware_family': result.malware_family,
                'confidence': result.confidence,
                'tags': result.tags,
                'iocs': iocs,
                'sha256': result.sha256,
                'analysis_url': result.analysis_url
            }
        except Exception as e:
            print(f"  Error with MWDB: {e}")
            return {
                'status': 'error',
                'error': str(e),
                'iocs': []
            }


# Add method to SecurityGuardianOrchestrator
def scan_code_enhanced(self, code: str, file_path: str = "unknown.py") -> 'SecurityScanResult':
    """
    Enhanced security scan with all new features
    
    Args:
        code: Source code to scan
        file_path: Path to the file
        
    Returns:
        SecurityScanResult with complete analysis
    """
    # Run standard scan first
    print(f"🔍 Running Enhanced Security Scan on {file_path}...\n")
    
    # Detect language
    language = 'python'
    if file_path.endswith('.go'):
        language = 'go'
    elif file_path.endswith('.js'):
        language = 'javascript'
    elif file_path.endswith('.java'):
        language = 'java'
    
    # Run standard scan
    standard_result = self.scan_code(code, file_path)
    
    # Run enhanced scans asynchronously
    loop = asyncio.get_event_loop()
    
    # Golang-specific scan
    golang_vulns = []
    if file_path.endswith('.go'):
        golang_vulns = loop.run_until_complete(
            self.scan_golang_code(code, file_path)
        )
    
    # Security intelligence check
    intel_matches = loop.run_until_complete(
        self.check_security_intelligence(code, file_path)
    )
    
    # MWDB analysis (if enabled)
    mwdb_analysis = None
    if self.mwdb_agent.enabled:
        mwdb_analysis = loop.run_until_complete(
            self.analyze_with_mwdb(code, file_path)
        )
    
    # Test refactored code (first refactor only)
    test_results = None
    if standard_result.refactored_code:
        first_refactor = standard_result.refactored_code[0]
        test_results = loop.run_until_complete(
            self.test_refactored_code(
                first_refactor['original_code'],
                first_refactor['refactored_code'],
                language
            )
        )
    
    # Update result with enhanced data
    standard_result.golang_vulnerabilities = golang_vulns
    standard_result.intelligence_matches = intel_matches
    standard_result.mwdb_analysis = mwdb_analysis
    standard_result.test_results = test_results
    
    # Update risk score based on new findings
    if golang_vulns:
        critical_go = sum(1 for v in golang_vulns if v['severity'] == 'CRITICAL')
        standard_result.risk_score = min(10.0, standard_result.risk_score + critical_go * 0.5)
    
    if mwdb_analysis and mwdb_analysis.get('status') == 'malicious':
        standard_result.risk_score = 10.0
        standard_result.scan_status = "FAILED - MALWARE DETECTED"
    
    if intel_matches:
        critical_intel = sum(1 for m in intel_matches if m['severity'] == 'CRITICAL')
        standard_result.risk_score = min(10.0, standard_result.risk_score + critical_intel * 0.3)
    
    return standard_result
