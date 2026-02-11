"""
Static Code Scanner Tool - Deterministic vulnerability detection

Uses regex patterns and heuristics to detect common security issues
"""

import sys
import re
from typing import List, Dict, Any
from dataclasses import dataclass

# Fix Windows console encoding for emojis
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding='utf-8')


@dataclass
class ScannerFinding:
    """Represents a finding from static analysis"""
    type: str
    severity: str
    line: int
    description: str
    pattern_matched: str
    confidence: float


class StaticCodeScanner:
    """Deterministic scanner for common security patterns"""
    
    # Regex patterns for various vulnerabilities
    PATTERNS = {
        'hardcoded_password': {
            'patterns': [
                r'password\s*=\s*["\']([^"\']+)["\']',
                r'passwd\s*=\s*["\']([^"\']+)["\']',
                r'pwd\s*=\s*["\']([^"\']+)["\']',
                r'secret\s*=\s*["\']([^"\']+)["\']',
            ],
            'severity': 'Critical',
            'description': 'Hardcoded password detected'
        },
        'api_key': {
            'patterns': [
                r'api[_-]?key\s*=\s*["\']([^"\']+)["\']',
                r'apikey\s*=\s*["\']([^"\']+)["\']',
                r'api[_-]?secret\s*=\s*["\']([^"\']+)["\']',
            ],
            'severity': 'Critical',
            'description': 'Hardcoded API key detected'
        },
        'aws_key': {
            'patterns': [
                r'AKIA[0-9A-Z]{16}',  # AWS Access Key
                r'aws[_-]?access[_-]?key[_-]?id\s*=\s*["\']([^"\']+)["\']',
            ],
            'severity': 'Critical',
            'description': 'AWS credentials detected'
        },
        'private_key': {
            'patterns': [
                r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----',
                r'private[_-]?key\s*=\s*["\']([^"\']+)["\']',
            ],
            'severity': 'Critical',
            'description': 'Private key detected'
        },
        'sql_injection': {
            'patterns': [
                r'execute\s*\(\s*["\'].*\+.*["\']',
                r'cursor\.execute\s*\(\s*["\'][^"\']*\s*\+',
                r'query\s*=\s*["\'][^"\']*\s*\+',
                r'SELECT.*\+.*FROM',
            ],
            'severity': 'High',
            'description': 'Potential SQL injection via string concatenation'
        },
        'command_injection': {
            'patterns': [
                r'os\.system\s*\(\s*["\'][^"\']*\s*\+',
                r'subprocess\.call\s*\(\s*["\'][^"\']*\s*\+',
                r'eval\s*\(',
                r'exec\s*\(',
            ],
            'severity': 'High',
            'description': 'Potential command injection'
        },
        'weak_crypto': {
            'patterns': [
                r'hashlib\.md5',
                r'hashlib\.sha1',
                r'Crypto\.Hash\.MD5',
                r'Crypto\.Hash\.SHA1',
            ],
            'severity': 'Medium',
            'description': 'Weak cryptographic algorithm detected'
        },
        'debug_mode': {
            'patterns': [
                r'DEBUG\s*=\s*True',
                r'debug\s*=\s*True',
                r'app\.debug\s*=\s*True',
            ],
            'severity': 'Medium',
            'description': 'Debug mode enabled'
        },
        'unsafe_deserialization': {
            'patterns': [
                r'pickle\.loads',
                r'yaml\.load\s*\(',
                r'marshal\.loads',
            ],
            'severity': 'High',
            'description': 'Unsafe deserialization detected'
        },
        'jwt_secret': {
            'patterns': [
                r'jwt[_-]?secret\s*=\s*["\']([^"\']+)["\']',
                r'secret[_-]?key\s*=\s*["\']([^"\']+)["\']',
            ],
            'severity': 'Critical',
            'description': 'Hardcoded JWT secret detected'
        },
        'sap_credentials': {
            'patterns': [
                r'sap[_-]?password\s*=\s*["\']([^"\']+)["\']',
                r'sap[_-]?user\s*=\s*["\']([^"\']+)["\']',
                r'client[_-]?secret\s*=\s*["\']([^"\']+)["\']',
            ],
            'severity': 'Critical',
            'description': 'Hardcoded SAP credentials detected'
        },
        'ssl_verification_disabled': {
            'patterns': [
                r'verify\s*=\s*False',
                r'ssl[_-]?verify\s*=\s*False',
                r'VERIFY_SSL\s*=\s*False',
            ],
            'severity': 'High',
            'description': 'SSL certificate verification disabled'
        }
    }
    
    def scan_code(self, code: str) -> List[ScannerFinding]:
        """
        Scan code for security vulnerabilities using pattern matching
        
        Args:
            code: Source code to scan
            
        Returns:
            List of ScannerFinding objects
        """
        findings = []
        lines = code.split('\n')
        
        for vuln_type, config in self.PATTERNS.items():
            for pattern in config['patterns']:
                for line_num, line in enumerate(lines, 1):
                    # Skip comments
                    if line.strip().startswith('#'):
                        continue
                    
                    match = re.search(pattern, line, re.IGNORECASE)
                    if match:
                        finding = ScannerFinding(
                            type=vuln_type.replace('_', ' ').title(),
                            severity=config['severity'],
                            line=line_num,
                            description=config['description'],
                            pattern_matched=match.group(0),
                            confidence=0.9  # High confidence for pattern matches
                        )
                        findings.append(finding)
        
        return findings
    
    def detect_secrets_entropy(self, code: str, threshold: float = 4.5) -> List[ScannerFinding]:
        """
        Detect high-entropy strings that might be secrets
        
        Args:
            code: Source code to scan
            threshold: Entropy threshold (default 4.5)
            
        Returns:
            List of potential secrets
        """
        import math
        from collections import Counter
        
        findings = []
        lines = code.split('\n')
        
        # Pattern for string assignments
        string_pattern = r'["\']([A-Za-z0-9+/=]{20,})["\']'
        
        for line_num, line in enumerate(lines, 1):
            matches = re.finditer(string_pattern, line)
            for match in matches:
                string_value = match.group(1)
                
                # Calculate Shannon entropy
                counter = Counter(string_value)
                length = len(string_value)
                entropy = -sum(
                    (count / length) * math.log2(count / length)
                    for count in counter.values()
                )
                
                if entropy >= threshold:
                    finding = ScannerFinding(
                        type='High Entropy String',
                        severity='Medium',
                        line=line_num,
                        description=f'High entropy string detected (entropy: {entropy:.2f})',
                        pattern_matched=string_value[:50] + '...' if len(string_value) > 50 else string_value,
                        confidence=min(0.9, entropy / 6.0)  # Normalize confidence
                    )
                    findings.append(finding)
        
        return findings


if __name__ == "__main__":
    scanner = StaticCodeScanner()
    
    # Test code
    test_code = '''
import sqlite3

# Hardcoded credentials
password = "SuperSecret123!"
api_key = "sk-1234567890abcdefghijklmnop"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"

def get_user(user_id):
    # SQL Injection
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
    
def execute_cmd(cmd):
    # Command Injection
    os.system("ping " + cmd)
    
# Weak crypto
import hashlib
hash = hashlib.md5(password.encode())

# Debug mode
DEBUG = True
'''
    
    findings = scanner.scan_code(test_code)
    
    print(f"🔍 Static Scanner found {len(findings)} issues:\n")
    for finding in findings:
        print(f"  [{finding.severity}] {finding.type}")
        print(f"  Line {finding.line}: {finding.description}")
        print(f"  Pattern: {finding.pattern_matched}\n")
