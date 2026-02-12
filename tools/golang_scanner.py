"""
Golang-Specific Vulnerability Scanner

Detects Golang-specific security issues including:
- Base64-encoded dangerous strings
- Command injection patterns
- Insecure deserialization
- Race conditions
- Buffer overflows
- Unsafe pointer usage
- CGO vulnerabilities
"""

import re
import base64
import sys
from typing import List, Dict, Any
from dataclasses import dataclass

# Fix Windows console encoding
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding='utf-8')


@dataclass
class GolangVulnerability:
    """Golang-specific vulnerability"""
    type: str
    line: int
    severity: str
    description: str
    code_snippet: str
    recommendation: str
    cwe_id: str


class GolangSecurityScanner:
    """Scanner for Golang-specific security vulnerabilities"""
    
    # Base64-encoded suspicious patterns
    SUSPICIOUS_BASE64_PATTERNS = [
        b'eval',
        b'exec',
        b'system',
        b'cmd.exe',
        b'/bin/sh',
        b'bash',
        b'powershell',
        b'subprocess',
        b'os.system',
        b'Runtime.getRuntime',
        b'Process',
        b'password',
        b'secret',
        b'token',
        b'api_key',
        b'apikey',
        b'private_key'
    ]
    
    # Golang-specific dangerous patterns
    GOLANG_PATTERNS = {
        'command_injection': [
            r'exec\.Command\([^)]*\+[^)]*\)',
            r'exec\.CommandContext\([^)]*\+[^)]*\)',
            r'os\.Exec\([^)]*\+[^)]*\)',
            r'syscall\.Exec\([^)]*\+[^)]*\)',
        ],
        'sql_injection': [
            r'db\.Query\([^)]*\+[^)]*\)',
            r'db\.Exec\([^)]*\+[^)]*\)',
            r'db\.QueryRow\([^)]*fmt\.Sprintf[^)]*\)',
            r'\.Raw\([^)]*\+[^)]*\)',  # GORM
        ],
        'path_traversal': [
            r'os\.Open\([^)]*\+[^)]*\)',
            r'ioutil\.ReadFile\([^)]*\+[^)]*\)',
            r'os\.ReadFile\([^)]*\+[^)]*\)',
            r'filepath\.Join\([^)]*req\.[^)]*\)',
        ],
        'unsafe_deserialization': [
            r'json\.Unmarshal\([^)]*interface\{\}',
            r'gob\.Decode\(',
            r'xml\.Unmarshal\([^)]*interface\{\}',
            r'yaml\.Unmarshal\([^)]*interface\{\}',
        ],
        'race_condition': [
            r'go\s+func\([^)]*\)\s*\{[^}]*[a-zA-Z_][a-zA-Z0-9_]*\s*=',
            r'go\s+[a-zA-Z_][a-zA-Z0-9_]*\([^)]*\)',
        ],
        'hardcoded_credentials': [
            r'password\s*:=\s*["\']',
            r'apiKey\s*:=\s*["\']',
            r'secret\s*:=\s*["\']',
            r'token\s*:=\s*["\']',
            r'const\s+[Pp]assword\s*=',
            r'const\s+[Aa]pi[Kk]ey\s*=',
        ],
        'unsafe_pointer': [
            r'unsafe\.Pointer\(',
            r'uintptr\(',
            r'reflect\.SliceHeader',
            r'reflect\.StringHeader',
        ],
        'weak_crypto': [
            r'md5\.New\(',
            r'sha1\.New\(',
            r'des\.NewCipher\(',
            r'rc4\.NewCipher\(',
            r'crypto/md5',
            r'crypto/sha1',
            r'crypto/des',
            r'crypto/rc4',
        ],
        'cgo_issues': [
            r'C\.[a-zA-Z_][a-zA-Z0-9_]*\([^)]*string\(',
            r'C\.CString\([^)]*\+',
            r'C\.malloc\(',
            r'C\.free\(',
        ],
        'time_of_check_to_time_of_use': [
            r'os\.Stat\([^)]*\)\s*\n\s*.*os\.Open\(',
            r'os\.IsExist\([^)]*\)\s*\{[^}]*os\.Create\(',
        ],
        'goroutine_leak': [
            r'go\s+func\([^)]*\)\s*\{[^}]*for\s*\{[^}]*\}[^}]*\}',
            r'go\s+func\([^)]*\)\s*\{(?!.*defer.*wg\.Done)',
        ],
    }
    
    def __init__(self):
        self.vulnerabilities: List[GolangVulnerability] = []
    
    def scan_code(self, code: str, file_path: str = "unknown.go") -> List[GolangVulnerability]:
        """
        Scan Golang code for security vulnerabilities
        
        Args:
            code: Golang source code
            file_path: Path to the file
            
        Returns:
            List of GolangVulnerability objects
        """
        self.vulnerabilities = []
        lines = code.split('\n')
        
        # Check for base64-encoded dangerous strings
        self._scan_base64_strings(code, lines)
        
        # Check for pattern-based vulnerabilities
        self._scan_patterns(code, lines)
        
        # Check for specific Golang anti-patterns
        self._scan_golang_antipatterns(code, lines)
        
        return self.vulnerabilities
    
    def _scan_base64_strings(self, code: str, lines: List[str]):
        """Scan for base64-encoded dangerous strings"""
        # Find all base64 strings
        base64_pattern = r'["\']([A-Za-z0-9+/=]{20,})["\']'
        
        for line_num, line in enumerate(lines, 1):
            matches = re.finditer(base64_pattern, line)
            
            for match in matches:
                base64_str = match.group(1)
                
                try:
                    # Try to decode
                    decoded = base64.b64decode(base64_str, validate=True)
                    
                    # Check for suspicious patterns
                    for suspicious in self.SUSPICIOUS_BASE64_PATTERNS:
                        if suspicious.lower() in decoded.lower():
                            self.vulnerabilities.append(GolangVulnerability(
                                type='Base64 Encoded Dangerous String',
                                line=line_num,
                                severity='HIGH',
                                description=f'Base64-encoded suspicious string found: {suspicious.decode(errors="ignore")}',
                                code_snippet=line.strip(),
                                recommendation='Avoid encoding sensitive commands or credentials in base64. Use secure key management.',
                                cwe_id='CWE-798'
                            ))
                            break
                            
                except Exception:
                    # Not valid base64 or can't decode
                    pass
    
    def _scan_patterns(self, code: str, lines: List[str]):
        """Scan for pattern-based vulnerabilities"""
        
        for vuln_type, patterns in self.GOLANG_PATTERNS.items():
            for pattern in patterns:
                matches = re.finditer(pattern, code, re.MULTILINE | re.IGNORECASE)
                
                for match in matches:
                    # Find line number
                    line_num = code[:match.start()].count('\n') + 1
                    line_content = lines[line_num - 1].strip() if line_num <= len(lines) else match.group(0)
                    
                    vuln = self._create_vulnerability(vuln_type, line_num, line_content, match.group(0))
                    if vuln:
                        self.vulnerabilities.append(vuln)
    
    def _scan_golang_antipatterns(self, code: str, lines: List[str]):
        """Scan for Golang-specific anti-patterns"""
        
        # Check for missing error handling
        error_patterns = [
            r'(\w+)\s*:=\s*[^;]+\n(?!\s*if\s+\1\s*!=\s*nil)',
            r',\s*err\s*:=\s*[^;]+\n(?!\s*if\s+err\s*!=\s*nil)',
        ]
        
        for pattern in error_patterns:
            matches = re.finditer(pattern, code, re.MULTILINE)
            for match in matches:
                line_num = code[:match.start()].count('\n') + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ''
                
                self.vulnerabilities.append(GolangVulnerability(
                    type='Missing Error Handling',
                    line=line_num,
                    severity='MEDIUM',
                    description='Error value may not be checked, leading to silent failures',
                    code_snippet=line_content,
                    recommendation='Always check error values: if err != nil { return err }',
                    cwe_id='CWE-252'
                ))
        
        # Check for defer in loops
        defer_in_loop = r'for\s+[^{]*\{[^}]*defer\s+'
        matches = re.finditer(defer_in_loop, code, re.MULTILINE)
        for match in matches:
            line_num = code[:match.start()].count('\n') + 1
            self.vulnerabilities.append(GolangVulnerability(
                type='Defer in Loop',
                line=line_num,
                severity='HIGH',
                description='defer in loop can cause resource exhaustion or memory leaks',
                code_snippet=match.group(0)[:100],
                recommendation='Move defer outside loop or use explicit cleanup',
                cwe_id='CWE-404'
            ))
    
    def _create_vulnerability(
        self, 
        vuln_type: str, 
        line_num: int, 
        line_content: str, 
        matched_code: str
    ) -> GolangVulnerability:
        """Create vulnerability object based on type"""
        
        vulnerability_info = {
            'command_injection': {
                'severity': 'CRITICAL',
                'description': 'Command injection via exec.Command with concatenated input',
                'recommendation': 'Use parameterized commands. Validate and sanitize all inputs.',
                'cwe_id': 'CWE-78'
            },
            'sql_injection': {
                'severity': 'CRITICAL',
                'description': 'SQL injection via string concatenation in database query',
                'recommendation': 'Use prepared statements with parameterized queries',
                'cwe_id': 'CWE-89'
            },
            'path_traversal': {
                'severity': 'HIGH',
                'description': 'Path traversal vulnerability in file operations',
                'recommendation': 'Use filepath.Clean() and validate paths against whitelist',
                'cwe_id': 'CWE-22'
            },
            'unsafe_deserialization': {
                'severity': 'HIGH',
                'description': 'Unsafe deserialization into interface{} type',
                'recommendation': 'Use concrete types for unmarshaling. Validate input data.',
                'cwe_id': 'CWE-502'
            },
            'race_condition': {
                'severity': 'MEDIUM',
                'description': 'Potential race condition in goroutine',
                'recommendation': 'Use sync.Mutex, channels, or sync/atomic for synchronization',
                'cwe_id': 'CWE-362'
            },
            'hardcoded_credentials': {
                'severity': 'CRITICAL',
                'description': 'Hardcoded credentials in source code',
                'recommendation': 'Use environment variables, secrets manager, or config files',
                'cwe_id': 'CWE-798'
            },
            'unsafe_pointer': {
                'severity': 'HIGH',
                'description': 'Unsafe pointer usage can lead to memory corruption',
                'recommendation': 'Avoid unsafe package unless absolutely necessary. Use safe alternatives.',
                'cwe_id': 'CWE-822'
            },
            'weak_crypto': {
                'severity': 'HIGH',
                'description': 'Weak or broken cryptographic algorithm',
                'recommendation': 'Use SHA-256/SHA-3, AES, or ChaCha20. Avoid MD5, SHA1, DES, RC4.',
                'cwe_id': 'CWE-327'
            },
            'cgo_issues': {
                'severity': 'MEDIUM',
                'description': 'Potential memory safety issue in CGO code',
                'recommendation': 'Carefully manage C memory. Use defer C.free() for cleanup.',
                'cwe_id': 'CWE-404'
            },
            'time_of_check_to_time_of_use': {
                'severity': 'MEDIUM',
                'description': 'TOCTOU race condition in file operations',
                'recommendation': 'Use atomic operations or proper locking mechanisms',
                'cwe_id': 'CWE-367'
            },
            'goroutine_leak': {
                'severity': 'MEDIUM',
                'description': 'Potential goroutine leak from unbounded loop or missing cleanup',
                'recommendation': 'Use context.Context for cancellation. Ensure goroutines can exit.',
                'cwe_id': 'CWE-772'
            },
        }
        
        info = vulnerability_info.get(vuln_type)
        if not info:
            return None
        
        return GolangVulnerability(
            type=vuln_type.replace('_', ' ').title(),
            line=line_num,
            severity=info['severity'],
            description=info['description'],
            code_snippet=line_content[:200],
            recommendation=info['recommendation'],
            cwe_id=info['cwe_id']
        )


if __name__ == "__main__":
    # Test scanner
    test_go_code = '''
package main

import (
    "database/sql"
    "encoding/base64"
    "fmt"
    "os/exec"
)

func vulnerableFunction(userInput string) {
    // Command injection
    cmd := exec.Command("sh", "-c", "echo " + userInput)
    cmd.Run()
    
    // SQL injection
    db, _ := sql.Open("postgres", "connection_string")
    query := "SELECT * FROM users WHERE id = " + userInput
    rows, _ := db.Query(query)
    
    // Hardcoded credentials
    password := "admin123"
    apiKey := "sk_live_abcdefgh123456"
    
    // Base64 encoded command
    encoded := "ZXZhbCgic3lzdGVtKCdjbWQuZXhlJykiKQ=="
    decoded, _ := base64.StdEncoding.DecodeString(encoded)
    fmt.Println(string(decoded))
}
'''
    
    scanner = GolangSecurityScanner()
    vulnerabilities = scanner.scan_code(test_go_code)
    
    print(f"🔍 Found {len(vulnerabilities)} Golang vulnerabilities:\n")
    for vuln in vulnerabilities:
        print(f"  ⚠️  {vuln.type} (Line {vuln.line})")
        print(f"      Severity: {vuln.severity}")
        print(f"      CWE: {vuln.cwe_id}")
        print(f"      Description: {vuln.description}")
        print(f"      Code: {vuln.code_snippet[:80]}...")
        print()
