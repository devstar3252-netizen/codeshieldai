"""
Unit tests for Security Guardian agents
"""

import pytest
import sys
import os

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.code_analyzer_agent import CodeAnalyzerAgent
from tools.static_code_scanner import StaticCodeScanner
from tools.ast_parser import analyze_python_code


# Sample vulnerable code for testing
VULNERABLE_CODE = '''
import sqlite3

def get_user(user_id):
    # SQL Injection
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
    return cursor.fetchone()

def authenticate(password):
    # Hardcoded credentials
    admin_password = "admin123"
    if password == admin_password:
        return True
    return False
'''


class TestStaticCodeScanner:
    """Test static code scanner"""
    
    def test_scanner_initialization(self):
        """Test scanner can be initialized"""
        scanner = StaticCodeScanner()
        assert scanner is not None
    
    def test_detect_sql_injection(self):
        """Test SQL injection detection"""
        scanner = StaticCodeScanner()
        findings = scanner.scan_code(VULNERABLE_CODE)
        
        sql_findings = [f for f in findings if 'sql' in f.type.lower()]
        assert len(sql_findings) > 0
    
    def test_detect_hardcoded_password(self):
        """Test hardcoded password detection"""
        scanner = StaticCodeScanner()
        findings = scanner.scan_code(VULNERABLE_CODE)
        
        password_findings = [f for f in findings if 'password' in f.type.lower()]
        assert len(password_findings) > 0
    
    def test_entropy_detection(self):
        """Test high-entropy string detection"""
        scanner = StaticCodeScanner()
        code_with_secret = 'api_key = "sk-AbCdEfGh1234567890XyZ"'
        findings = scanner.detect_secrets_entropy(code_with_secret)
        
        assert len(findings) > 0


class TestASTParser:
    """Test AST parser"""
    
    def test_ast_analysis(self):
        """Test AST can analyze code"""
        findings = analyze_python_code(VULNERABLE_CODE)
        assert findings is not None
    
    def test_detect_dangerous_functions(self):
        """Test detection of eval/exec"""
        code = 'eval(user_input)'
        findings = analyze_python_code(code)
        
        dangerous = [f for f in findings if 'dangerous' in f.type.lower()]
        assert len(dangerous) > 0
    
    def test_detect_hardcoded_credentials_ast(self):
        """Test AST detection of hardcoded credentials"""
        findings = analyze_python_code(VULNERABLE_CODE)
        
        cred_findings = [f for f in findings if 'credential' in f.type.lower()]
        assert len(cred_findings) > 0


class TestIntegration:
    """Integration tests"""
    
    def test_full_scan_workflow(self):
        """Test complete scan workflow"""
        # This would require API keys, so we'll skip in CI
        # In local testing, this would run the full orchestrator
        pass


if __name__ == "__main__":
    # Run tests
    pytest.main([__file__, '-v'])
