"""
AST Parser Tool - Abstract Syntax Tree analysis for vulnerability detection

Analyzes code structure to detect security issues
"""

import sys
import ast
from typing import List, Dict, Any
from dataclasses import dataclass

# Fix Windows console encoding for emojis
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding='utf-8')


@dataclass
class ASTFinding:
    """Finding from AST analysis"""
    type: str
    severity: str
    line: int
    description: str
    node_type: str


class ASTSecurityAnalyzer(ast.NodeVisitor):
    """AST-based security analyzer"""
    
    def __init__(self):
        self.findings = []
        self.current_line = 0
    
    def visit_Call(self, node):
        """Analyze function calls"""
        # Check for dangerous functions
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
            
            # eval() and exec() are dangerous
            if func_name in ['eval', 'exec']:
                self.findings.append(ASTFinding(
                    type='Dangerous Function',
                    severity='Critical',
                    line=node.lineno,
                    description=f'Use of {func_name}() can execute arbitrary code',
                    node_type='Call'
                ))
            
            # pickle.loads without validation
            elif func_name == 'loads':
                self.findings.append(ASTFinding(
                    type='Insecure Deserialization',
                    severity='High',
                    line=node.lineno,
                    description='pickle.loads() can execute arbitrary code',
                    node_type='Call'
                ))
        
        # Check for os.system with string concatenation
        elif isinstance(node.func, ast.Attribute):
            if (isinstance(node.func.value, ast.Name) and 
                node.func.value.id == 'os' and 
                node.func.attr == 'system'):
                
                # Check if argument involves concatenation
                if node.args and isinstance(node.args[0], ast.BinOp):
                    self.findings.append(ASTFinding(
                        type='Command Injection',
                        severity='Critical',
                        line=node.lineno,
                        description='os.system() with string concatenation enables command injection',
                        node_type='Call'
                    ))
        
        self.generic_visit(node)
    
    def visit_BinOp(self, node):
        """Analyze binary operations (like string concatenation in SQL)"""
        # Look for SQL query patterns with concatenation
        if isinstance(node.op, ast.Add):
            # Check if this is part of a string operation
            if self._is_string_concat(node):
                # Check if it's in a database-related context
                parent_context = self._get_parent_context(node)
                if any(keyword in str(parent_context).lower() 
                       for keyword in ['select', 'insert', 'update', 'delete', 'query', 'execute']):
                    self.findings.append(ASTFinding(
                        type='SQL Injection',
                        severity='High',
                        line=node.lineno,
                        description='SQL query construction using string concatenation',
                        node_type='BinOp'
                    ))
        
        self.generic_visit(node)
    
    def visit_Assign(self, node):
        """Analyze assignments for hardcoded secrets"""
        # Check for suspicious variable names
        for target in node.targets:
            if isinstance(target, ast.Name):
                var_name = target.id.lower()
                
                # Check for credential-related variable names
                if any(keyword in var_name for keyword in 
                       ['password', 'secret', 'api_key', 'token', 'apikey']):
                    
                    # Check if assigned a string literal
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        self.findings.append(ASTFinding(
                            type='Hardcoded Credentials',
                            severity='Critical',
                            line=node.lineno,
                            description=f'Hardcoded credential in variable "{target.id}"',
                            node_type='Assign'
                        ))
        
        self.generic_visit(node)
    
    def visit_Compare(self, node):
        """Analyze comparisons"""
        # Check for weak password comparisons
        if isinstance(node.left, ast.Name):
            var_name = node.left.id.lower()
            if 'password' in var_name or 'secret' in var_name:
                # Check if comparing with string literal
                for comparator in node.comparators:
                    if isinstance(comparator, ast.Constant):
                        self.findings.append(ASTFinding(
                            type='Weak Authentication',
                            severity='High',
                            line=node.lineno,
                            description='Password comparison with hardcoded value',
                            node_type='Compare'
                        ))
        
        self.generic_visit(node)
    
    def _is_string_concat(self, node):
        """Check if node represents string concatenation"""
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return True
        return False
    
    def _get_parent_context(self, node):
        """Get parent context (simplified)"""
        # This is a simplified version
        # In production, you'd maintain a parent stack
        return ""


def analyze_python_code(code: str) -> List[ASTFinding]:
    """
    Analyze Python code using AST
    
    Args:
        code: Python source code
        
    Returns:
        List of security findings
    """
    try:
        tree = ast.parse(code)
        analyzer = ASTSecurityAnalyzer()
        analyzer.visit(tree)
        return analyzer.findings
    except SyntaxError as e:
        print(f"Syntax error in code: {e}")
        return []


if __name__ == "__main__":
    test_code = '''
import os
import pickle

# Hardcoded credentials
api_key = "sk-1234567890"
password = "admin123"

def get_user(user_id):
    # SQL injection via concatenation
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)

def run_command(cmd):
    # Command injection
    os.system("ping " + cmd)

def authenticate(pwd):
    # Weak authentication
    if pwd == "admin123":
        return True

def load_data(data):
    # Insecure deserialization
    obj = pickle.loads(data)
    return obj

def dangerous():
    # Dangerous eval
    eval(user_input)
'''
    
    findings = analyze_python_code(test_code)
    
    print(f"🔍 AST Analyzer found {len(findings)} issues:\n")
    for finding in findings:
        print(f"  [{finding.severity}] {finding.type}")
        print(f"  Line {finding.line}: {finding.description}\n")
