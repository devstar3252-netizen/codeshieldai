"""
Code Analyzer Agent - Detects security vulnerabilities in code

This agent analyzes code for common security vulnerabilities including:
- Hardcoded credentials
- SQL Injection
- XSS, Command Injection
- Insecure deserialization
- Missing input validation
- Unsafe logging
- Insecure SAP RFC destinations
"""

import sys
import json
from typing import Dict, List, Any
import google.generativeai as genai
from dataclasses import dataclass

# Fix Windows console encoding for emojis
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding='utf-8')


@dataclass
class Vulnerability:
    """Represents a detected vulnerability"""
    type: str
    severity: str
    line: int
    description: str
    confidence: float
    code_snippet: str


class CodeAnalyzerAgent:
    """Agent responsible for analyzing code and detecting security vulnerabilities"""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.model_name = config.get('gemini', {}).get('model_name', 'gemini-2.0-flash-exp')
        self.temperature = config.get('gemini', {}).get('temperature', 0.2)
        self.confidence_threshold = config.get('agents', {}).get('code_analyzer', {}).get('confidence_threshold', 0.7)
        
        # Initialize Gemini
        genai.configure(api_key=config.get('gemini_api_key'))
        self.model = genai.GenerativeModel(self.model_name)
    
    def get_analysis_prompt(self, code: str, file_path: str) -> str:
        """Generate the analysis prompt for the LLM"""
        return f"""You are a senior security architect specializing in secure coding practices and vulnerability detection.

Analyze the following code for security vulnerabilities. Focus on:

1. **Hardcoded Credentials**: Passwords, API keys, tokens, secrets in code
2. **SQL Injection**: Unsafe SQL query construction, string concatenation
3. **Cross-Site Scripting (XSS)**: Unescaped user input in HTML/JavaScript
4. **Command Injection**: Unsafe system command execution
5. **Insecure Deserialization**: Unsafe pickle/eval usage
6. **Missing Input Validation**: Unvalidated user inputs
7. **Unsafe Logging**: Logging sensitive data (passwords, tokens, PII)
8. **Insecure SAP Configurations**: RFC destinations, API endpoints without auth
9. **Path Traversal**: Unsafe file path operations
10. **Weak Cryptography**: MD5, SHA1, weak encryption

**File Path**: {file_path}

**Code to Analyze**:
```
{code}
```

**Output Format** (JSON only, no markdown):
{{
  "vulnerabilities": [
    {{
      "type": "SQL Injection",
      "severity": "High|Medium|Low|Critical",
      "line": 42,
      "description": "Detailed description of the vulnerability",
      "confidence": 0.92,
      "code_snippet": "The vulnerable code line",
      "owasp_category": "A03:2021-Injection",
      "cwe_id": "CWE-89"
    }}
  ],
  "summary": "Overall security assessment",
  "risk_level": "Critical|High|Medium|Low"
}}

Be precise. Only report actual vulnerabilities with high confidence. Provide line numbers and code snippets.
"""
    
    def analyze_code(self, code: str, file_path: str = "unknown") -> List[Vulnerability]:
        """
        Analyze code for security vulnerabilities
        
        Args:
            code: The source code to analyze
            file_path: Path to the file being analyzed
            
        Returns:
            List of detected vulnerabilities
        """
        prompt = self.get_analysis_prompt(code, file_path)
        
        try:
            response = self.model.generate_content(
                prompt,
                generation_config={
                    'temperature': self.temperature,
                    'max_output_tokens': 8192,
                }
            )
            
            # Robust JSON extraction
            response_text = response.text.strip()
            
            # Find JSON block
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
            
            # Convert to Vulnerability objects
            vulnerabilities = []
            for vuln_data in result.get('vulnerabilities', []):
                if vuln_data.get('confidence', 0) >= self.confidence_threshold:
                    vuln = Vulnerability(
                        type=vuln_data.get('type', 'Unknown'),
                        severity=vuln_data.get('severity', 'Medium'),
                        line=vuln_data.get('line', 0),
                        description=vuln_data.get('description', ''),
                        confidence=vuln_data.get('confidence', 0.0),
                        code_snippet=vuln_data.get('code_snippet', '')
                    )
                    vulnerabilities.append(vuln)
            
            return vulnerabilities
            
        except Exception as e:
            print(f"Error analyzing code: {e}")
            return []
    
    def analyze_diff(self, diff: str) -> List[Vulnerability]:
        """
        Analyze a git diff for security vulnerabilities
        
        Args:
            diff: Git diff content
            
        Returns:
            List of detected vulnerabilities
        """
        # Extract added lines from diff
        added_lines = []
        current_file = ""
        
        for line in diff.split('\n'):
            if line.startswith('+++'):
                current_file = line[6:].strip()
            elif line.startswith('+') and not line.startswith('+++'):
                added_lines.append(line[1:])
        
        code = '\n'.join(added_lines)
        return self.analyze_code(code, current_file)


if __name__ == "__main__":
    # Example usage
    import yaml
    
    with open('../config/config.yaml', 'r') as f:
        config = yaml.safe_load(f)
    
    # Sample vulnerable code
    vulnerable_code = '''
import sqlite3

def get_user(user_id):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # SQL Injection vulnerability
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
    return cursor.fetchone()

def authenticate(username, password):
    # Hardcoded credentials
    admin_password = "admin123"
    api_key = "sk-1234567890abcdef"
    
    if password == admin_password:
        return True
    return False
'''
    
    agent = CodeAnalyzerAgent(config)
    vulnerabilities = agent.analyze_code(vulnerable_code, "example.py")
    
    print(f"\n🔍 Found {len(vulnerabilities)} vulnerabilities:\n")
    for vuln in vulnerabilities:
        print(f"  [{vuln.severity}] {vuln.type}")
        print(f"  Line {vuln.line}: {vuln.description}")
        print(f"  Confidence: {vuln.confidence:.2%}\n")
