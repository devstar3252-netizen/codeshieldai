"""
Secure Refactor Agent - Auto-rewrites vulnerable code

This agent takes vulnerable code and rewrites it securely while:
- Preserving business logic
- Following secure coding best practices
- Ensuring code compiles and runs
- Following SAP coding standards
"""

import sys
import json
from typing import Dict, Any, Optional
import google.generativeai as genai
from dataclasses import dataclass

# Fix Windows console encoding for emojis
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding='utf-8')


@dataclass
class SecureRefactorResult:
    """Result of secure code refactoring"""
    original_code: str
    refactored_code: str
    explanation: str
    changes_made: list
    security_improvements: list
    preserves_logic: bool
    compiles: bool


class SecureRefactorAgent:
    """Agent responsible for rewriting vulnerable code securely"""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.model_name = config.get('gemini', {}).get('model_name', 'gemini-2.0-flash')
        self.temperature = config.get('gemini', {}).get('temperature', 0.2)
        
        # Initialize Gemini
        genai.configure(api_key=config.get('gemini_api_key'))
        self.model = genai.GenerativeModel(self.model_name)
    
    def get_refactor_prompt(self, vulnerability_type: str, vulnerable_code: str, 
                           description: str, language: str = "python") -> str:
        """Generate refactoring prompt"""
        return f"""You are a senior software engineer and security expert specializing in secure code refactoring.

**Task**: Rewrite the following vulnerable code to eliminate the security vulnerability while preserving all business logic.

**Vulnerability Type**: {vulnerability_type}
**Description**: {description}
**Programming Language**: {language}

**Vulnerable Code**:
```{language}
{vulnerable_code}
```

**Requirements**:
1. **Eliminate the vulnerability** completely
2. **Preserve business logic** - the code must do the same thing functionally
3. **Follow best practices** for {language}
4. **Add security comments** explaining the fix
5. **Ensure code compiles** and runs correctly - do NOT provide just a snippet, provide the FULL corrected code block that can replace the original.
6. **Use modern, idiomatic** {language} patterns
7. **Follow SAP coding standards** if applicable
8. **Verify libraries**: Ensure any imported libraries (like 'html') actually exist in standard python or common packages.

**Common Secure Patterns**:

**SQL Injection** → Use parameterized queries:
```python
# ❌ Vulnerable
query = "SELECT * FROM users WHERE id = " + user_id
# ✅ Secure
query = "SELECT * FROM users WHERE id = %s"
cursor.execute(query, (user_id,))
```

**Hardcoded Credentials** → Use environment variables:
```python
# ❌ Vulnerable
api_key = "sk-1234567890"
# ✅ Secure
import os
api_key = os.getenv('API_KEY')
```

**Command Injection** → Use subprocess with list arguments:
```python
# ❌ Vulnerable
os.system("ping " + user_input)
# ✅ Secure
subprocess.run(['ping', user_input], check=True)
```

**XSS** → Escape output:
```python
# ❌ Vulnerable
html = f"<div>{{user_input}}</div>"
# ✅ Secure
import html
safe_input = html.escape(user_input)
html = f"<div>{{safe_input}}</div>"
```

**Output Format** (JSON only):
{{
  "refactored_code": "The COMPLETE secure code block (function or class) that is fully compilable/runnable",
  "explanation": "Clear explanation of what was changed and why",
  "changes_made": [
    "Replaced string concatenation with parameterized query",
    "Added input validation"
  ],
  "security_improvements": [
    "Eliminates SQL injection risk",
    "Follows principle of least privilege"
  ],
  "preserves_logic": true,
  "additional_recommendations": [
    "Consider adding rate limiting",
    "Add logging for security events"
  ]
}}

Provide ONLY the JSON output, no additional text.
"""
    
    def refactor_code(self, vulnerability_type: str, vulnerable_code: str, 
                     description: str, language: str = "python") -> SecureRefactorResult:
        """
        Refactor vulnerable code to make it secure
        
        Args:
            vulnerability_type: Type of vulnerability to fix
            vulnerable_code: The vulnerable code snippet
            description: Description of the vulnerability
            language: Programming language
            
        Returns:
            SecureRefactorResult with refactored code and explanation
        """
        prompt = self.get_refactor_prompt(vulnerability_type, vulnerable_code, description, language)
        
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
            json_match = re.search(r'(\{.*\})', response_text, re.DOTALL)
            if json_match:
                response_text = json_match.group(0)
            elif response_text.startswith('```'):
                response_text = response_text.split('```')[1]
                if response_text.startswith('json'):
                    response_text = response_text[4:]
            
            response_text = response_text.strip()
            
            try:
                result = json.loads(response_text)
            except json.JSONDecodeError:
                # Fallback: try to fix common JSON issues or use raw text if simple
                print(f"Warning: Failed to parse JSON response. Raw: {response_text[:100]}...")
                return SecureRefactorResult(
                    original_code=vulnerable_code,
                    refactored_code="# Error parsing AI response",
                    explanation="Failed to parse AI response",
                    changes_made=[],
                    security_improvements=[],
                    preserves_logic=False,
                    compiles=False
                )
            
            refactored_code = result.get('refactored_code', '')
            
            # Simple syntax check for Python
            compiles = True
            if language.lower() == 'python':
                try:
                    compile(refactored_code, '<string>', 'exec')
                except SyntaxError:
                    compiles = False

            return SecureRefactorResult(
                original_code=vulnerable_code,
                refactored_code=refactored_code,
                explanation=result.get('explanation', ''),
                changes_made=result.get('changes_made', []),
                security_improvements=result.get('security_improvements', []),
                preserves_logic=result.get('preserves_logic', True),
                compiles=compiles
            )
            
        except Exception as e:
            print(f"Error refactoring code: {e}")
            return SecureRefactorResult(
                original_code=vulnerable_code,
                refactored_code=vulnerable_code,
                explanation=f"Error during refactoring: {str(e)}",
                changes_made=[],
                security_improvements=[],
                preserves_logic=False,
                compiles=False
            )
    
    def generate_patch(self, file_path: str, line_number: int, 
                      original_code: str, refactored_code: str) -> str:
        """
        Generate a git-style patch file
        
        Args:
            file_path: Path to the file
            line_number: Line number of the vulnerability
            original_code: Original vulnerable code
            refactored_code: Refactored secure code
            
        Returns:
            Git patch string
        """
        patch = f"""--- a/{file_path}
+++ b/{file_path}
@@ -{line_number},1 +{line_number},1 @@
-{original_code}
+{refactored_code}
"""
        return patch
    
    def refactor_multiple(self, vulnerabilities: list) -> list:
        """
        Refactor multiple vulnerabilities
        
        Args:
            vulnerabilities: List of vulnerability dictionaries
            
        Returns:
            List of SecureRefactorResult objects
        """
        results = []
        for vuln in vulnerabilities:
            result = self.refactor_code(
                vulnerability_type=vuln.get('type', 'Unknown'),
                vulnerable_code=vuln.get('code_snippet', ''),
                description=vuln.get('description', ''),
                language=vuln.get('language', 'python')
            )
            results.append(result)
        return results


if __name__ == "__main__":
    import yaml
    
    with open('../config/config.yaml', 'r') as f:
        config = yaml.safe_load(f)
    
    agent = SecureRefactorAgent(config)
    
    # Example 1: SQL Injection
    vulnerable_sql = '''
def get_user(user_id):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
    return cursor.fetchone()
'''
    
    result = agent.refactor_code(
        vulnerability_type="SQL Injection",
        vulnerable_code=vulnerable_sql,
        description="Unsafe SQL query construction using string concatenation",
        language="python"
    )
    
    print("🔧 Secure Refactor Result:\n")
    print("=" * 60)
    print("ORIGINAL CODE:")
    print(result.original_code)
    print("\n" + "=" * 60)
    print("REFACTORED CODE:")
    print(result.refactored_code)
    print("\n" + "=" * 60)
    print("EXPLANATION:")
    print(result.explanation)
    print("\n" + "=" * 60)
    print("CHANGES MADE:")
    for change in result.changes_made:
        print(f"  • {change}")
    print("\n" + "=" * 60)
    print("SECURITY IMPROVEMENTS:")
    for improvement in result.security_improvements:
        print(f"  ✓ {improvement}")
