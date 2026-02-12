"""
Simple Flow Demo - Security Guardian
Quick demonstration of the vulnerability scanning system
"""

import os
import sys
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Add to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from orchestrator.security_guardian import SecurityGuardianOrchestrator


def main():
    """Run simple vulnerability scanning demo"""
    
    print("""
╔════════════════════════════════════════════════════════════════════╗
║                    Security Guardian                               ║
║              Multi-Agent Vulnerability Scanner                     ║
╚════════════════════════════════════════════════════════════════════╝
""")
    
    # Check API key
    api_key = os.getenv('GEMINI_API_KEY')
    if not api_key or api_key == ' your_gemini_api_key_here':
        print("❌ GEMINI_API_KEY not configured in .env file")
        return
    
    print(f"✅ API Key: {api_key[:15]}...\n")
    
    # Initialize system
    print("Initializing agents...")
    orchestrator = SecurityGuardianOrchestrator()
    print()
    
    # Simple test case
    vulnerable_code = '''
import sqlite3

def login(username, password):
    """User login function"""
    db = sqlite3.connect('users.db')
    cursor = db.cursor()
    query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'"
    cursor.execute(query)
    return cursor.fetchone()
'''
    
    print("=" * 80)
    print("Testing SQL Injection Detection")
    print("=" * 80)
    print("\nCode to scan:")
    print(vulnerable_code)
    print("\n" + "="*80)
    print("Running scan...")
    print("="*80 + "\n")
    
    try:
        result = orchestrator.scan_code(
            code=vulnerable_code,
            file_path="login.py"
        )
        
        print("\n" + "="*80)
        print("SCAN RESULTS")
        print("="*80)
        print(f"✅ Scan completed successfully!")
        print(f"\n📊 Summary:")
        print(f"  • Vulnerabilities found: {result.vulnerabilities_found}")
        print(f"  • Risk score: {result.risk_score:.2f}/10.0")
        print(f"  • Status: {result.scan_status}")
        
        if result.vulnerabilities_found > 0:
            print(f"\n🔴 Detected Issues:")
            for i, vuln in enumerate(result.vulnerabilities, 1):
                print(f"\n  [{i}] {vuln.get('type', 'Unknown Vulnerability')}")
                print(f"      Severity: {vuln.get('severity', 'N/A')}")
                print(f"      Line: {vuln.get('line', 'N/A')}")
                if 'owasp_category' in vuln:
                    print(f"      OWASP: {vuln['owasp_category']}")
                if 'cwe_id' in vuln:
                    print(f"      CWE: {vuln['cwe_id']}")
                if 'cvss_score' in vuln:
                    print(f"      CVSS Score: {vuln['cvss_score']:.1f}")
        
        print(f"\n✅ Agent Communication: Working")
        print(f"✅ Google Gemini API: Connected")
        print(f"✅ A2A (Agent-to-Agent): Operational\n")
        
        return True
        
    except KeyboardInterrupt:
        print("\n\n⚠️  Test interrupted by user")
        return False
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    success = main()
    if success:
        print("="*80)
        print("✅ Security Guardian is operational and ready for use!")
        print("="*80)

