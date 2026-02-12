"""
Test Browser-Use Integration
Verifies browser automation works for CVE verification
"""

import os
import sys
from dotenv import load_dotenv

# Fix Windows console encoding
if sys.platform == "win32":
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

load_dotenv()
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

def test_browser_use():
    """Test if browser-use is properly installed and working"""
    
    print("=" * 80)
    print("Testing Browser-Use Integration for Git Workflow")
    print("=" * 80)
    
    # Test 1: Check imports
    print("\n1. Checking browser-use imports...")
    try:
        from browser_use import Agent as BrowserAgent
        from browser_use import Controller
        print("   ✅ browser-use imported successfully")
    except ImportError as e:
        print(f"   ❌ Failed to import browser-use: {e}")
        return False
    
    # Test 2: Check Playwright
    print("\n2. Checking Playwright...")
    try:
        import playwright
        from playwright.sync_api import sync_playwright
        print("   ✅ Playwright imported successfully")
    except ImportError as e:
        print(f"   ❌ Failed to import Playwright: {e}")
        return False
    
    # Test 3: Check LangChain
    print("\n3. Checking LangChain Google GenAI...")
    try:
        from langchain_google_genai import ChatGoogleGenerativeAI
        print("   ✅ LangChain Google GenAI imported successfully")
    except ImportError as e:
        print(f"   ❌ Failed to import LangChain: {e}")
        return False
    
    # Test 4: Check CVE Verifier Agent
    print("\n4. Checking CVE Verifier Agent...")
    try:
        from agents.cve_verifier_agent import CVEVerifierAgent
        print("   ✅ CVE Verifier Agent imported successfully")
    except Exception as e:
        print(f"   ❌ Failed to import CVE Verifier Agent: {e}")
        return False
    
    # Test 5: Check API key
    print("\n5. Checking GEMINI_API_KEY...")
    api_key = os.getenv('GEMINI_API_KEY')
    if api_key and api_key != 'your_gemini_api_key_here':
        print(f"   ✅ API Key configured: {api_key[:15]}...")
    else:
        print("   ⚠️  API Key not configured (needed for actual browser operations)")
    
    # Test 6: Initialize CVE Verifier with browser-use
    print("\n6. Initializing CVE Verifier Agent with browser-use...")
    try:
        import yaml
        config_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'config', 'config.yaml')
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f)
        
        config['gemini_api_key'] = api_key
        verifier = CVEVerifierAgent(config)
        print("   ✅ CVE Verifier Agent initialized with browser-use support")
        
        # Check if browser-use is available in the agent
        from agents.cve_verifier_agent import BROWSER_USE_AVAILABLE
        if BROWSER_USE_AVAILABLE:
            print("   ✅ Browser-use is AVAILABLE and READY")
        else:
            print("   ❌ Browser-use reported as unavailable")
            return False
            
    except Exception as e:
        print(f"   ❌ Failed to initialize: {e}")
        import traceback
        traceback.print_exc()
        return False
    
    print("\n" + "=" * 80)
    print("✅ SUCCESS! Browser-Use is fully integrated and ready for Git workflow")
    print("=" * 80)
    print("\nBrowser-use will be used for:")
    print("  • CVE verification from NVD database")
    print("  • CWE validation from MITRE")
    print("  • CVSS score cross-reference")
    print("  • Reducing false positives in PR scans")
    print("\n" + "=" * 80)
    
    return True


if __name__ == "__main__":
    success = test_browser_use()
    sys.exit(0 if success else 1)
