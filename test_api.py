"""
Quick test to verify Gemini API connection
"""
import os
from dotenv import load_dotenv
import google.generativeai as genai

# Load environment variables
load_dotenv()

# Get API key
api_key = os.getenv('GEMINI_API_KEY')

if not api_key:
    print("❌ GEMINI_API_KEY not found in .env file")
    exit(1)

print(f"✅ API Key found: {api_key[:10]}...")

# Configure Gemini
try:
    genai.configure(api_key=api_key)
    print("✅ Gemini configured successfully")
    
    # Test with a simple prompt
    model = genai.GenerativeModel('gemini-2.5-flash')
    print("✅ Model initialized: gemini-2.5-flash")
    
    print("\n🧪 Testing API with a simple security question...")
    response = model.generate_content("What is SQL injection in one sentence?")
    
    print("\n✅ API Response:")
    print(response.text)
    
    print("\n🎉 SUCCESS! Gemini API is working perfectly!")
    
except Exception as e:
    print(f"\n❌ Error: {e}")
    print("\nPlease check:")
    print("1. API key is correct")
    print("2. You have internet connection")
    print("3. Gemini API is enabled for your account")
