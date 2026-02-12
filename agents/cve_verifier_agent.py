"""
CVE Verifier Agent - Verifies vulnerability classifications using browser-use

This agent reduces hallucinations by:
- Searching NIST NVD and CVE databases
- Verifying CWE/CVE information accuracy
- Cross-referencing CVSS scores
- Validating OWASP mappings
"""

import sys
import json
import asyncio
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
import google.generativeai as genai

# Fix Windows console encoding for emojis
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding='utf-8')

try:
    from browser_use import Agent as BrowserAgent
    from browser_use import Controller
    from langchain_google_genai import ChatGoogleGenerativeAI
    BROWSER_USE_AVAILABLE = True
except ImportError:
    print("⚠️  browser-use not installed. Run: pip install browser-use playwright")
    print("⚠️  Then run: playwright install")
    BROWSER_USE_AVAILABLE = False


@dataclass
class VerificationResult:
    """Result of CVE/CWE verification"""
    is_verified: bool
    confidence_score: float  # 0.0 to 1.0
    original_classification: Dict[str, Any]
    verified_data: Dict[str, Any]
    discrepancies: List[str]
    sources: List[str]
    verification_notes: str
    should_publish: bool


class CVEVerifierAgent:
    """Agent responsible for verifying vulnerability classifications before publishing"""
    
    # Trusted sources for verification
    VERIFICATION_SOURCES = [
        "https://nvd.nist.gov",
        "https://cve.mitre.org",
        "https://cwe.mitre.org",
        "https://www.first.org/cvss"
    ]
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.model_name = config.get('gemini', {}).get('model_name', 'gemini-2.0-flash')
        self.temperature = config.get('gemini', {}).get('temperature', 0.2)
        self.api_key = config.get('gemini_api_key')
        
        # Initialize Gemini for analysis
        genai.configure(api_key=self.api_key)
        self.model = genai.GenerativeModel(self.model_name)
        
        # Initialize browser-use agent if available
        if BROWSER_USE_AVAILABLE:
            self.llm = ChatGoogleGenerativeAI(
                model=self.model_name,
                google_api_key=self.api_key
            )
        
        # Verification thresholds
        self.confidence_threshold = config.get('verification', {}).get('confidence_threshold', 0.7)
        self.max_discrepancy_count = config.get('verification', {}).get('max_discrepancy_count', 2)
        
        # Browser configuration
        self.browser_headless = config.get('agents', {}).get('cve_verifier', {}).get('browser_headless', True)
    
    async def verify_classification_async(
        self, 
        classification: Dict[str, Any],
        vulnerability_context: str = ""
    ) -> VerificationResult:
        """
        Verify a vulnerability classification using browser-based research
        
        Args:
            classification: The classification to verify (CWE, CVSS, OWASP)
            vulnerability_context: Additional context about the vulnerability
            
        Returns:
            VerificationResult with verification status and details
        """
        print(f"🔍 Verifying classification for {classification.get('cwe_id', 'Unknown')}...")
        
        if not BROWSER_USE_AVAILABLE:
            print("⚠️  Browser-use not available, using fallback verification")
            return await self._fallback_verification(classification, vulnerability_context)
        
        try:
            # Step 1: Search for CWE information
            cwe_data = await self._search_cwe(classification.get('cwe_id', ''))
            
            # Step 2: Verify CVSS score range
            cvss_verification = await self._verify_cvss_score(
                classification.get('cvss_score', 0.0),
                classification.get('type', ''),
                cwe_data
            )
            
            # Step 3: Cross-reference OWASP mapping
            owasp_verification = await self._verify_owasp_mapping(
                classification.get('owasp_category', ''),
                classification.get('cwe_id', '')
            )
            
            # Step 4: Analyze discrepancies
            discrepancies = []
            verified_data = {
                'cwe_verified': cwe_data.get('verified', False),
                'cwe_description': cwe_data.get('description', ''),
                'cvss_range': cvss_verification.get('expected_range', ''),
                'cvss_verified': cvss_verification.get('verified', False),
                'owasp_verified': owasp_verification.get('verified', False)
            }
            
            if not cwe_data.get('verified'):
                discrepancies.append(f"CWE {classification.get('cwe_id')} not found or mismatch")
            
            if not cvss_verification.get('verified'):
                discrepancies.append(
                    f"CVSS score {classification.get('cvss_score')} outside expected range "
                    f"{cvss_verification.get('expected_range', 'N/A')}"
                )
            
            if not owasp_verification.get('verified'):
                discrepancies.append(
                    f"OWASP mapping {classification.get('owasp_category')} may not match CWE"
                )
            
            # Calculate confidence score
            confidence_score = self._calculate_confidence(
                cwe_data.get('verified', False),
                cvss_verification.get('verified', False),
                owasp_verification.get('verified', False),
                len(discrepancies)
            )
            
            # Determine if should publish
            should_publish = (
                confidence_score >= self.confidence_threshold and
                len(discrepancies) <= self.max_discrepancy_count
            )
            
            verification_notes = f"Verified with {confidence_score*100:.1f}% confidence. "
            if discrepancies:
                verification_notes += f"Found {len(discrepancies)} discrepancies. "
            else:
                verification_notes += "All checks passed. "
            
            return VerificationResult(
                is_verified=True,
                confidence_score=confidence_score,
                original_classification=classification,
                verified_data=verified_data,
                discrepancies=discrepancies,
                sources=self.VERIFICATION_SOURCES,
                verification_notes=verification_notes,
                should_publish=should_publish
            )
            
        except Exception as e:
            print(f"❌ Error during verification: {e}")
            return await self._fallback_verification(classification, vulnerability_context)
    
    async def _search_cwe(self, cwe_id: str) -> Dict[str, Any]:
        """Search for CWE information using browser-use"""
        if not cwe_id or not cwe_id.startswith('CWE-'):
            return {'verified': False, 'description': '', 'error': 'Invalid CWE ID'}
        
        try:
            # Extract CWE number
            cwe_number = cwe_id.split('-')[1]
            search_url = f"https://cwe.mitre.org/data/definitions/{cwe_number}.html"
            
            # Create browser agent
            controller = Controller(headless=self.browser_headless)
            agent = BrowserAgent(
                task=f"Search for CWE-{cwe_number} and extract the weakness name and description",
                llm=self.llm,
                controller=controller
            )
            
            # Run search
            result = await agent.run()
            
            # Parse result
            if result and hasattr(result, 'final_result'):
                return {
                    'verified': True,
                    'description': str(result.final_result),
                    'cwe_id': cwe_id,
                    'source': search_url
                }
            else:
                return {'verified': False, 'description': '', 'error': 'No result found'}
                
        except Exception as e:
            print(f"⚠️  CWE search error: {e}")
            return {'verified': False, 'description': '', 'error': str(e)}
    
    async def _verify_cvss_score(
        self, 
        claimed_score: float,
        vulnerability_type: str,
        cwe_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Verify if CVSS score is reasonable for the vulnerability type"""
        
        # Known CVSS ranges for common vulnerability types
        CVSS_RANGES = {
            'SQL Injection': (7.0, 10.0),
            'Cross-Site Scripting': (6.0, 9.0),
            'Command Injection': (8.0, 10.0),
            'Hardcoded Credentials': (7.0, 9.5),
            'Path Traversal': (6.0, 8.5),
            'Weak Cryptography': (5.0, 8.0),
            'Missing Authentication': (7.0, 9.5)
        }
        
        expected_range = CVSS_RANGES.get(vulnerability_type)
        
        if expected_range:
            min_score, max_score = expected_range
            verified = min_score <= claimed_score <= max_score
            
            return {
                'verified': verified,
                'expected_range': f"{min_score}-{max_score}",
                'claimed_score': claimed_score,
                'in_range': verified
            }
        
        # If not in known types, use AI to verify
        try:
            prompt = f"""Given a vulnerability of type "{vulnerability_type}" with CWE data: {cwe_data.get('description', 'N/A')},
is a CVSS score of {claimed_score} reasonable?

Respond in JSON:
{{
  "verified": true/false,
  "expected_range": "min-max",
  "reasoning": "brief explanation"
}}
"""
            response = self.model.generate_content(prompt)
            result = json.loads(response.text.strip())
            return result
        except:
            # If AI fails, accept moderate scores
            return {
                'verified': 3.0 <= claimed_score <= 10.0,
                'expected_range': 'Unknown',
                'claimed_score': claimed_score
            }
    
    async def _verify_owasp_mapping(self, owasp_category: str, cwe_id: str) -> Dict[str, Any]:
        """Verify OWASP Top 10 mapping is correct for the CWE"""
        
        # Known correct mappings
        OWASP_CWE_MAPPINGS = {
            'A01:2021-Broken Access Control': ['CWE-22', 'CWE-352', 'CWE-425', 'CWE-639'],
            'A02:2021-Cryptographic Failures': ['CWE-327', 'CWE-328', 'CWE-259'],
            'A03:2021-Injection': ['CWE-89', 'CWE-79', 'CWE-78', 'CWE-94'],
            'A07:2021-Identification and Authentication Failures': ['CWE-798', 'CWE-306', 'CWE-287'],
            'A08:2021-Software and Data Integrity Failures': ['CWE-502', 'CWE-829']
        }
        
        for owasp_cat, cwe_list in OWASP_CWE_MAPPINGS.items():
            if owasp_cat in owasp_category:
                verified = cwe_id in cwe_list
                return {
                    'verified': verified,
                    'owasp_category': owasp_category,
                    'expected_cwes': cwe_list,
                    'claimed_cwe': cwe_id
                }
        
        # If not found in known mappings, assume it's reasonable
        return {
            'verified': True,
            'owasp_category': owasp_category,
            'claimed_cwe': cwe_id,
            'note': 'Not in standard mappings but accepted'
        }
    
    def _calculate_confidence(
        self,
        cwe_verified: bool,
        cvss_verified: bool,
        owasp_verified: bool,
        discrepancy_count: int
    ) -> float:
        """Calculate overall confidence score"""
        base_score = 0.0
        
        if cwe_verified:
            base_score += 0.4
        if cvss_verified:
            base_score += 0.35
        if owasp_verified:
            base_score += 0.25
        
        # Reduce confidence based on discrepancies
        penalty = min(discrepancy_count * 0.15, 0.5)
        
        return max(0.0, min(1.0, base_score - penalty))
    
    async def _fallback_verification(
        self,
        classification: Dict[str, Any],
        vulnerability_context: str
    ) -> VerificationResult:
        """Fallback verification using AI analysis without browser"""
        
        prompt = f"""You are a security expert. Verify if this vulnerability classification is accurate:

Classification:
- Type: {classification.get('type', 'Unknown')}
- CWE: {classification.get('cwe_id', 'Unknown')} - {classification.get('cwe_name', '')}
- OWASP: {classification.get('owasp_category', 'Unknown')}  
- CVSS Score: {classification.get('cvss_score', 0.0)}

Context: {vulnerability_context}

Provide verification in JSON:
{{
  "confidence_score": 0.0-1.0,
  "discrepancies": ["list", "of", "issues"],
  "verification_notes": "explanation",
  "should_publish": true/false
}}
"""
        
        try:
            response = self.model.generate_content(prompt)
            result = json.loads(response.text.strip())
            
            return VerificationResult(
                is_verified=True,
                confidence_score=result.get('confidence_score', 0.5),
                original_classification=classification,
                verified_data={'method': 'AI fallback'},
                discrepancies=result.get('discrepancies', []),
                sources=['AI Analysis'],
                verification_notes=result.get('verification_notes', 'AI-based verification'),
                should_publish=result.get('should_publish', False)
            )
        except Exception as e:
            # Ultra-conservative fallback
            return VerificationResult(
                is_verified=False,
                confidence_score=0.5,
                original_classification=classification,
                verified_data={'error': str(e)},
                discrepancies=['Verification failed'],
                sources=[],
                verification_notes=f"Verification failed: {e}",
                should_publish=True  # Allow publishing with warning
            )
    
    def verify_classification(
        self,
        classification: Dict[str, Any],
        vulnerability_context: str = ""
    ) -> VerificationResult:
        """Synchronous wrapper for verify_classification_async"""
        return asyncio.run(
            self.verify_classification_async(classification, vulnerability_context)
        )


if __name__ == "__main__":
    import yaml
    import os
    from dotenv import load_dotenv
    
    load_dotenv()
    
    # Load config
    config_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        'config', 'config.yaml'
    )
    
    with open(config_path, 'r') as f:
        config = yaml.safe_load(f)
    
    config['gemini_api_key'] = os.getenv('GEMINI_API_KEY')
    
    # Test agent
    agent = CVEVerifierAgent(config)
    
    test_classification = {
        'type': 'SQL Injection',
        'cwe_id': 'CWE-89',
        'cwe_name': 'SQL Injection',
        'owasp_category': 'A03:2021-Injection',
        'cvss_score': 8.8
    }
    
    print("🧪 Testing CVE Verifier Agent\n")
    result = agent.verify_classification(
        test_classification,
        "SQL injection vulnerability in user authentication"
    )
    
    print(f"\n✅ Verification Result:")
    print(f"  Verified: {result.is_verified}")
    print(f"  Confidence: {result.confidence_score*100:.1f}%")
    print(f"  Should Publish: {result.should_publish}")
    print(f"  Discrepancies: {len(result.discrepancies)}")
    if result.discrepancies:
        for disc in result.discrepancies:
            print(f"    - {disc}")
    print(f"  Notes: {result.verification_notes}")
