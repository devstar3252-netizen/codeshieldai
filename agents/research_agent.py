"""
Security Research Agent - Continuous Vulnerability Intelligence

This agent continuously monitors security feeds and sources:
- RSS feeds from security vendors and organizations
- GitHub security advisories
- CISA Known Exploited Vulnerabilities
- OSV.dev vulnerability database
- Google searches for new vulnerabilities
- Stores and indexes vulnerability data
- Uses pattern matching to find related code issues
"""

import asyncio
import re
import json
import sqlite3
import hashlib
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict
import sys
import os
from urllib.parse import quote_plus

# Fix Windows console encoding
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding='utf-8')

# Optional imports with fallbacks
try:
    import aiohttp
    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False

try:
    import feedparser
    FEEDPARSER_AVAILABLE = True
except ImportError:
    FEEDPARSER_AVAILABLE = False

try:
    import google.generativeai as genai
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False

try:
    from browser_use import Agent as BrowserAgent
    from browser_use import Controller
    from langchain_google_genai import ChatGoogleGenerativeAI
    BROWSER_USE_AVAILABLE = True
except ImportError:
    BROWSER_USE_AVAILABLE = False


@dataclass
class VulnerabilityIntelligence:
    """Vulnerability intelligence from research"""
    vuln_id: str  # CVE-ID or unique identifier
    title: str
    description: str
    severity: str
    cve_ids: List[str]
    cwe_ids: List[str]
    affected_products: List[str]
    source: str
    source_url: str
    published_date: str
    patterns: List[str]  # Code patterns to search for
    indicators: List[str]  # IOCs or indicators
    tags: List[str]


class SecurityResearchAgent:
    """Agent that continuously researches and monitors security intelligence"""
    
    # RSS Feeds to monitor
    SECURITY_FEEDS = [
        {
            'name': 'Zero Day Initiative',
            'url': 'https://www.zerodayinitiative.com/rss/published/',
            'type': 'rss'
        },
        {
            'name': 'Cisco Security',
            'url': 'https://sec.cloudapps.cisco.com/security/center/rss.x?i=44',
            'type': 'rss'
        },
        {
            'name': 'CISA KEV',
            'url': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
            'type': 'json'
        },
        {
            'name': 'National Vulnerability Database',
            'url': 'https://nvd.nist.gov/feeds/xml/cve/misc/nvd-rss.xml',
            'type': 'rss'
        },
        {
            'name': 'US-CERT Alerts',
            'url': 'https://www.cisa.gov/uscert/ncas/alerts.xml',
            'type': 'rss'
        },
        {
            'name': 'Exploit-DB',
            'url': 'https://www.exploit-db.com/rss.xml',
            'type': 'rss'
        },
        {
            'name': 'SecurityWeek',
            'url': 'https://feeds.feedburner.com/securityweek',
            'type': 'rss'
        },
    ]
    
    # Additional sources to query
    SECURITY_APIS = {
        'osv': 'https://api.osv.dev/v1/query',
        'github_advisories': 'https://api.github.com/advisories',
        'cve_api': 'https://cveawg.mitre.org/api/cve',
    }
    
    def __init__(self, config: Dict[str, Any], db_path: str = "vulnerability_intel.db"):
        self.config = config
        self.db_path = db_path
        self.api_key = config.get('gemini_api_key')
        
        # Initialize AI for analysis
        if GENAI_AVAILABLE and self.api_key:
            genai.configure(api_key=self.api_key)
            self.model = genai.GenerativeModel(
                config.get('gemini', {}).get('model_name', 'gemini-2.0-flash')
            )
        
        # Initialize browser agent
        if BROWSER_USE_AVAILABLE and self.api_key:
            self.llm = ChatGoogleGenerativeAI(
                model=config.get('gemini', {}).get('model_name', 'gemini-2.0-flash'),
                google_api_key=self.api_key
            )
        
        # Browser configuration
        self.browser_headless = config.get('agents', {}).get('research_agent', {}).get('browser_headless', True)
        
        # Initialize database
        self._init_database()
        
        # Last update times
        self.last_update: Dict[str, datetime] = {}
    
    def _init_database(self):
        """Initialize SQLite database for storing vulnerability intelligence"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                vuln_id TEXT PRIMARY KEY,
                title TEXT,
                description TEXT,
                severity TEXT,
                cve_ids TEXT,
                cwe_ids TEXT,
                affected_products TEXT,
                source TEXT,
                source_url TEXT,
                published_date TEXT,
                patterns TEXT,
                indicators TEXT,
                tags TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS feed_status (
                feed_name TEXT PRIMARY KEY,
                last_checked TIMESTAMP,
                last_success TIMESTAMP,
                status TEXT,
                error_message TEXT
            )
        ''')
        
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_cve ON vulnerabilities(cve_ids)
        ''')
        
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_severity ON vulnerabilities(severity)
        ''')
        
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_published ON vulnerabilities(published_date)
        ''')
        
        conn.commit()
        conn.close()
    
    async def monitor_feeds(self, continuous: bool = False, interval: int = 3600):
        """
        Monitor all security feeds
        
        Args:
            continuous: If True, run continuously
            interval: Check interval in seconds (default 1 hour)
        """
        print("🔍 Starting Security Research Agent...")
        print(f"   Monitoring {len(self.SECURITY_FEEDS)} security feeds")
        
        if continuous:
            print(f"   Running continuously (checking every {interval}s)")
            while True:
                await self._check_all_feeds()
                await asyncio.sleep(interval)
        else:
            await self._check_all_feeds()
    
    async def _check_all_feeds(self):
        """Check all feeds for new vulnerabilities"""
        print(f"\n📡 Checking security feeds at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        tasks = []
        for feed in self.SECURITY_FEEDS:
            tasks.append(self._check_feed(feed))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        total_new = sum(r if isinstance(r, int) else 0 for r in results)
        print(f"✅ Feed check complete. Found {total_new} new vulnerabilities")
    
    async def _check_feed(self, feed: Dict[str, str]) -> int:
        """Check a single feed"""
        feed_name = feed['name']
        feed_url = feed['url']
        feed_type = feed['type']
        
        try:
            if feed_type == 'rss':
                return await self._parse_rss_feed(feed_name, feed_url)
            elif feed_type == 'json':
                return await self._parse_json_feed(feed_name, feed_url)
            else:
                print(f"⚠️  Unknown feed type: {feed_type}")
                return 0
                
        except Exception as e:
            print(f"❌ Error checking {feed_name}: {e}")
            self._update_feed_status(feed_name, 'error', str(e))
            return 0
    
    async def _parse_rss_feed(self, name: str, url: str) -> int:
        """Parse RSS feed"""
        if not AIOHTTP_AVAILABLE:
            print(f"  ⚠️  {name}: aiohttp not available, skipping")
            return 0
        
        if not FEEDPARSER_AVAILABLE:
            print(f"  ⚠️  {name}: feedparser not available, skipping")
            return 0
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as response:
                    content = await response.text()
            
            feed = feedparser.parse(content)
            new_count = 0
            
            for entry in feed.entries[:50]:  # Process last 50 entries
                vuln = self._extract_vulnerability_from_entry(entry, name, url)
                if vuln and self._store_vulnerability(vuln):
                    new_count += 1
            
            self._update_feed_status(name, 'success', None)
            print(f"  ✓ {name}: {new_count} new")
            return new_count
            
        except Exception as e:
            print(f"  ✗ {name}: {e}")
            return 0
    
    async def _parse_json_feed(self, name: str, url: str) -> int:
        """Parse JSON feed (e.g., CISA KEV)"""
        if not AIOHTTP_AVAILABLE:
            print(f"  ⚠️  {name}: aiohttp not available, skipping")
            return 0
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as response:
                    data = await response.json()
            
            new_count = 0
            
            if 'vulnerabilities' in data:
                for item in data['vulnerabilities'][:100]:
                    vuln = self._extract_vulnerability_from_json(item, name, url)
                    if vuln and self._store_vulnerability(vuln):
                        new_count += 1
            
            self._update_feed_status(name, 'success', None)
            print(f"  ✓ {name}: {new_count} new")
            return new_count
            
        except Exception as e:
            print(f"  ✗ {name}: {e}")
            return 0
    
    def _extract_vulnerability_from_entry(
        self, 
        entry: Any, 
        source: str, 
        source_url: str
    ) -> Optional[VulnerabilityIntelligence]:
        """Extract vulnerability information from RSS entry"""
        try:
            title = entry.get('title', 'Unknown')
            description = entry.get('summary', entry.get('description', ''))
            link = entry.get('link', source_url)
            published = entry.get('published', datetime.now().isoformat())
            
            # Extract CVE IDs
            cve_pattern = r'CVE-\d{4}-\d{4,}'
            cve_ids = list(set(re.findall(cve_pattern, f"{title} {description}", re.IGNORECASE)))
            
            # Extract CWE IDs
            cwe_pattern = r'CWE-\d+'
            cwe_ids = list(set(re.findall(cwe_pattern, f"{title} {description}", re.IGNORECASE)))
            
            # Determine severity
            severity = self._determine_severity(title, description)
            
            # Generate unique ID
            vuln_id = cve_ids[0] if cve_ids else f"VULN-{hashlib.md5(title.encode()).hexdigest()[:12]}"
            
            return VulnerabilityIntelligence(
                vuln_id=vuln_id,
                title=title,
                description=description[:1000],
                severity=severity,
                cve_ids=cve_ids,
                cwe_ids=cwe_ids,
                affected_products=self._extract_products(title, description),
                source=source,
                source_url=link,
                published_date=published,
                patterns=[],
                indicators=[],
                tags=self._extract_tags(title, description)
            )
        except Exception as e:
            print(f"Error extracting vulnerability: {e}")
            return None
    
    def _extract_vulnerability_from_json(
        self, 
        item: Dict[str, Any], 
        source: str, 
        source_url: str
    ) -> Optional[VulnerabilityIntelligence]:
        """Extract vulnerability from JSON data (CISA KEV format)"""
        try:
            cve_id = item.get('cveID', '')
            title = item.get('vulnerabilityName', item.get('shortDescription', 'Unknown'))
            description = item.get('shortDescription', '')
            
            return VulnerabilityIntelligence(
                vuln_id=cve_id,
                title=title,
                description=description,
                severity='HIGH',  # CISA KEV are all high priority
                cve_ids=[cve_id] if cve_id else [],
                cwe_ids=[],
                affected_products=[item.get('vendorProject', '')],
                source=source,
                source_url=source_url,
                published_date=item.get('dateAdded', datetime.now().isoformat()),
                patterns=[],
                indicators=[],
                tags=['exploited', 'cisa-kev']
            )
        except Exception as e:
            print(f"Error extracting JSON vulnerability: {e}")
            return None
    
    def _determine_severity(self, title: str, description: str) -> str:
        """Determine severity from text"""
        text = f"{title} {description}".lower()
        
        if any(word in text for word in ['critical', 'rce', 'remote code execution', 'zero-day', '0-day']):
            return 'CRITICAL'
        elif any(word in text for word in ['high', 'severe', 'important', 'exploit']):
            return 'HIGH'
        elif any(word in text for word in ['medium', 'moderate']):
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def _extract_products(self, title: str, description: str) -> List[str]:
        """Extract affected products from text"""
        text = f"{title} {description}"
        
        products = []
        common_products = [
            'Apache', 'nginx', 'IIS', 'Tomcat', 'WordPress', 'Drupal', 'Joomla',
            'Python', 'Java', 'Node.js', 'PHP', 'Ruby', 'Go', 'Golang',
            'Windows', 'Linux', 'macOS', 'Android', 'iOS',
            'Chrome', 'Firefox', 'Safari', 'Edge',
            'Cisco', 'Juniper', 'Fortinet', 'Palo Alto',
            'OpenSSL', 'LibSSL', 'Spring', 'Struts'
        ]
        
        for product in common_products:
            if re.search(rf'\b{product}\b', text, re.IGNORECASE):
                products.append(product)
        
        return products
    
    def _extract_tags(self, title: str, description: str) -> List[str]:
        """Extract tags from text"""
        text = f"{title} {description}".lower()
        tags = []
        
        tag_keywords = {
            'sql-injection': ['sql injection', 'sqli'],
            'xss': ['cross-site scripting', 'xss'],
            'rce': ['remote code execution', 'rce'],
            'authentication': ['authentication', 'auth bypass'],
            'privilege-escalation': ['privilege escalation', 'privesc'],
            'dos': ['denial of service', 'dos', 'ddos'],
            'memory-corruption': ['buffer overflow', 'heap overflow', 'use-after-free'],
            'deserialization': ['deserialization', 'insecure deserialization'],
            'path-traversal': ['path traversal', 'directory traversal'],
            'ssrf': ['server-side request forgery', 'ssrf'],
        }
        
        for tag, keywords in tag_keywords.items():
            if any(keyword in text for keyword in keywords):
                tags.append(tag)
        
        return tags
    
    def _store_vulnerability(self, vuln: VulnerabilityIntelligence) -> bool:
        """Store vulnerability in database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Check if already exists
            cursor.execute('SELECT vuln_id FROM vulnerabilities WHERE vuln_id = ?', (vuln.vuln_id,))
            exists = cursor.fetchone()
            
            if exists:
                conn.close()
                return False
            
            cursor.execute('''
                INSERT INTO vulnerabilities 
                (vuln_id, title, description, severity, cve_ids, cwe_ids, 
                 affected_products, source, source_url, published_date, 
                 patterns, indicators, tags)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                vuln.vuln_id,
                vuln.title,
                vuln.description,
                vuln.severity,
                json.dumps(vuln.cve_ids),
                json.dumps(vuln.cwe_ids),
                json.dumps(vuln.affected_products),
                vuln.source,
                vuln.source_url,
                vuln.published_date,
                json.dumps(vuln.patterns),
                json.dumps(vuln.indicators),
                json.dumps(vuln.tags)
            ))
            
            conn.commit()
            conn.close()
            return True
            
        except Exception as e:
            print(f"Error storing vulnerability: {e}")
            return False
    
    def _update_feed_status(self, feed_name: str, status: str, error: Optional[str]):
        """Update feed status in database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT OR REPLACE INTO feed_status 
                (feed_name, last_checked, last_success, status, error_message)
                VALUES (?, ?, ?, ?, ?)
            ''', (
                feed_name,
                datetime.now().isoformat(),
                datetime.now().isoformat() if status == 'success' else None,
                status,
                error
            ))
            
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Error updating feed status: {e}")
    
    def search_vulnerabilities(
        self, 
        query: str = None,
        severity: str = None,
        tags: List[str] = None,
        cve_id: str = None,
        days: int = 30
    ) -> List[VulnerabilityIntelligence]:
        """Search vulnerability database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        sql = 'SELECT * FROM vulnerabilities WHERE 1=1'
        params = []
        
        if query:
            sql += ' AND (title LIKE ? OR description LIKE ?)'
            params.extend([f'%{query}%', f'%{query}%'])
        
        if severity:
            sql += ' AND severity = ?'
            params.append(severity)
        
        if cve_id:
            sql += ' AND cve_ids LIKE ?'
            params.append(f'%{cve_id}%')
        
        if days:
            cutoff = (datetime.now() - timedelta(days=days)).isoformat()
            sql += ' AND published_date >= ?'
            params.append(cutoff)
        
        sql += ' ORDER BY published_date DESC LIMIT 100'
        
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        conn.close()
        
        vulnerabilities = []
        for row in rows:
            vuln = VulnerabilityIntelligence(
                vuln_id=row[0],
                title=row[1],
                description=row[2],
                severity=row[3],
                cve_ids=json.loads(row[4]),
                cwe_ids=json.loads(row[5]),
                affected_products=json.loads(row[6]),
                source=row[7],
                source_url=row[8],
                published_date=row[9],
                patterns=json.loads(row[10]),
                indicators=json.loads(row[11]),
                tags=json.loads(row[12])
            )
            vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    async def google_search_vulnerabilities(self, product: str, days: int = 7) -> List[str]:
        """Search Google for recent vulnerabilities in a product"""
        if not BROWSER_USE_AVAILABLE:
            print("⚠️  Browser-use not available for Google search")
            return []
        
        try:
            query = f"{product} vulnerability CVE {datetime.now().year}"
            
            controller = Controller(headless=self.browser_headless)
            agent = BrowserAgent(
                task=f"Search Google for: {query} and extract CVE IDs and vulnerability titles from the first page",
                llm=self.llm,
                controller=controller
            )
            
            result = await agent.run()
            
            if result and hasattr(result, 'final_result'):
                return [str(result.final_result)]
            return []
            
        except Exception as e:
            print(f"Error in Google search: {e}")
            return []
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get database statistics"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('SELECT COUNT(*) FROM vulnerabilities')
        total = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(*) FROM vulnerabilities WHERE severity = "CRITICAL"')
        critical = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(*) FROM vulnerabilities WHERE severity = "HIGH"')
        high = cursor.fetchone()[0]
        
        cursor.execute('SELECT feed_name, last_success, status FROM feed_status')
        feeds = cursor.fetchall()
        
        conn.close()
        
        return {
            'total_vulnerabilities': total,
            'critical': critical,
            'high': high,
            'feeds': [{'name': f[0], 'last_success': f[1], 'status': f[2]} for f in feeds]
        }


if __name__ == "__main__":
    import yaml
    from dotenv import load_dotenv
    
    load_dotenv()
    
    config = {
        'gemini_api_key': os.getenv('GEMINI_API_KEY'),
        'gemini': {'model_name': 'gemini-2.0-flash'}
    }
    
    agent = SecurityResearchAgent(config)
    
    print("🔬 Security Research Agent Test\n")
    
    # Run one-time check
    asyncio.run(agent.monitor_feeds(continuous=False))
    
    # Show statistics
    stats = agent.get_statistics()
    print(f"\n📊 Database Statistics:")
    print(f"   Total Vulnerabilities: {stats['total_vulnerabilities']}")
    print(f"   Critical: {stats['critical']}")
    print(f"   High: {stats['high']}")
    
    # Search example
    print(f"\n🔍 Recent Critical Vulnerabilities:")
    vulns = agent.search_vulnerabilities(severity='CRITICAL', days=7)
    for vuln in vulns[:5]:
        print(f"   • {vuln.vuln_id}: {vuln.title[:60]}...")
