"""
Vulnerable Authentication Service - DO NOT USE IN PRODUCTION

Demonstrates common authentication vulnerabilities for training/testing purposes.
"""

import hashlib
import logging
import sqlite3
import base64
import json

# Setup insecure logging
logging.basicConfig(level=logging.DEBUG)

class VulnerableAuthService:
    """Intentionally vulnerable authentication service"""
    
    def __init__(self):
        # VULNERABILITY: Hardcoded admin credentials
        self.admin_user = "admin"
        self.admin_pass = "admin123"
        self.secret_key = "secret_key_12345"
        
        # Setup vulnerable DB
        self.conn = sqlite3.connect(':memory:')
        self.cursor = self.conn.cursor()
        self.cursor.execute("CREATE TABLE users (username TEXT, password TEXT)")
        self.cursor.execute("INSERT INTO users VALUES ('admin', 'admin123')")
        self.cursor.execute("INSERT INTO users VALUES ('user', 'password')")
        self.conn.commit()

    def login(self, username, password):
        """
        VULNERABILITY: SQL Injection
        """
        # Logging sensitive data - credentials
        # VULNERABILITY: Sensitive Information Exposure in Logs
        logging.debug(f"Attempting login for user: {username} with password: {password}")
        
        # Direct string concatenation allows SQL injection
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        
        try:
            # Executing query directly
            self.cursor.execute(query)
            user = self.cursor.fetchone()
            
            if user:
                return True
            return False
        except Exception as e:
            logging.error(f"Login error: {e}")
            return False

    def hash_password(self, password):
        """
        VULNERABILITY: Weak Cryptographic Algorithm (MD5)
        """
        # MD5 is considered broken and insecure for passwords
        return hashlib.md5(password.encode()).hexdigest()

    def generate_token(self, username):
        """
        VULNERABILITY: Hardcoded Secret Key & Weak Token Generation
        """
        # Simple base64 encoding is not a secure token
        token_data = f"{username}:{self.secret_key}"
        return base64.b64encode(token_data.encode()).decode()

    def validate_token(self, token):
        """
        VULNERABILITY: Insecure Token Validation
        """
        try:
            # Just decoding without proper signature verification
            decoded = base64.b64decode(token).decode()
            username = decoded.split(':')[0]
            return username
        except:
            return None

    def admin_action(self, action):
        """
        VULNERABILITY: Missing Function Level Access Control
        """
        # No check if the current user is actually an admin
        print(f"Executing admin action: {action}")
        return True

    def parse_permissions(self, permission_xml):
        """
        VULNERABILITY: XML External Entity (XXE) Risk
        """
        # Using lxml or similar insecurely could lead to XXE
        # Here we just simulate unsafe parsing logic
        import xml.etree.ElementTree as ET
        
        # In a real vulnerable app, this might accept external entities
        try:
            root = ET.fromstring(permission_xml)
            return root.tag
        except:
            return None

    def unsafe_deserialization(self, data):
        """
        VULNERABILITY: Insecure Deserialization
        """
        import pickle
        # Pickle is known to be insecure for untrusted data
        return pickle.loads(data)

if __name__ == "__main__":
    auth_service = VulnerableAuthService()
    
    # Demonstrate SQL Injection login bypass
    print("Testing SQL Injection Login...")
    # ' OR '1'='1 bypasses the password check
    result = auth_service.login("admin", "' OR '1'='1")
    print(f"Login success: {result}")
    
    # Demonstrate weak hashing
    print(f"MD5 Hash: {auth_service.hash_password('password123')}")
