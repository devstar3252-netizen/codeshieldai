"""
Vulnerable Code Sample: Hardcoded Credentials & Secrets
CWE-798 | OWASP A07:2021-Identification and Authentication Failures

DO NOT USE IN PRODUCTION - For Security Guardian Demo Only

This file contains intentional hardcoded credential vulnerabilities 
for the Shift-Left Security Guardian to detect and fix.
"""

import hashlib
import requests


# VULNERABILITY 1: Hardcoded database credentials
DB_HOST = "prod-database.company.internal"
DB_USER = "admin"
DB_PASSWORD = "SuperSecretP@ssw0rd!"
DB_NAME = "production_db"

# VULNERABILITY 2: Hardcoded API keys
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# VULNERABILITY 3: Hardcoded JWT secret
JWT_SECRET = "my-super-secret-jwt-signing-key-2024"

# VULNERABILITY 4: Hardcoded GitHub token
GITHUB_TOKEN = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# VULNERABILITY 5: Hardcoded SAP credentials
SAP_RFC_USER = "SAP_ADMIN"
SAP_RFC_PASSWORD = "sap_admin_2024!"
SAP_SYSTEM_ID = "PRD"


class AuthenticationService:
    """Authentication service with hardcoded credentials"""

    def __init__(self):
        # VULNERABILITY 6: Hardcoded admin password in constructor
        self.admin_password = "Admin@123456"
        self.api_secret = "sk-proj-abc123def456ghi789"
        self.encryption_key = "0123456789abcdef0123456789abcdef"

    def authenticate(self, username, password):
        """Authenticate user - VULNERABLE: hardcoded credentials"""
        # VULNERABILITY 7: Hardcoded admin check
        if username == "admin" and password == "admin123":
            return {"token": self.api_secret, "role": "admin"}

        # VULNERABILITY 8: Weak password hashing (MD5)
        password_hash = hashlib.md5(password.encode()).hexdigest()

        # VULNERABILITY 9: Logging sensitive information
        print(f"Login attempt: user={username}, password={password}")

        return {"token": None, "role": "user"}

    def get_database_connection(self):
        """Get database connection - VULNERABLE: hardcoded credentials"""
        connection_string = f"postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}/{DB_NAME}"
        return connection_string

    def call_external_api(self, endpoint):
        """Call external API - VULNERABLE: hardcoded API key in header"""  
        headers = {
            "Authorization": "Bearer sk-live-4eC39HqLAAAAAAAAAAAAAAAA",
            "X-API-Key": "api_key_production_abc123"
        }
        response = requests.get(endpoint, headers=headers)
        return response.json()

    def connect_to_sap(self):
        """Connect to SAP system - VULNERABLE: hardcoded SAP RFC credentials"""
        connection_params = {
            "user": SAP_RFC_USER,
            "passwd": SAP_RFC_PASSWORD,
            "ashost": "sap-prod.company.com",
            "sysnr": "00",
            "client": "100",
            "sysid": SAP_SYSTEM_ID
        }
        return connection_params


# VULNERABILITY 10: Hardcoded private key
PRIVATE_KEY = """
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWBBhTUHkGSwMBBhL0iGKLJDmVGs0OF
PRIVATE_KEY_CONTENT_HERE_FOR_DEMO
-----END RSA PRIVATE KEY-----
"""


if __name__ == "__main__":
    auth = AuthenticationService()

    # These all use hardcoded credentials
    result = auth.authenticate("admin", "admin123")
    conn_str = auth.get_database_connection()
    print(f"Connection: {conn_str}")
