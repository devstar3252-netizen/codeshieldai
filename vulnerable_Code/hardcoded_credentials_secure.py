"""
Secure Code Sample: Hardcoded Credentials Fixes
CWE-798 | OWASP A07:2021-Identification and Authentication Failures

This file contains the SECURE implementation for handling credentials.
It passes security scanning by:
1. Loading credentials from Environment Variables
2. Using secure password hashing (Argon2/BCrypt - simulated here with hashlib pbkdf2)
3. Preventing sensitive data logging
"""

import os
import hashlib
import binascii
import logging

# Configure logging to exclude sensitive info
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class SecureCredentialManager:
    """Secure credential handling"""

    def __init__(self):
        # FIX 1: Use Environment Variables
        self.db_password = os.getenv("DB_PASSWORD")
        self.api_key = os.getenv("API_KEY")
        
        if not self.db_password or not self.api_key:
            logger.warning("Critical credentials missing from environment variables")

    # FIX 2: Secure Password Hashing
    def hash_password(self, password):
        """Securely hash password using PBKDF2 (or Argon2 in production)"""
        # Generate a random salt
        salt = os.urandom(32)
        # Use a slow hash function (PBKDF2-HMAC-SHA256)
        pwd_hash = hashlib.pbkdf2_hmac(
            'sha256', 
            password.encode('utf-8'), 
            salt, 
            100000  # High iteration count
        )
        return binascii.hexlify(salt + pwd_hash).decode('ascii')

    def verify_password(self, stored_password, provided_password):
        """Verify password against stored hash"""
        try:
            stored_bytes = binascii.unhexlify(stored_password)
            salt = stored_bytes[:32]
            stored_hash = stored_bytes[32:]
            
            new_hash = hashlib.pbkdf2_hmac(
                'sha256',
                provided_password.encode('utf-8'),
                salt,
                100000
            )
            return new_hash == stored_hash
        except Exception:
            return False

    # FIX 3: Safe Logging - Mask sensitive data
    def log_event(self, event_type, user, sensitive_data=None):
        """Log event without exposing sensitive data"""
        if sensitive_data:
            # Mask data (show last 4 chars only or redact completely)
            masked = "********" 
        else:
            masked = "N/A"
            
        logger.info(f"Event: {event_type} | User: {user} | Data: {masked}")

    def connect_db(self):
        """Connect to DB using env vars"""
        if not self.db_password:
             raise ValueError("DB Password not set in environment")
        # Connection logic using self.db_password...
        print("Connected to DB securely.")


if __name__ == "__main__":
    # Mock environment for demo
    os.environ["DB_PASSWORD"] = "Correct_Battery_Staple_Secure!"
    os.environ["API_KEY"] = "sk-live-secure-key-123"

    manager = SecureCredentialManager()
    
    # Secure Hash Demo
    hashed = manager.hash_password("admin123")
    print(f"Secured Hash: {hashed}")
    
    # Log Demo
    manager.log_event("LOGIN_ATTEMPT", "admin", "admin123")
    # Output: Event: LOGIN_ATTEMPT | User: admin | Data: ********
