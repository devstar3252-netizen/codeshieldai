"""
Vulnerable API Example - DO NOT USE IN PRODUCTION

This file contains intentional security vulnerabilities for demo purposes.
"""

import sqlite3
import os
import pickle
import hashlib


class VulnerableUserAPI:
    """Intentionally vulnerable user API"""
    
    def __init__(self):
        # VULNERABILITY: Hardcoded credentials
        self.db_password = "SuperSecret123!"
        self.api_key = "sk-1234567890abcdefghijklmnop"
        self.admin_token = "admin_token_12345"
        
        self.conn = sqlite3.connect('users.db')
        self.cursor = self.conn.cursor()
    
    def get_user_by_id(self, user_id):
        """
        VULNERABILITY: SQL Injection
        User input directly concatenated into SQL query
        """
        query = "SELECT * FROM users WHERE id = " + user_id
        self.cursor.execute(query)
        return self.cursor.fetchone()
    
    def search_users(self, search_term):
        """
        VULNERABILITY: SQL Injection
        String formatting with user input
        """
        query = f"SELECT * FROM users WHERE name LIKE '%{search_term}%'"
        self.cursor.execute(query)
        return self.cursor.fetchall()
    
    def authenticate(self, username, password):
        """
        VULNERABILITY: Multiple issues
        - Weak password hashing (MD5)
        - Unsafe logging of credentials
        - Hardcoded admin password
        """
        # Weak hashing
        password_hash = hashlib.md5(password.encode()).hexdigest()
        
        # Unsafe logging
        print(f"Login attempt: {username} with password: {password}")
        
        # Hardcoded admin check
        if username == "admin" and password == "admin123":
            return self.admin_token
        
        query = f"SELECT * FROM users WHERE username='{username}' AND password='{password_hash}'"
        self.cursor.execute(query)
        user = self.cursor.fetchone()
        
        if user:
            # Log sensitive data
            print(f"User authenticated: {user}")
            return user[0]
        return None
    
    def execute_user_command(self, command):
        """
        VULNERABILITY: Command Injection
        User input passed directly to system command
        """
        result = os.system("echo " + command)
        return result
    
    def load_user_data(self, data_file):
        """
        VULNERABILITY: Insecure Deserialization
        Pickle can execute arbitrary code
        """
        with open(data_file, 'rb') as f:
            user_data = pickle.load(f)
        return user_data
    
    def get_user_file(self, filename):
        """
        VULNERABILITY: Path Traversal
        No validation of file path
        """
        file_path = "/var/data/users/" + filename
        with open(file_path, 'r') as f:
            return f.read()
    
    def create_user(self, username, email, role):
        """
        VULNERABILITY: Missing input validation
        No sanitization of user inputs
        """
        query = f"INSERT INTO users (username, email, role) VALUES ('{username}', '{email}', '{role}')"
        self.cursor.execute(query)
        self.conn.commit()
        return True


# VULNERABILITY: Exposed sensitive configuration
DATABASE_CONFIG = {
    'host': 'prod-db.example.com',
    'username': 'admin',
    'password': 'Prod_Password_2024!',
    'database': 'users_prod'
}

# VULNERABILITY: Hardcoded API keys
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# VULNERABILITY: Hardcoded JWT secret
JWT_SECRET = "my-super-secret-jwt-key-12345"


def debug_mode_enabled():
    """
    VULNERABILITY: Debug mode in production
    """
    DEBUG = True
    if DEBUG:
        import pdb
        pdb.set_trace()


if __name__ == "__main__":
    api = VulnerableUserAPI()
    
    # These would all trigger vulnerabilities
    user = api.get_user_by_id("1 OR 1=1")  # SQL Injection
    api.authenticate("admin", "admin123")   # Hardcoded creds
    api.execute_user_command("test; rm -rf /")  # Command injection
