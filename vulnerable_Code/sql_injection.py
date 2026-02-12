"""
Vulnerable Code Sample: SQL Injection
CWE-89 | OWASP A03:2021-Injection

DO NOT USE IN PRODUCTION - For Security Guardian Demo Only

This file contains intentional SQL injection vulnerabilities 
for the Shift-Left Security Guardian to detect and fix.
"""

import sqlite3


def init_db():
    """Initialize demo database"""
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            email TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user'
        )
    ''')
    cursor.execute('''
        INSERT OR IGNORE INTO users (id, username, email, password, role) 
        VALUES (1, 'admin', 'admin@example.com', 'admin123', 'admin')
    ''')
    conn.commit()
    return conn


class UserRepository:
    """User data access layer with SQL injection vulnerabilities"""

    def __init__(self):
        self.conn = init_db()
        self.cursor = self.conn.cursor()

    # VULNERABILITY 1: Direct string concatenation
    def get_user_by_id(self, user_id):
        """Fetch user by ID - VULNERABLE to SQL Injection"""
        query = "SELECT * FROM users WHERE id = " + str(user_id)
        self.cursor.execute(query)
        return self.cursor.fetchone()

    # VULNERABILITY 2: f-string interpolation in SQL
    def search_users(self, search_term):
        """Search users by name - VULNERABLE to SQL Injection"""
        query = f"SELECT * FROM users WHERE username LIKE '%{search_term}%'"
        self.cursor.execute(query)
        return self.cursor.fetchall()

    # VULNERABILITY 3: format() in SQL
    def authenticate_user(self, username, password):
        """Authenticate user - VULNERABLE to SQL Injection"""
        query = "SELECT * FROM users WHERE username='{}' AND password='{}'".format(
            username, password
        )
        self.cursor.execute(query)
        return self.cursor.fetchone()

    # VULNERABILITY 4: SQL injection in INSERT
    def create_user(self, username, email, password, role="user"):
        """Create new user - VULNERABLE to SQL Injection"""
        query = f"INSERT INTO users (username, email, password, role) VALUES ('{username}', '{email}', '{password}', '{role}')"
        self.cursor.execute(query)
        self.conn.commit()

    # VULNERABILITY 5: SQL injection in DELETE
    def delete_user(self, user_id):
        """Delete user - VULNERABLE to SQL Injection"""
        query = "DELETE FROM users WHERE id = " + user_id
        self.cursor.execute(query)
        self.conn.commit()

    # VULNERABILITY 6: SQL injection in UPDATE
    def update_email(self, user_id, new_email):
        """Update user email - VULNERABLE to SQL Injection"""
        query = f"UPDATE users SET email = '{new_email}' WHERE id = {user_id}"
        self.cursor.execute(query)
        self.conn.commit()


if __name__ == "__main__":
    repo = UserRepository()

    # Normal usage
    user = repo.get_user_by_id(1)
    print(f"User: {user}")

    # SQL Injection attack examples:
    # repo.get_user_by_id("1 OR 1=1")           # Returns all users
    # repo.search_users("' OR '1'='1")           # Bypasses search filter
    # repo.authenticate_user("admin'--", "x")    # Bypasses password check
