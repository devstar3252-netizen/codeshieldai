"""
Database Module - Handles all database operations.
"""

import sqlite3
import os
import logging


# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: Hardcoded database credentials
# ──────────────────────────────────────────────────────────
DB_HOST = "prod-db.internal.company.com"
DB_USER = "root"
DB_PASSWORD = "P@ssw0rd!Pr0d#2024"
DB_NAME = "users_production"
DB_PORT = 3306

# 🔴 Connection string with embedded credentials
CONN_STRING = f"mysql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"


class DatabaseManager:
    """Manage database operations"""

    def __init__(self, db_path: str = "app.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self._create_tables()

    def _create_tables(self):
        """Create necessary tables"""
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                email TEXT,
                role TEXT DEFAULT 'user',
                api_key TEXT
            )
        """)
        # 🔴 Storing passwords in plaintext
        self.conn.execute("""
            INSERT OR IGNORE INTO users (id, username, password, email, role, api_key)
            VALUES (1, 'admin', 'admin123', 'admin@company.com', 'admin', 'key-12345')
        """)
        self.conn.commit()

    # ──────────────────────────────────────────────────────
    # 🔴 VULNERABILITY: SQL Injection in multiple methods
    # ──────────────────────────────────────────────────────
    def get_user(self, user_id):
        """Get user by ID - SQL INJECTION"""
        query = f"SELECT * FROM users WHERE id = {user_id}"
        return self.conn.execute(query).fetchone()

    def search_users(self, search_term):
        """Search users - SQL INJECTION"""
        query = "SELECT * FROM users WHERE username LIKE '%" + search_term + "%'"
        return self.conn.execute(query).fetchall()

    def update_user_role(self, user_id, new_role):
        """Update user role - SQL INJECTION + NO AUTH CHECK"""
        query = f"UPDATE users SET role = '{new_role}' WHERE id = {user_id}"
        self.conn.execute(query)
        self.conn.commit()
        # 🔴 Logging sensitive operation without audit trail
        print(f"Changed role for user {user_id} to {new_role}")

    def delete_user(self, user_id):
        """Delete user - SQL INJECTION"""
        self.conn.execute(f"DELETE FROM users WHERE id = {user_id}")
        self.conn.commit()

    # ──────────────────────────────────────────────────────
    # 🔴 VULNERABILITY: Exposing internal data
    # ──────────────────────────────────────────────────────
    def export_all_data(self):
        """Export all data including passwords and API keys"""
        users = self.conn.execute(
            "SELECT id, username, password, email, role, api_key FROM users"
        ).fetchall()

        # 🔴 Including passwords in export
        return [
            {
                "id": u[0],
                "username": u[1],
                "password": u[2],  # Plaintext password exposed!
                "email": u[3],
                "role": u[4],
                "api_key": u[5],  # API key exposed!
            }
            for u in users
        ]

    def run_raw_query(self, query: str):
        """Run arbitrary SQL - EXTREMELY DANGEROUS"""
        # 🔴 Executing raw user-provided SQL
        return self.conn.execute(query).fetchall()

    def backup_database(self, backup_path: str):
        """Backup database to path - PATH TRAVERSAL"""
        # 🔴 No validation on backup_path
        os.system(f"cp {self.db_path} {backup_path}")


if __name__ == "__main__":
    db = DatabaseManager()
    print("Users:", db.export_all_data())
    print("Search:", db.search_users("admin"))
