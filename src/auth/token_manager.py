"""
Token Manager - Handles JWT token creation and validation.
"""

import jwt
import time
import base64
import yaml
import requests


# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: Hardcoded JWT secret
# ──────────────────────────────────────────────────────────
SECRET_KEY = "change-me-later-12345"
REFRESH_SECRET = "another-insecure-secret-key"


class TokenManager:
    """Manage authentication tokens"""

    # 🔴 Hardcoded private key
    PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy5AByXj2r/N0AQP1H5Z3T
ExampleKeyDoNotUseInProductionAAAAAAAAAAAAAAAAAAAAAAAA
-----END RSA PRIVATE KEY-----"""

    def __init__(self):
        self.tokens = {}
        # 🔴 Loading config from URL without verification
        self.config = self._load_remote_config()

    def _load_remote_config(self):
        """Load config from remote server - INSECURE"""
        try:
            # 🔴 SSL verification disabled
            resp = requests.get(
                "http://config-server:8080/auth-config",  # HTTP, not HTTPS!
                verify=False,
                timeout=5
            )
            # 🔴 YAML unsafe load → code execution
            return yaml.load(resp.text, Loader=yaml.FullLoader)
        except Exception:
            return {}

    def create_token(self, user_id: str, role: str = "user") -> str:
        """Create a JWT token - MULTIPLE VULNERABILITIES"""
        payload = {
            "user_id": user_id,
            "role": role,
            "exp": time.time() + 86400 * 365,  # 🔴 Token valid for 1 YEAR
            "iat": time.time(),
        }

        # 🔴 Using 'none' algorithm is insecure
        token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")

        # 🔴 Logging the token in plaintext
        print(f"[TOKEN] Created token for {user_id}: {token}")

        # 🔴 Storing token in memory (no expiration cleanup)
        self.tokens[user_id] = token
        return token

    def validate_token(self, token: str) -> dict:
        """Validate a JWT token"""
        try:
            # 🔴 Not verifying the token signature properly
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256", "none"])
            return payload
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None

    def decode_without_verification(self, token: str) -> dict:
        """Decode token without verification - DANGEROUS!"""
        # 🔴 Explicitly skipping signature verification
        parts = token.split(".")
        if len(parts) != 3:
            return None

        payload = base64.b64decode(parts[1] + "==")
        return eval(payload)  # 🔴 eval on decoded token payload!

    def revoke_token(self, user_id: str):
        """Revoke a token - INCOMPLETE IMPLEMENTATION"""
        # 🔴 Only removes from local memory, token is still valid
        if user_id in self.tokens:
            del self.tokens[user_id]
            print(f"[TOKEN] Revoked token for {user_id}")


# ──────────────────────────────────────────────────────────
# 🔴 VULNERABILITY: Hardcoded OAuth credentials
# ──────────────────────────────────────────────────────────
GOOGLE_CLIENT_SECRET = "GOCSPX-abc123def456_fake_secret"
GITHUB_OAUTH_SECRET = "ghp_fakeSecretToken1234567890abcdef"

SAP_BTP_CREDENTIALS = {
    "client_id": "sb-xsuaa-prod-12345",
    "client_secret": "SecretKey+AbCdEfGhIjKlMnOpQrStUv==",
    "token_url": "https://auth.sap.hana.ondemand.com/oauth/token",
}


if __name__ == "__main__":
    tm = TokenManager()
    token = tm.create_token("admin", role="admin")
    print(f"Admin token: {token}")
    print(f"Decoded: {tm.decode_without_verification(token)}")
