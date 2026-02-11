"""
Vulnerable Code Sample: Insecure Deserialization & Data Integrity
CWE-502 | OWASP A08:2021-Software and Data Integrity Failures

DO NOT USE IN PRODUCTION - For Security Guardian Demo Only

This file contains intentional insecure deserialization vulnerabilities 
for the Shift-Left Security Guardian to detect and fix.
"""

import pickle
import yaml
import marshal
import shelve
import json
import base64


class DataProcessor:
    """Data processor with insecure deserialization vulnerabilities"""

    # VULNERABILITY 1: pickle.loads() with untrusted data
    def load_user_session(self, session_data: bytes):
        """Load user session - VULNERABLE to Insecure Deserialization"""
        session = pickle.loads(session_data)
        return session

    # VULNERABILITY 2: pickle.load() from untrusted file
    def load_cached_data(self, cache_file: str):
        """Load cached data - VULNERABLE to Insecure Deserialization"""
        with open(cache_file, 'rb') as f:
            data = pickle.load(f)
        return data

    # VULNERABILITY 3: yaml.load() without safe_load
    def load_config(self, config_path: str):
        """Load config file - VULNERABLE to YAML deserialization"""
        with open(config_path, 'r') as f:
            config = yaml.load(f, Loader=yaml.FullLoader)
        return config

    # VULNERABILITY 4: marshal.loads() with untrusted data
    def load_compiled_code(self, code_data: bytes):
        """Load compiled code - VULNERABLE to Code Execution"""
        code_obj = marshal.loads(code_data)
        return code_obj

    # VULNERABILITY 5: shelve with untrusted data
    def read_user_preferences(self, db_path: str, user_id: str):
        """Read user preferences from shelve DB - VULNERABLE"""
        db = shelve.open(db_path)
        prefs = db.get(user_id, {})
        db.close()
        return prefs

    # VULNERABILITY 6: Deserializing base64-encoded pickle
    def decode_api_payload(self, encoded_data: str):
        """Decode API payload - VULNERABLE to Insecure Deserialization"""
        raw_data = base64.b64decode(encoded_data)
        payload = pickle.loads(raw_data)
        return payload

    # VULNERABILITY 7: eval() on JSON-like string (code injection)
    def parse_legacy_format(self, data_string: str):
        """Parse legacy data format - VULNERABLE to Code Injection"""
        result = eval(data_string)
        return result

    # VULNERABILITY 8: Unsafe object reconstruction
    def reconstruct_object(self, class_name: str, data: dict):
        """Reconstruct object from data - VULNERABLE to arbitrary class instantiation"""
        cls = eval(class_name)
        obj = cls(**data)
        return obj


if __name__ == "__main__":
    processor = DataProcessor()

    # Normal usage with safe data
    safe_data = json.dumps({"username": "test", "role": "user"})
    print(f"Safe JSON: {safe_data}")

    # Attack examples:
    # Pickle bomb that executes OS commands:
    # malicious = pickle.dumps(os.system("cat /etc/passwd"))
    # processor.load_user_session(malicious)

    # YAML deserialization attack:
    # malicious_yaml = "!!python/object/apply:os.system ['ls']"
