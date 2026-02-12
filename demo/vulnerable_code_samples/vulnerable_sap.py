"""
Vulnerable SAP Extension Code - DO NOT USE IN PRODUCTION

Demonstrates SAP-specific security vulnerabilities
"""

import requests
import os


class VulnerableSAPExtension:
    """Intentionally vulnerable SAP BTP extension"""
    
    def __init__(self):
        # VULNERABILITY: Hardcoded SAP credentials
        self.sap_username = "S0001234567"
        self.sap_password = "Welcome123!"
        self.sap_client = "100"
        
        # VULNERABILITY: Hardcoded OAuth credentials
        self.client_id = "sb-xsuaa-app-12345"
        self.client_secret = "AbCdEfGh12345678=="
        
        # VULNERABILITY: Hardcoded destination
        self.destination_url = "https://my-sap-system.example.com"
        
        # VULNERABILITY: Hardcoded API key for SAP services
        self.api_key = "SAP_API_KEY_1234567890"
    
    def call_rfc_function(self, function_name, parameters):
        """
        VULNERABILITY: Insecure RFC call
        - No authentication validation
        - Parameters not sanitized
        - Hardcoded credentials
        """
        from pyrfc import Connection
        
        # Hardcoded connection parameters
        conn = Connection(
            user='SAPUSER',
            passwd='SapPass123!',
            ashost='sap-server.example.com',
            sysnr='00',
            client='100'
        )
        
        # No parameter validation - injection risk
        result = conn.call(function_name, **parameters)
        
        # Unsafe logging of sensitive data
        print(f"RFC Result: {result}")
        
        return result
    
    def get_destination_config(self, dest_name):
        """
        VULNERABILITY: Missing authorization check
        Any user can access any destination
        """
        # No authorization check
        destinations = {
            'ERP_BACKEND': {
                'url': 'https://erp.example.com',
                'username': 'ERP_USER',
                'password': 'ERP_Pass123!',  # Hardcoded
                'client': '100'
            },
            'S4HANA_CLOUD': {
                'url': 'https://s4hana.example.com',
                'api_key': 'S4_API_KEY_12345',  # Hardcoded
            }
        }
        
        # No validation - path traversal risk
        return destinations.get(dest_name)
    
    def execute_odata_query(self, entity, filter_param):
        """
        VULNERABILITY: OData injection
        User input directly in OData filter
        """
        # No input sanitization
        odata_url = f"{self.destination_url}/odata/v4/catalog/{entity}?$filter={filter_param}"
        
        # Insecure request - no certificate validation
        response = requests.get(
            odata_url,
            auth=(self.sap_username, self.sap_password),
            verify=False  # VULNERABILITY: Disabled SSL verification
        )
        
        return response.json()
    
    def create_cap_service_handler(self, user_input):
        """
        VULNERABILITY: CAP service without authorization
        """
        # Missing @requires annotation
        # Missing input validation
        
        query = f"SELECT * FROM Books WHERE title = '{user_input}'"
        # This would be vulnerable to SQL injection in CAP
        
        return query
    
    def access_business_partner(self, bp_id):
        """
        VULNERABILITY: Missing field-level authorization
        Returns all sensitive data without checks
        """
        # No authorization check for sensitive fields
        query = f"""
        SELECT 
            BusinessPartner,
            FirstName,
            LastName,
            BirthDate,
            TaxNumber,  -- Sensitive!
            BankAccount,  -- Sensitive!
            CreditCardNumber  -- Sensitive!
        FROM A_BusinessPartner
        WHERE BusinessPartner = '{bp_id}'
        """
        
        return query
    
    def cloud_foundry_deploy(self):
        """
        VULNERABILITY: Insecure Cloud Foundry configuration
        """
        manifest = {
            'applications': [{
                'name': 'my-app',
                'memory': '512M',
                'env': {
                    # VULNERABILITY: Secrets in manifest
                    'DB_PASSWORD': 'MyDbPassword123!',
                    'API_KEY': 'sk-1234567890',
                    'JWT_SECRET': 'my-jwt-secret'
                }
            }]
        }
        return manifest
    
    def xsuaa_token_validation(self, token):
        """
        VULNERABILITY: Weak token validation
        """
        # No signature verification
        # No expiration check
        # No audience validation
        
        import base64
        import json
        
        # Just decode without verification - DANGEROUS!
        parts = token.split('.')
        payload = base64.b64decode(parts[1] + '==')
        claims = json.loads(payload)
        
        # Trust the token without verification
        return claims.get('user_name')
    
    def hana_db_query(self, user_id):
        """
        VULNERABILITY: SQL injection in HANA
        """
        # Direct string concatenation
        query = f"SELECT * FROM USERS WHERE ID = {user_id}"
        
        # Would execute without parameterization
        return query
    
    def fiori_app_config(self):
        """
        VULNERABILITY: Exposed Fiori configuration
        """
        config = {
            'dataSources': {
                'mainService': {
                    'uri': '/odata/v4/catalog/',
                    'type': 'OData',
                    'settings': {
                        'odataVersion': '4.0',
                        # VULNERABILITY: Credentials in config
                        'user': 'FIORI_USER',
                        'password': 'FioriPass123!'
                    }
                }
            }
        }
        return config


# VULNERABILITY: Exposed SAP system configuration
SAP_SYSTEMS = {
    'DEV': {
        'host': 'sapdev.example.com',
        'client': '100',
        'user': 'DEVELOPER',
        'password': 'Dev123!',
        'sysnr': '00'
    },
    'PROD': {
        'host': 'sapprod.example.com',
        'client': '100',
        'user': 'PRODUSER',
        'password': 'Prod_Pass_2024!',  # Hardcoded prod password!
        'sysnr': '00'
    }
}

# VULNERABILITY: BTP service keys exposed
BTP_SERVICE_KEY = {
    'clientid': 'sb-my-app-12345',
    'clientsecret': 'AbCdEfGh123456==',
    'url': 'https://my-subaccount.authentication.sap.hana.ondemand.com',
    'identityzone': 'my-subaccount',
    'tenantid': 'tenant-12345'
}


if __name__ == "__main__":
    sap_ext = VulnerableSAPExtension()
    
    # These demonstrate various SAP-specific vulnerabilities
    sap_ext.call_rfc_function("BAPI_USER_GET_DETAIL", {"USERNAME": "admin"})
    sap_ext.execute_odata_query("Products", "Price gt 100 or 1=1")
    sap_ext.hana_db_query("1 OR 1=1")
