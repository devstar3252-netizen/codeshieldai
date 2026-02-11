"""
Vulnerable Code Sample: SAP-Specific Security Issues
Related SAP Notes: 3089413, 3123396, 2622660

DO NOT USE IN PRODUCTION - For Security Guardian Demo Only

This file contains intentional SAP-related security vulnerabilities 
for the Shift-Left Security Guardian to detect and fix.
"""

import os
import requests
import json


# VULNERABILITY 1: Hardcoded SAP system credentials
SAP_SYSTEM_CONFIG = {
    "DEV": {
        "host": "sap-dev.company.com",
        "sysnr": "00",
        "client": "100",
        "user": "SAP_DEV_USER",
        "passwd": "DevPassword123!",
        "sysid": "DEV"
    },
    "PRD": {
        "host": "sap-prd.company.com",
        "sysnr": "00",
        "client": "100",
        "user": "SAP_ADMIN",
        "passwd": "ProdAdmin@2024!",
        "sysid": "PRD"
    }
}


class SAPDestinationManager:
    """SAP Destination manager with security vulnerabilities"""

    def __init__(self):
        # VULNERABILITY 2: Hardcoded RFC destination credentials
        self.rfc_destinations = {
            "ERP_BACKEND": {
                "host": "erp-backend.company.local",
                "user": "RFC_COMM_USER",
                "password": "rfc_p@ssword_2024",
                "client": "100"
            },
            "BW_SYSTEM": {
                "host": "bw-system.company.local",
                "user": "BW_ADMIN",
                "password": "bw_admin_pass!",
                "client": "200"
            }
        }

    # VULNERABILITY 3: Insecure HTTP for SAP OData calls (should be HTTPS)
    def call_odata_service(self, service_path, entity_set, query_params=""):
        """Call SAP OData service - VULNERABLE: uses HTTP instead of HTTPS"""
        base_url = "http://sap-gateway.company.com:8000"
        url = f"{base_url}/sap/opu/odata/sap/{service_path}/{entity_set}?{query_params}"

        # VULNERABILITY 4: Basic auth credentials in URL
        auth_url = f"http://SAP_USER:SapPass123@sap-gateway.company.com:8000/sap/opu/odata/sap/{service_path}"

        headers = {
            "Content-Type": "application/json",
            "X-CSRF-Token": "Fetch"
        }
        # VULNERABILITY 5: SSL verification disabled
        response = requests.get(url, headers=headers, verify=False)
        return response.json()

    # VULNERABILITY 6: No CSRF token validation in Cloud Foundry app
    def handle_cf_request(self, request_data):
        """Handle Cloud Foundry request - VULNERABLE: no CSRF protection"""
        # Missing CSRF token validation
        action = request_data.get("action")
        payload = request_data.get("data")

        # VULNERABILITY 7: Direct user input in ABAP RFC call parameters
        rfc_params = {
            "IV_USER_INPUT": request_data.get("user_query"),  # Unsanitized
            "IV_TABLE_NAME": request_data.get("table"),       # Unsanitized
        }
        return self._execute_rfc("Z_CUSTOM_REPORT", rfc_params)

    def _execute_rfc(self, function_name, params):
        """Execute RFC function module"""
        # This would call the SAP system via PyRFC
        print(f"Calling RFC: {function_name} with params: {params}")
        return {"status": "ok"}

    # VULNERABILITY 8: Exposed SAP ICF service without auth check
    def proxy_icf_service(self, service_path, user_request):
        """Proxy ICF service - VULNERABLE: no authorization check"""
        # No authorization check before proxying
        url = f"http://sap-server:8000{service_path}"
        response = requests.get(url, params=user_request)
        return response.text

    # VULNERABILITY 9: Logging sensitive SAP connection details
    def connect_to_system(self, system_id):
        """Connect to SAP system - VULNERABLE: logs credentials"""
        config = SAP_SYSTEM_CONFIG.get(system_id, {})
        print(f"Connecting to SAP: host={config['host']}, user={config['user']}, password={config['passwd']}")
        return config

    # VULNERABILITY 10: Missing input validation for CAP service
    def handle_cap_event(self, event_data):
        """Handle CAP event - VULNERABLE: no input validation"""
        # Directly using user input without validation
        entity = event_data["entity"]
        query = f"SELECT * FROM {entity} WHERE ID = '{event_data['id']}'"
        return query


if __name__ == "__main__":
    mgr = SAPDestinationManager()

    # These all demonstrate SAP-specific vulnerabilities
    mgr.connect_to_system("PRD")
    mgr.call_odata_service("API_BUSINESS_PARTNER", "A_BusinessPartner")
    mgr.handle_cap_event({"entity": "Users", "id": "1 OR 1=1"})
