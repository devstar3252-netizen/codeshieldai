"""
Vulnerable Code Sample: Command Injection
CWE-78 | OWASP A03:2021-Injection

DO NOT USE IN PRODUCTION - For Security Guardian Demo Only

This file contains intentional command injection vulnerabilities 
for the Shift-Left Security Guardian to detect and fix.
"""

import os
import subprocess


class SystemUtilities:
    """System utility class with command injection vulnerabilities"""

    # VULNERABILITY 1: os.system() with user input
    def ping_host(self, hostname):
        """Ping a host - VULNERABLE to Command Injection"""
        os.system("ping -c 4 " + hostname)

    # VULNERABILITY 2: os.popen() with user input
    def lookup_dns(self, domain):
        """DNS lookup - VULNERABLE to Command Injection"""
        result = os.popen("nslookup " + domain).read()
        return result

    # VULNERABILITY 3: subprocess with shell=True
    def get_file_info(self, filepath):
        """Get file info - VULNERABLE to Command Injection"""
        result = subprocess.run(
            "file " + filepath,
            shell=True,
            capture_output=True,
            text=True
        )
        return result.stdout

    # VULNERABILITY 4: eval() with user input
    def calculate(self, expression):
        """Calculator - VULNERABLE to Code Injection via eval()"""
        result = eval(expression)
        return result

    # VULNERABILITY 5: exec() with user input
    def run_user_script(self, script_code):
        """Run user script - VULNERABLE to Code Injection via exec()"""
        exec(script_code)

    # VULNERABILITY 6: os.system with format string
    def compress_file(self, filename):
        """Compress file - VULNERABLE to Command Injection"""
        os.system(f"tar -czf {filename}.tar.gz {filename}")

    # VULNERABILITY 7: Backtick-style command execution
    def get_user_processes(self, username):
        """Get user processes - VULNERABLE to Command Injection"""
        cmd = "ps aux | grep " + username
        return subprocess.getoutput(cmd)

    # VULNERABILITY 8: Command injection in curl
    def fetch_url(self, url):
        """Fetch URL content - VULNERABLE to Command Injection"""
        result = os.popen(f"curl -s {url}").read()
        return result


if __name__ == "__main__":
    utils = SystemUtilities()

    # Normal usage
    utils.ping_host("google.com")

    # Attack examples:
    # utils.ping_host("google.com; cat /etc/passwd")    # Command chaining
    # utils.calculate("__import__('os').system('ls')")   # Code injection via eval
    # utils.fetch_url("http://x.com; rm -rf /")         # Command injection in curl
