"""
Vulnerable Code Sample: XSS & Path Traversal
CWE-79 (XSS) | CWE-22 (Path Traversal) | OWASP A03:2021-Injection

DO NOT USE IN PRODUCTION - For Security Guardian Demo Only

This file contains intentional XSS and path traversal vulnerabilities 
for the Shift-Left Security Guardian to detect and fix.
"""

import os


class WebContentRenderer:
    """Web content renderer with XSS vulnerabilities"""

    # VULNERABILITY 1: Reflected XSS - no output encoding
    def render_greeting(self, user_name):
        """Render greeting - VULNERABLE to XSS"""
        html = f"<h1>Welcome, {user_name}!</h1>"
        return html

    # VULNERABILITY 2: Stored XSS - no sanitization before storage
    def render_comment(self, comment_text, author):
        """Render user comment - VULNERABLE to XSS"""
        html = f"""
        <div class="comment">
            <span class="author">{author}</span>
            <p>{comment_text}</p>
        </div>
        """
        return html

    # VULNERABILITY 3: XSS in JavaScript context
    def render_profile_script(self, username):
        """Generate profile script - VULNERABLE to XSS"""
        script = f"""
        <script>
            var currentUser = '{username}';
            document.getElementById('user-display').innerHTML = currentUser;
        </script>
        """
        return script

    # VULNERABILITY 4: DOM-based XSS via URL parameter
    def render_search_results(self, search_query, results):
        """Render search results page - VULNERABLE to XSS"""
        html = f"""
        <html>
        <body>
            <h2>Search results for: {search_query}</h2>
            <div id="results">
                {''.join(f'<p>{r}</p>' for r in results)}
            </div>
        </body>
        </html>
        """
        return html

    # VULNERABILITY 5: XSS in HTML attributes
    def render_user_link(self, user_url, display_name):
        """Render user profile link - VULNERABLE to XSS"""
        html = f'<a href="{user_url}" title="Profile of {display_name}">{display_name}</a>'
        return html


class FileManager:
    """File manager with path traversal vulnerabilities"""

    BASE_DIR = "/var/app/data"

    # VULNERABILITY 6: Path Traversal - no path validation
    def read_user_file(self, filename):
        """Read user file - VULNERABLE to Path Traversal"""
        file_path = os.path.join(self.BASE_DIR, filename)
        with open(file_path, 'r') as f:
            return f.read()

    # VULNERABILITY 7: Path Traversal in file download
    def download_document(self, doc_name):
        """Download document - VULNERABLE to Path Traversal"""
        file_path = "/var/app/documents/" + doc_name
        if os.path.exists(file_path):
            with open(file_path, 'rb') as f:
                return f.read()
        return None

    # VULNERABILITY 8: Path Traversal with file upload
    def save_uploaded_file(self, filename, content):
        """Save uploaded file - VULNERABLE to Path Traversal"""
        save_path = f"/var/app/uploads/{filename}"
        with open(save_path, 'w') as f:
            f.write(content)
        return save_path


if __name__ == "__main__":
    renderer = WebContentRenderer()
    file_mgr = FileManager()

    # Normal usage
    html = renderer.render_greeting("John")
    print(html)

    # Attack examples:
    # renderer.render_greeting("<script>alert('XSS')</script>")
    # file_mgr.read_user_file("../../etc/passwd")          # Path traversal
    # file_mgr.download_document("../../../etc/shadow")    # Path traversal
