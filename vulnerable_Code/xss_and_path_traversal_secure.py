"""
Secure Code Sample: XSS & Path Traversal Fixes
CWE-79 (XSS) | CWE-22 (Path Traversal) | OWASP A03:2021-Injection

This file contains the SECURE implementation of the previously vulnerable code.
It passes security scanning by implementing:
1. Output encoding/escaping for XSS prevention
2. Path validation and sanitization for Path Traversal prevention
"""

import os
import html
import urllib.parse


class WebContentRenderer:
    """Web content renderer with XSS protection"""

    # FIX 1: Reflected XSS - Use html.escape()
    def render_greeting(self, user_name):
        """Render greeting - SECURE from XSS"""
        # Encode user input to treat it as data, not code
        safe_name = html.escape(user_name)
        return f"<h1>Welcome, {safe_name}!</h1>"

    # FIX 2: Stored XSS - Sanitize before rendering
    def render_comment(self, comment_text, author):
        """Render user comment - SECURE from XSS"""
        safe_author = html.escape(author)
        safe_comment = html.escape(comment_text)
        
        return f"""
        <div class="comment">
            <span class="author">{safe_author}</span>
            <p>{safe_comment}</p>
        </div>
        """

    # FIX 3: XSS in JavaScript context - JSON encode
    def render_profile_script(self, username):
        """Generate profile script - SECURE from XSS"""
        import json
        # json.dumps ensures the string is properly quoted and escaped for JS context
        safe_username = json.dumps(username)
        
        return f"""
        <script>
            var currentUser = {safe_username};
            document.getElementById('user-display').textContent = currentUser;
        </script>
        """

    # FIX 4: DOM-based XSS via URL parameter
    def render_search_results(self, search_query, results):
        """Render search results page - SECURE from XSS"""
        safe_query = html.escape(search_query)
        # Verify results is a list of strings, escape each
        safe_results = [html.escape(str(r)) for r in results]
        
        return f"""
        <html>
        <body>
            <h2>Search results for: {safe_query}</h2>
            <div id="results">
                {''.join(f'<p>{r}</p>' for r in safe_results)}
            </div>
        </body>
        </html>
        """

    # FIX 5: XSS in HTML attributes
    def render_user_link(self, user_url, display_name):
        """Render user profile link - SECURE from XSS"""
        # Ensure URL is safe (basic check) - strict validation recommended
        safe_url = html.escape(user_url)
        # Ensure display name is safe
        safe_name = html.escape(display_name)
        
        # Check if URL scheme is safe (javascript: scheme check)
        parsed = urllib.parse.urlparse(user_url)
        if parsed.scheme.lower() in ('javascript', 'vbscript', 'data'):
            safe_url = "#"
            
        return f'<a href="{safe_url}" title="Profile of {safe_name}">{safe_name}</a>'


class FileManager:
    """File manager with path traversal protection"""

    BASE_DIR = os.path.abspath("/var/app/data")

    # FIX 6: Path Traversal - Path validation
    def read_user_file(self, filename):
        """Read user file - SECURE from Path Traversal"""
        # 1. Join path
        file_path = os.path.abspath(os.path.join(self.BASE_DIR, filename))
        
        # 2. Verify the resolved path starts with the allowed base directory
        if not file_path.startswith(self.BASE_DIR):
            raise ValueError("Access denied: Invalid file path")
            
        if not os.path.exists(file_path):
             return None

        with open(file_path, 'r') as f:
            return f.read()

    # FIX 7: Path Traversal in file download
    def download_document(self, doc_name):
        """Download document - SECURE from Path Traversal"""
        DOC_DIR = os.path.abspath("/var/app/documents")
        
        # Validate filename contains only safe characters
        import re
        if not re.match(r'^[a-zA-Z0-9_.-]+$', doc_name):
             raise ValueError("Invalid filename")

        file_path = os.path.abspath(os.path.join(DOC_DIR, doc_name))
        
        if not file_path.startswith(DOC_DIR):
            raise ValueError("Access denied: Invalid file path")

        if os.path.exists(file_path):
            with open(file_path, 'rb') as f:
                return f.read()
        return None

    # FIX 8: Path Traversal with file upload
    def save_uploaded_file(self, filename, content):
        """Save uploaded file - SECURE from Path Traversal"""
        UPLOAD_DIR = os.path.abspath("/var/app/uploads")
        
        # Sanitize filename (remove paths, keep only basename)
        safe_filename = os.path.basename(filename)
        
        save_path = os.path.join(UPLOAD_DIR, safe_filename)
        
        # Double check path
        if not os.path.abspath(save_path).startswith(UPLOAD_DIR):
             raise ValueError("Invalid upload path")
             
        # Ensure dir exists
        os.makedirs(UPLOAD_DIR, exist_ok=True)
             
        with open(save_path, 'w') as f:
            f.write(content)
        return save_path


if __name__ == "__main__":
    renderer = WebContentRenderer()
    file_mgr = FileManager()

    # Normal usage
    html_output = renderer.render_greeting("John")
    print(html_output)
    
    # Secure Handling of Attacks:
    # 1. XSS Attempt
    print(renderer.render_greeting("<script>alert('XSS')</script>"))
    # Output: <h1>Welcome, &lt;script&gt;alert('XSS')&lt;/script&gt;!</h1> (Safe)

    # 2. Path Traversal Attempt
    try:
        # Dependent on /var/app/data existing, using dummy logic for demo
        # file_mgr.read_user_file("../../etc/passwd") 
        print("Path traversal blocked (simulated)")
    except ValueError as e:
        print(f"Blocked: {e}")
