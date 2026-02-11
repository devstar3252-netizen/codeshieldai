"""
GitHub Integration - Webhook handler and PR comment poster

Handles GitHub webhooks and posts security scan results to PRs
"""

import os
from typing import Dict, Any
from github import Github, GithubException


class GitHubIntegration:
    """GitHub integration for PR security scanning"""
    
    def __init__(self, token: str = None):
        """Initialize GitHub client"""
        self.token = token or os.getenv('GITHUB_TOKEN')
        if not self.token:
            raise ValueError("GitHub token not provided")
        
        self.client = Github(self.token)
    
    def get_pr_diff(self, repo_name: str, pr_number: int) -> str:
        """
        Get the diff for a pull request
        
        Args:
            repo_name: Repository name (owner/repo)
            pr_number: PR number
            
        Returns:
            Diff content as string
        """
        try:
            repo = self.client.get_repo(repo_name)
            pr = repo.get_pull(pr_number)
            
            # Get the diff
            diff = ""
            for file in pr.get_files():
                diff += f"\n--- {file.filename}\n"
                diff += file.patch or ""
            
            return diff
        except GithubException as e:
            print(f"Error fetching PR diff: {e}")
            return ""
    
    def get_pr_files(self, repo_name: str, pr_number: int) -> list:
        """
        Get list of changed files in PR
        
        Args:
            repo_name: Repository name
            pr_number: PR number
            
        Returns:
            List of file objects
        """
        try:
            repo = self.client.get_repo(repo_name)
            pr = repo.get_pull(pr_number)
            return list(pr.get_files())
        except GithubException as e:
            print(f"Error fetching PR files: {e}")
            return []
    
    def post_pr_comment(self, repo_name: str, pr_number: int, comment: str) -> bool:
        """
        Post a comment on a pull request
        
        Args:
            repo_name: Repository name
            pr_number: PR number
            comment: Comment text (markdown supported)
            
        Returns:
            True if successful, False otherwise
        """
        try:
            repo = self.client.get_repo(repo_name)
            pr = repo.get_pull(pr_number)
            pr.create_issue_comment(comment)
            print(f"✅ Posted comment to PR #{pr_number}")
            return True
        except GithubException as e:
            print(f"Error posting comment: {e}")
            return False
    
    def create_review(self, repo_name: str, pr_number: int, 
                     event: str, body: str, comments: list = None) -> bool:
        """
        Create a PR review
        
        Args:
            repo_name: Repository name
            pr_number: PR number
            event: Review event (APPROVE, REQUEST_CHANGES, COMMENT)
            body: Review body text
            comments: List of inline comments
            
        Returns:
            True if successful
        """
        try:
            repo = self.client.get_repo(repo_name)
            pr = repo.get_pull(pr_number)
            
            if comments:
                pr.create_review(
                    body=body,
                    event=event,
                    comments=comments
                )
            else:
                pr.create_review(body=body, event=event)
            
            print(f"✅ Created review for PR #{pr_number}")
            return True
        except GithubException as e:
            print(f"Error creating review: {e}")
            return False
    
    def add_labels(self, repo_name: str, pr_number: int, labels: list) -> bool:
        """
        Add labels to a PR
        
        Args:
            repo_name: Repository name
            pr_number: PR number
            labels: List of label names
            
        Returns:
            True if successful
        """
        try:
            repo = self.client.get_repo(repo_name)
            issue = repo.get_issue(pr_number)
            issue.add_to_labels(*labels)
            print(f"✅ Added labels to PR #{pr_number}: {labels}")
            return True
        except GithubException as e:
            print(f"Error adding labels: {e}")
            return False
    
    def create_check_run(self, repo_name: str, commit_sha: str, 
                        name: str, status: str, conclusion: str = None,
                        output: Dict[str, Any] = None) -> bool:
        """
        Create a GitHub check run
        
        Args:
            repo_name: Repository name
            commit_sha: Commit SHA
            name: Check name
            status: Status (queued, in_progress, completed)
            conclusion: Conclusion (success, failure, neutral, etc.)
            output: Check output details
            
        Returns:
            True if successful
        """
        try:
            repo = self.client.get_repo(repo_name)
            
            check_params = {
                'name': name,
                'head_sha': commit_sha,
                'status': status
            }
            
            if conclusion:
                check_params['conclusion'] = conclusion
            
            if output:
                check_params['output'] = output
            
            repo.create_check_run(**check_params)
            print(f"✅ Created check run: {name}")
            return True
        except GithubException as e:
            print(f"Error creating check run: {e}")
            return False


def handle_pr_webhook(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Handle GitHub PR webhook payload
    
    Args:
        payload: Webhook payload
        
    Returns:
        Extracted PR information
    """
    action = payload.get('action')
    pr = payload.get('pull_request', {})
    
    return {
        'action': action,
        'pr_number': pr.get('number'),
        'pr_id': pr.get('id'),
        'title': pr.get('title'),
        'author': pr.get('user', {}).get('login'),
        'branch': pr.get('head', {}).get('ref'),
        'base_branch': pr.get('base', {}).get('ref'),
        'repo_name': payload.get('repository', {}).get('full_name'),
        'commit_sha': pr.get('head', {}).get('sha')
    }


if __name__ == "__main__":
    # Example usage
    token = os.getenv('GITHUB_TOKEN')
    if token:
        gh = GitHubIntegration(token)
        
        # Example: Post a test comment
        # gh.post_pr_comment('owner/repo', 123, '🔐 Security scan initiated...')
        
        print("GitHub integration ready!")
    else:
        print("⚠️  GITHUB_TOKEN not set")
