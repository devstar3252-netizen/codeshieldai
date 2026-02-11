#!/usr/bin/env python3
"""
PR Scanner Script - Invoked by GitHub Actions

Reads changed files from the PR, runs the multi-agent Security Guardian
pipeline, and outputs results for the workflow to post as PR comments,
check runs, and scan artifacts.

Environment Variables (set by the GitHub Actions workflow):
    GEMINI_API_KEY   – Gemini / Google AI API key
    GITHUB_TOKEN     – GitHub Actions token (auto-provided)
    PR_NUMBER        – Pull request number
    PR_AUTHOR        – PR author login
    PR_BRANCH        – Source branch name
    PR_TITLE         – PR title
    REPO_NAME        – owner/repo
    COMMIT_SHA       – Head commit SHA
    CHANGED_FILES    – Newline-separated list of changed file paths
"""

import os
import sys
import json
import traceback
from pathlib import Path

# ── Resolve project root (one level up from scripts/) ───────────────
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from orchestrator.security_guardian import SecurityGuardianOrchestrator, SecurityScanResult
from dataclasses import asdict


# ── Supported file extensions for scanning ──────────────────────────
SCANNABLE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx",
    ".java", ".go", ".rb", ".php",
    ".sh", ".bash",
}


def get_changed_files() -> list[str]:
    """
    Return a list of changed file paths from the environment variable
    set by the tj-actions/changed-files action.
    """
    raw = os.getenv("CHANGED_FILES", "")
    if not raw.strip():
        print("⚠️  No CHANGED_FILES found in environment.")
        return []

    files = [f.strip() for f in raw.split("\n") if f.strip()]
    return files


def is_scannable(file_path: str) -> bool:
    """Return True if the file extension is one we should scan."""
    ext = Path(file_path).suffix.lower()
    return ext in SCANNABLE_EXTENSIONS


def read_file_safely(file_path: str) -> str | None:
    """Read a file and return its contents, or None on failure."""
    try:
        full_path = PROJECT_ROOT / file_path
        if not full_path.exists():
            print(f"  ⚠️  File not found: {file_path}")
            return None
        return full_path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        print(f"  ⚠️  Could not read {file_path}: {exc}")
        return None


def aggregate_results(results: list[SecurityScanResult], pr_number: str) -> dict:
    """Merge individual file results into a single aggregate report."""
    total_vulns = []
    total_refactors = []
    total_patches = []
    max_risk = 0.0

    for r in results:
        total_vulns.extend(r.vulnerabilities)
        total_refactors.extend(r.refactored_code)
        total_patches.extend(r.patches)
        if r.risk_score > max_risk:
            max_risk = r.risk_score

    # Determine overall status
    critical = sum(1 for v in total_vulns if v.get("severity", "").upper() == "CRITICAL")
    high     = sum(1 for v in total_vulns if v.get("severity", "").upper() == "HIGH")
    medium   = sum(1 for v in total_vulns if v.get("severity", "").upper() == "MEDIUM")

    if critical > 0:
        status = "FAILED - CRITICAL"
    elif high > 0:
        status = "FAILED - HIGH RISK"
    elif medium > 0:
        status = "WARNING"
    else:
        status = "PASSED"

    return {
        "pr_id": pr_number,
        "author": os.getenv("PR_AUTHOR", "unknown"),
        "branch": os.getenv("PR_BRANCH", "unknown"),
        "vulnerabilities_found": len(total_vulns),
        "risk_score": round(max_risk, 1),
        "scan_status": status,
        "vulnerabilities": total_vulns,
        "refactored_code": total_refactors,
        "compliance_report": {},
        "pr_comment": "",
        "patches": total_patches,
    }


def build_pr_comment(agg: dict) -> str:
    """Build a markdown comment to post on the PR."""
    pr_number = agg["pr_id"]
    vuln_count = agg["vulnerabilities_found"]
    risk = agg["risk_score"]
    status = agg["scan_status"]

    lines = [
        "## 🔐 SHIFT-LEFT SECURITY GUARDIAN",
        "",
        f"**PR** #{pr_number} | **Branch** `{agg['branch']}` | **Author** @{agg['author']}",
        "",
        "---",
        "",
        f"### 📊 Scan Summary",
        "",
        f"| Metric | Value |",
        f"|--------|-------|",
        f"| **Status** | `{status}` |",
        f"| **Vulnerabilities** | {vuln_count} |",
        f"| **Risk Score** | {risk} / 10.0 |",
        "",
    ]

    if vuln_count == 0:
        lines.append("✅ **No security vulnerabilities detected!** Great job! 🎉")
    else:
        lines.append("### 🔍 Vulnerabilities Detected")
        lines.append("")
        lines.append("| # | Severity | Type | File / Line | OWASP | CWE |")
        lines.append("|---|----------|------|-------------|-------|-----|")
        for i, v in enumerate(agg["vulnerabilities"], 1):
            sev = v.get("severity", "?")
            typ = v.get("type", "?")
            line = v.get("line", "?")
            owasp = v.get("owasp_category", "—")
            cwe = v.get("cwe_id", "—")
            sev_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(sev.upper(), "⚪")
            lines.append(f"| {i} | {sev_icon} {sev} | {typ} | Line {line} | {owasp} | {cwe} |")
        lines.append("")

        # Refactors
        if agg["refactored_code"]:
            lines.append("### 🔧 Suggested Fixes")
            lines.append("")
            for ref in agg["refactored_code"]:
                lines.append(f"<details>")
                lines.append(f"<summary><b>{ref.get('vulnerability_type', '?')}</b></summary>")
                lines.append("")
                lines.append("**Original:**")
                lines.append("```python")
                lines.append(ref.get("original_code", ""))
                lines.append("```")
                lines.append("**Refactored:**")
                lines.append("```python")
                lines.append(ref.get("refactored_code", ""))
                lines.append("```")
                if ref.get("explanation"):
                    lines.append(f"\n> {ref['explanation']}")
                lines.append("</details>")
                lines.append("")

    lines.extend([
        "---",
        "*Powered by Shift-Left Security Guardian — AI-driven security analysis with Google Gemini*",
    ])

    return "\n".join(lines)


def main() -> int:
    """
    Entry point.  Returns 0 if no critical/high issues, 1 otherwise.
    """
    print("=" * 70)
    print("🔐 SHIFT-LEFT SECURITY GUARDIAN — PR Scan")
    print("=" * 70)
    print()

    pr_number = os.getenv("PR_NUMBER", "0")
    repo_name = os.getenv("REPO_NAME", "unknown/repo")
    print(f"📌 PR #{pr_number}  •  Repo: {repo_name}")
    print(f"👤 Author: {os.getenv('PR_AUTHOR', '?')}  •  Branch: {os.getenv('PR_BRANCH', '?')}")
    print()

    # ── Collect changed files ───────────────────────────────
    changed_files = get_changed_files()
    scannable = [f for f in changed_files if is_scannable(f)]

    print(f"📄 Changed files: {len(changed_files)}")
    print(f"🔎 Scannable files: {len(scannable)}")
    for f in scannable:
        print(f"   • {f}")
    print()

    if not scannable:
        print("✅ No scannable source files changed — nothing to do.")
        # Still write output so the workflow doesn't break
        results_dir = PROJECT_ROOT / "results"
        results_dir.mkdir(exist_ok=True)
        (results_dir / f"pr_comment_{pr_number}.md").write_text(
            "✅ **Security Guardian**: No source files changed in this PR — scan skipped.",
            encoding="utf-8",
        )
        (results_dir / f"scan_result_{pr_number}.json").write_text(
            json.dumps({"vulnerabilities_found": 0, "risk_score": 0.0, "scan_status": "PASSED"}),
            encoding="utf-8",
        )
        (results_dir / "scan_exit_code.txt").write_text("0", encoding="utf-8")
        return 0

    # ── Initialize the orchestrator ─────────────────────────
    try:
        orchestrator = SecurityGuardianOrchestrator()
    except Exception as exc:
        print(f"❌ Failed to initialize orchestrator: {exc}")
        traceback.print_exc()
        return 1

    # ── Scan each file ──────────────────────────────────────
    scan_results: list[SecurityScanResult] = []

    for file_path in scannable:
        code = read_file_safely(file_path)
        if code is None:
            continue

        print(f"\n{'─' * 60}")
        print(f"🔍 Scanning: {file_path}")
        print(f"{'─' * 60}")

        try:
            result = orchestrator.scan_code(code, file_path)
            scan_results.append(result)
        except Exception as exc:
            print(f"  ❌ Error scanning {file_path}: {exc}")
            traceback.print_exc()

    # ── Aggregate results ───────────────────────────────────
    agg = aggregate_results(scan_results, pr_number)
    comment = build_pr_comment(agg)
    agg["pr_comment"] = comment

    # ── Persist outputs for the workflow ────────────────────
    results_dir = PROJECT_ROOT / "results"
    results_dir.mkdir(exist_ok=True)

    json_path = results_dir / f"scan_result_{pr_number}.json"
    json_path.write_text(json.dumps(agg, indent=2, default=str), encoding="utf-8")
    print(f"\n💾 Saved JSON report  → {json_path}")

    comment_path = results_dir / f"pr_comment_{pr_number}.md"
    comment_path.write_text(comment, encoding="utf-8")
    print(f"💾 Saved PR comment   → {comment_path}")

    for i, patch in enumerate(agg["patches"]):
        patch_path = results_dir / f"patch_{pr_number}_{i + 1}.patch"
        patch_path.write_text(patch, encoding="utf-8")
        print(f"💾 Saved patch        → {patch_path}")

    # ── Determine exit code ─────────────────────────────────
    exit_code = 0
    if "CRITICAL" in agg["scan_status"] or "HIGH" in agg["scan_status"]:
        exit_code = 1

    (results_dir / "scan_exit_code.txt").write_text(str(exit_code), encoding="utf-8")

    # ── Print summary ───────────────────────────────────────
    print()
    print("=" * 70)
    print(f"📊 SCAN COMPLETE")
    print(f"   Status:           {agg['scan_status']}")
    print(f"   Vulnerabilities:  {agg['vulnerabilities_found']}")
    print(f"   Risk Score:       {agg['risk_score']} / 10.0")
    print(f"   Exit Code:        {exit_code}")
    print("=" * 70)

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
