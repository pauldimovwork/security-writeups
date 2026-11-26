"""
PyVulnScan - An Automated Tool for Finding Security Vulnerabilities in Python Code

How to run:
    python pyvulnscan.py <file or folder to scan>

Examples:
    python pyvulnscan.py samples
    python pyvulnscan.py my_project/app.py
    python pyvulnscan.py samples --tools bandit          (use only Bandit)
    python pyvulnscan.py samples --html my_report.html --json results.json

What happens, in four steps:
    1. Run the scanners (Bandit, Semgrep, detect-secrets)   -> scanners.py
    2. Read each scanner's results into one common format   -> scanners.py
    3. Combine the results and remove duplicates            -> combine.py
    4. Calculate a 0-100 score and grade, and show a report -> scoring.py, report.py
"""

import argparse
import datetime
import json
import os
import sys

from combine import combine
from report import describe_finding, print_text_report, write_html_report
from scanners import ALL_SCANNERS, run_all
from scoring import calculate_score, count_by_severity, letter_grade


def scan(target, tool_names=None):
    """Scan a file or folder and return a dictionary with all the results."""
    target = os.path.abspath(target)
    base_folder = target if os.path.isdir(target) else os.path.dirname(target)

    # Steps 1 and 2: run the scanners and read their results.
    runs = run_all(target, tool_names)

    raw_findings = []
    for run in runs:
        raw_findings.extend(run.findings)

    # Step 3: combine and remove duplicates.
    findings = combine(raw_findings)

    # Step 4: score.
    score = calculate_score(findings)
    grade, meaning = letter_grade(score)

    return {
        "target": target,
        "generated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "scanners": [
            {"name": run.name, "status": run.status, "detail": run.detail,
             "seconds": round(run.seconds, 2), "raw_count": len(run.findings)}
            for run in runs
        ],
        "incomplete": any(run.status != "ok" for run in runs),
        "score": score,
        "grade": grade,
        "meaning": meaning,
        "total": len(findings),
        "counts": count_by_severity(findings),
        "findings": [describe_finding(finding, base_folder) for finding in findings],
        # Kept for evaluate.py; removed before saving to JSON.
        "_raw_findings": raw_findings,
    }


def main():
    parser = argparse.ArgumentParser(
        description="PyVulnScan: scan Python code for security vulnerabilities "
                    "and give it a 0-100 security score.")
    parser.add_argument("path", help="the Python file or folder to scan")
    parser.add_argument("--tools", default=",".join(ALL_SCANNERS),
                        help="scanners to use, separated by commas "
                             "(default: %(default)s)")
    parser.add_argument("--html", default="pyvulnscan_report.html",
                        help="where to save the HTML report (default: %(default)s)")
    parser.add_argument("--json", default=None,
                        help="also save the raw results to this JSON file")
    args = parser.parse_args()

    if not os.path.exists(args.path):
        sys.exit("Error: '%s' does not exist." % args.path)

    tool_names = [name.strip() for name in args.tools.split(",") if name.strip()]
    unknown = [name for name in tool_names if name not in ALL_SCANNERS]
    if unknown or not tool_names:
        sys.exit("Error: --tools must be chosen from: " + ", ".join(ALL_SCANNERS))

    print("Scanning %s with %s ..." % (args.path, ", ".join(tool_names)))
    summary = scan(args.path, tool_names)

    # If no scanner ran at all, we know nothing about the code. Giving it a
    # perfect score would be misleading, so stop instead.
    if not any(scanner["status"] == "ok" for scanner in summary["scanners"]):
        print()
        for scanner in summary["scanners"]:
            print(" %s: %s - %s" % (scanner["name"], scanner["status"], scanner["detail"]))
        sys.exit("\nNo scanner could run, so no score was given.\n"
                 "Install the scanners with:  pip install -r requirements.txt")

    print()
    print_text_report(summary)

    if write_html_report(summary, args.html):
        print(" HTML report saved to: " + os.path.abspath(args.html))

    if args.json:
        saved = {key: value for key, value in summary.items() if not key.startswith("_")}
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(saved, handle, indent=2)
        print(" Raw results saved to: " + os.path.abspath(args.json))


if __name__ == "__main__":
    main()
