"""
report.py - Step 4 (part 2): show the results.

Two reports are made from the same information:
  * a plain-text report printed on the screen
  * an HTML page (pyvulnscan_report.html) that opens in a web browser

For every problem the report says where it is, why it is dangerous, and how
to fix it.
"""

import os
import textwrap

from rules import CATEGORIES, POINTS

LINE = "=" * 70


def _read_code_line(path, line_number):
    """Return the text of one line of a file (empty if it cannot be read)."""
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for number, text in enumerate(handle, start=1):
                if number == line_number:
                    return text.strip()
    except OSError:
        pass
    return ""


def _wrapped(label, text):
    """Format 'Label:  text' so long text wraps neatly under itself."""
    return textwrap.fill(text, width=78, initial_indent="    %-10s" % label,
                         subsequent_indent=" " * 14)


def describe_finding(finding, base_folder):
    """Collect everything the reports need to show about one finding."""
    category = CATEGORIES[finding.category]
    try:
        shown_path = os.path.relpath(finding.file, base_folder)
    except ValueError:                    # different drive on Windows
        shown_path = finding.file
    return {
        "severity": finding.severity,
        "points": POINTS[finding.severity],
        "category": finding.category,
        "category_name": category["name"],
        "file": shown_path.replace("\\", "/"),
        "line": finding.line,
        "code": _read_code_line(finding.file, finding.line),
        "message": finding.message,
        "why": category["why"],
        "fix": category["fix"],
        "tools": list(finding.tools),
        "rule": finding.rule,
    }


def print_text_report(summary):
    """Print the plain-text report. Uses only basic characters so it
    displays correctly in any terminal, including Windows."""
    print(LINE)
    print(" PyVulnScan - Security Report")
    print(LINE)
    print(" Scanned:  " + summary["target"])
    for scanner in summary["scanners"]:
        note = scanner["status"]
        if scanner["status"] == "ok":
            note = "ok, %d result(s), %.1f sec" % (scanner["raw_count"], scanner["seconds"])
        elif scanner["detail"]:
            note += " - " + scanner["detail"]
        print(" Scanner:  %-15s %s" % (scanner["name"], note))
    print()
    print(" SECURITY SCORE: %d / 100     GRADE: %s" % (summary["score"], summary["grade"]))
    print(" " + summary["meaning"])
    print()
    counts = summary["counts"]
    print(" Problems found: %d   (High: %d, Medium: %d, Low: %d)" % (
        summary["total"], counts["High"], counts["Medium"], counts["Low"]))

    if summary["incomplete"]:
        print()
        print(" NOTE: not every scanner ran, so some problems may have been")
        print("       missed and the real score could be lower.")

    for number, item in enumerate(summary["findings"], start=1):
        print()
        print("-" * 70)
        print(" %d. [%s] %s" % (number, item["severity"], item["category_name"]))
        print("    Where:    %s, line %d" % (item["file"], item["line"]))
        if item["code"]:
            print("    Code:     " + item["code"])
        print(_wrapped("Scanner:", item["message"]))
        print(_wrapped("Why:", item["why"]))
        print(_wrapped("Fix:", item["fix"]))
        print("    Found by: %s   (-%d points)" % (", ".join(item["tools"]), item["points"]))

    print(LINE)


def write_html_report(summary, output_path):
    """Fill in the HTML template and save it. Returns True if it worked."""
    try:
        from jinja2 import Environment, FileSystemLoader
    except ImportError:
        print(" HTML report skipped: Jinja2 is not installed (pip install jinja2)")
        return False

    # autoescape=True means any text taken from the scanned code is shown as
    # plain text and can never run as HTML or JavaScript inside our own
    # report. (In other words: the report is protected against XSS.)
    environment = Environment(
        loader=FileSystemLoader(os.path.dirname(os.path.abspath(__file__))),
        autoescape=True,
    )
    template = environment.get_template("report_template.html")

    categories = []
    for key, info in CATEGORIES.items():
        matching = [item for item in summary["findings"] if item["category"] == key]
        categories.append({
            "name": info["name"],
            "count": len(matching),
            "points": sum(item["points"] for item in matching),
        })

    html = template.render(summary=summary, categories=categories)
    with open(output_path, "w", encoding="utf-8") as handle:
        handle.write(html)
    return True
