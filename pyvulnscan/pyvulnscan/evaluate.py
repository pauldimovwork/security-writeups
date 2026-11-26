"""
evaluate.py - Check how well PyVulnScan works (the Evaluation Plan).

How to run:
    python evaluate.py

It scans the example files in the samples/ folder, where the right answers
are already known, and measures:

    Detection rate - out of the known vulnerabilities, how many were found?
    False alarms   - how many times was SAFE code flagged as a problem?

It measures this for each scanner on its own and for all of them combined,
to show whether combining the scanners catches more than one scanner alone.

How the answer key works:
    * In the vulnerable_*.py files, a comment like  "# EXPECT: sql_injection"
      sits on the line right above each known vulnerability.
    * The safe_*.py files contain no vulnerabilities, so anything reported
      in them is a false alarm.
"""

import json
import os
import re
import sys

from combine import combine
from pyvulnscan import scan
from rules import CATEGORIES

HERE = os.path.dirname(os.path.abspath(__file__))
MARKER = re.compile(r"^\s*#\s*EXPECT:\s*(\w+)")

# A finding counts as a match if it is the right category and is reported
# on one of the 3 lines after the marker (some scanners report a slightly
# different line for the same statement).
LINES_AFTER_MARKER = 3


def read_answer_key(folder):
    """Find every '# EXPECT:' marker in the vulnerable example files."""
    expected = []
    for name in sorted(os.listdir(folder)):
        if not (name.startswith("vulnerable_") and name.endswith(".py")):
            continue
        path = os.path.join(folder, name)
        with open(path, encoding="utf-8") as handle:
            for number, text in enumerate(handle, start=1):
                match = MARKER.match(text)
                if match:
                    if match.group(1) not in CATEGORIES:
                        sys.exit("Unknown category '%s' in %s line %d"
                                 % (match.group(1), name, number))
                    expected.append({"file": os.path.abspath(path), "name": name,
                                     "line": number + 1, "marker_line": number,
                                     "category": match.group(1)})
    return expected


def is_match(finding, known):
    return (finding.file == known["file"]
            and finding.category == known["category"]
            and known["marker_line"] < finding.line
            <= known["marker_line"] + LINES_AFTER_MARKER)


def measure(findings, expected):
    """Compare a list of findings against the answer key."""
    found = [known for known in expected
             if any(is_match(finding, known) for finding in findings)]
    false_alarms = [finding for finding in findings
                    if os.path.basename(finding.file).startswith("safe_")]
    extra = [finding for finding in findings
             if os.path.basename(finding.file).startswith("vulnerable_")
             and not any(is_match(finding, known) for known in expected)]
    rate = 100.0 * len(found) / len(expected) if expected else 0.0
    return {"found": found, "false_alarms": false_alarms, "extra": extra,
            "detection_rate": round(rate, 1)}


def print_table(headers, rows):
    widths = [max(len(str(row[i])) for row in [headers] + rows)
              for i in range(len(headers))]
    def line(row):
        return "  " + "  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row))
    print(line(headers))
    print("  " + "  ".join("-" * width for width in widths))
    for row in rows:
        print(line(row))
    print()


def main():
    folder = os.path.join(HERE, "samples")
    expected = read_answer_key(folder)
    safe_files = [n for n in os.listdir(folder) if n.startswith("safe_")]
    vulnerable_files = sorted({known["name"] for known in expected})

    print("Scanning the example files in samples/ ...")
    summary = scan(folder)
    raw = summary["_raw_findings"]

    working = [s["name"] for s in summary["scanners"] if s["status"] == "ok"]
    if not working:
        sys.exit("No scanner could run. Install them with: "
                 "pip install -r requirements.txt")

    # One setup per scanner on its own, then all of them combined.
    setups = [(name + " alone", [name]) for name in working]
    setups.append(("PyVulnScan (combined)", working))

    results = {}
    for label, tools in setups:
        findings = combine([f for f in raw if f.tool in tools])
        results[label] = measure(findings, expected)
    combined = results["PyVulnScan (combined)"]

    print()
    print("=" * 70)
    print(" PyVulnScan - Evaluation Results")
    print("=" * 70)
    print(" Example files: %d vulnerable, %d safe" % (len(vulnerable_files), len(safe_files)))
    print(" Known vulnerabilities in the answer key: %d" % len(expected))
    for scanner in summary["scanners"]:
        if scanner["status"] != "ok":
            print(" WARNING: %s did not run (%s %s), so it is left out below."
                  % (scanner["name"], scanner["status"], scanner["detail"]))
    print()

    print(" 1. Overall results")
    print_table(
        ["Setup", "Found", "Detection rate", "False alarms", "Extra findings"],
        [[label, "%d of %d" % (len(r["found"]), len(expected)),
          "%.1f%%" % r["detection_rate"], len(r["false_alarms"]), len(r["extra"])]
         for label, r in results.items()])
    print("  Found          = known vulnerabilities that were reported")
    print("  False alarms   = problems reported in the safe_*.py files")
    print("  Extra findings = other things reported in the vulnerable files")
    print("                   that are not in the answer key")
    print()

    print(" 2. Known vulnerabilities found, by category")
    rows = []
    for key, info in CATEGORIES.items():
        known_here = [k for k in expected if k["category"] == key]
        if not known_here:
            continue
        row = [info["name"], len(known_here)]
        for label, _ in setups:
            row.append(len([k for k in results[label]["found"] if k["category"] == key]))
        rows.append(row)
    short = [name for name in working] + ["combined"]
    print_table(["Category", "Known"] + short, rows)

    print(" 3. Every known vulnerability and which scanners found it")
    rows = []
    for known in expected:
        found_by = [name for name in working
                    if known in results[name + " alone"]["found"]]
        rows.append(["%s:%d" % (known["name"], known["line"]),
                     CATEGORIES[known["category"]]["name"],
                     ", ".join(found_by) if found_by else "MISSED"])
    print_table(["Location", "Category", "Found by"], rows)

    print(" 4. False alarms (combined)")
    if combined["false_alarms"]:
        print_table(["Location", "Reported as", "Reported by"],
                    [["%s:%d" % (os.path.basename(f.file), f.line),
                      CATEGORIES[f.category]["name"], ", ".join(f.tools)]
                     for f in combined["false_alarms"]])
    else:
        print("  None - nothing was reported in the safe files.\n")

    print(" 5. Time taken by each scanner")
    print_table(["Scanner", "Seconds", "Results reported"],
                [[s["name"], "%.1f" % s["seconds"], s["raw_count"]]
                 for s in summary["scanners"] if s["status"] == "ok"])

    # Save everything so the numbers can go in the final report's appendix.
    def location(finding):
        return {"file": os.path.basename(finding.file), "line": finding.line,
                "category": finding.category, "tools": finding.tools,
                "rule": finding.rule}

    saved = {
        "known_vulnerabilities": [
            {"file": k["name"], "line": k["line"], "category": k["category"]}
            for k in expected],
        "scanners": summary["scanners"],
        "results": {
            label: {
                "found": len(r["found"]),
                "known": len(expected),
                "detection_rate_percent": r["detection_rate"],
                "false_alarms": [location(f) for f in r["false_alarms"]],
                "extra_findings": [location(f) for f in r["extra"]],
                "missed": [{"file": k["name"], "line": k["line"], "category": k["category"]}
                           for k in expected if k not in r["found"]],
            }
            for label, r in results.items()},
    }
    output = os.path.join(HERE, "evaluation_results.json")
    with open(output, "w", encoding="utf-8") as handle:
        json.dump(saved, handle, indent=2)
    print(" Raw numbers saved to: " + output)


if __name__ == "__main__":
    main()
