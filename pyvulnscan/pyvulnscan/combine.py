"""
combine.py - Step 3: combine the scanners' results and clean them up.

The scanners overlap: two of them will often report the same problem. If we
counted both, the code would lose points twice for one mistake. So findings
with the same file, the same line, and the same category are merged into one,
and we remember which scanners agreed on it.
"""

from dataclasses import replace

from rules import POINTS

SEVERITY_ORDER = ["High", "Medium", "Low"]


def combine(raw_findings):
    """Merge duplicate findings and return them sorted, worst first."""
    merged = {}

    for finding in raw_findings:
        if not finding.file.endswith(".py"):
            continue                      # this project only covers Python

        key = (finding.file, finding.line, finding.category)

        if key not in merged:
            # Work on a copy so the scanner's original result is not changed.
            merged[key] = replace(finding, tools=[finding.tool])
            continue

        # Duplicate: keep the first one, note the extra scanner, and keep
        # the more serious severity if the scanners disagree.
        kept = merged[key]
        if finding.tool not in kept.tools:
            kept.tools.append(finding.tool)
        if POINTS[finding.severity] > POINTS[kept.severity]:
            kept.severity = finding.severity

    return sorted(
        merged.values(),
        key=lambda f: (SEVERITY_ORDER.index(f.severity), f.file, f.line),
    )
