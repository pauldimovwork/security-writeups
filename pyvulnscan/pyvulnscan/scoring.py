"""
scoring.py - Step 4 (part 1): turn the list of problems into a score.

The code starts with 100 points. Each problem takes points away:
High = 10, Medium = 5, Low = 2. The score cannot go below 0.
The score is then turned into a letter grade (A+, A, B, C, or F).
"""

from rules import GRADES, POINTS, STARTING_SCORE


def calculate_score(findings):
    points_lost = sum(POINTS[finding.severity] for finding in findings)
    return max(0, STARTING_SCORE - points_lost)


def letter_grade(score):
    """Return (letter, meaning) for a score, e.g. (\"B\", \"Mostly secure...\")."""
    for lowest_score, letter, meaning in GRADES:
        if score >= lowest_score:
            return letter, meaning
    return GRADES[-1][1], GRADES[-1][2]


def count_by_severity(findings):
    counts = {severity: 0 for severity in POINTS}
    for finding in findings:
        counts[finding.severity] += 1
    return counts
