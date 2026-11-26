"""
rules.py - The "rule book" for PyVulnScan.

Everything that is a DECISION (not code logic) lives in this one file:
  * how many points each severity costs
  * which score gets which letter grade
  * the vulnerability categories, why each is dangerous, and how to fix it
  * how a scanner's rule is sorted into one of our categories

If you want to change how the tool grades code, this is the only file to edit.
"""

import re

# ---------------------------------------------------------------------------
# Scoring: code starts at 100 points and loses points for each problem found.
# ---------------------------------------------------------------------------
STARTING_SCORE = 100

POINTS = {
    "High": 10,
    "Medium": 5,
    "Low": 2,
}

# (lowest score for this grade, letter, meaning) - checked from top to bottom.
GRADES = [
    (100, "A+", "No vulnerabilities found (best result)"),
    (90, "A", "Very secure, only minor issues"),
    (75, "B", "Mostly secure, some issues to fix"),
    (60, "C", "Several problems, needs attention"),
    (0, "F", "Serious security risks"),
]

# ---------------------------------------------------------------------------
# Categories: every finding is sorted into exactly one of these.
# "severity" is fixed per category so the same kind of problem always costs
# the same number of points, no matter which scanner found it.
# "other" has no fixed severity - it keeps whatever the scanner said.
# ---------------------------------------------------------------------------
CATEGORIES = {
    "sql_injection": {
        "name": "SQL Injection",
        "severity": "High",
        "why": (
            "User input is glued directly into a database query. An attacker "
            "can type SQL code instead of normal input and read, change, or "
            "delete data they should not have access to."
        ),
        "fix": (
            "Use a parameterized query: put a placeholder (?) in the SQL and "
            "pass the values separately, for example "
            'cursor.execute("SELECT * FROM users WHERE name = ?", (name,)).'
        ),
    },
    "xss": {
        "name": "Cross-Site Scripting (XSS)",
        "severity": "High",
        "why": (
            "User input is placed into a web page without being escaped. An "
            "attacker can inject JavaScript that runs in other users' "
            "browsers and steals their sessions or data."
        ),
        "fix": (
            "Let the template engine escape values: use render_template with "
            "a template file, keep autoescape turned on, and never wrap user "
            "input in Markup() or mark_safe()."
        ),
    },
    "hardcoded_secret": {
        "name": "Hardcoded Password or Secret",
        "severity": "High",
        "why": (
            "A password, API key, or token is written directly in the code. "
            "Anyone who can read the code (or its Git history) can use it."
        ),
        "fix": (
            "Remove the secret from the code and load it at run time, for "
            'example os.environ["DB_PASSWORD"] or a secrets manager. If the '
            "secret was ever committed, change (rotate) it."
        ),
    },
    "weak_password_security": {
        "name": "Weak Password Security",
        "severity": "Medium",
        "why": (
            "A weak or outdated hashing method (such as MD5 or SHA-1) is "
            "used. These are fast to crack, so stolen password hashes can be "
            "turned back into passwords."
        ),
        "fix": (
            "Hash passwords with a slow, salted algorithm made for passwords: "
            "bcrypt, Argon2, scrypt, or hashlib.pbkdf2_hmac with a random salt."
        ),
    },
    "insecure_settings": {
        "name": "Insecure Settings",
        "severity": "Low",
        "why": (
            "A development setting such as debug mode is left on. Debug mode "
            "shows internal error details to visitors and should never be "
            "used on a live site."
        ),
        "fix": (
            "Turn debug mode off for released code, or read the setting from "
            "an environment variable that is off by default."
        ),
    },
    "other": {
        "name": "Other Security Issue",
        "severity": None,
        "why": (
            "A scanner flagged this line as risky, but it is outside this "
            "project's main categories."
        ),
        "fix": "Read the scanner's message and review this line by hand.",
    },
}

# ---------------------------------------------------------------------------
# Sorting rules: three ways to decide a finding's category, tried in order.
# ---------------------------------------------------------------------------

# 1) Bandit rule IDs we know exactly.
BANDIT_RULES = {
    "B608": "sql_injection",            # SQL built from strings
    "B610": "sql_injection",            # Django .extra()
    "B611": "sql_injection",            # Django RawSQL
    "B308": "xss",                      # mark_safe
    "B701": "xss",                      # Jinja2 autoescape off
    "B702": "xss",                      # Mako templates
    "B703": "xss",                      # Django mark_safe
    "B704": "xss",                      # markupsafe.Markup on user input
    "B105": "hardcoded_secret",         # password string
    "B106": "hardcoded_secret",         # password passed as argument
    "B107": "hardcoded_secret",         # password as default argument
    "B303": "weak_password_security",   # MD5 / SHA-1 (older Bandit)
    "B324": "weak_password_security",   # weak hashlib algorithm
    "B201": "insecure_settings",        # Flask debug=True
}

# 2) CWE numbers. CWE is a standard numbered list of weakness types that
#    most scanners attach to their findings.
CWE_CATEGORIES = {
    89: "sql_injection",
    79: "xss",
    80: "xss",
    259: "hardcoded_secret",
    321: "hardcoded_secret",
    798: "hardcoded_secret",
    327: "weak_password_security",
    328: "weak_password_security",
    916: "weak_password_security",
    489: "insecure_settings",
}

# 3) Keywords in the rule's name (used mostly for Semgrep rule names).
KEYWORDS = [
    ("sql_injection", ["sql"]),
    ("xss", ["xss", "render-template-string", "autoescape", "mark-safe",
             "markup", "raw-html", "directly-returned-format-string",
             "unescape"]),
    ("hardcoded_secret", ["hardcoded-password", "hardcoded-secret",
                          "hardcoded-token", "hardcoded-key",
                          "hardcoded-credential", "generic.secrets"]),
    ("weak_password_security", ["md5", "sha1", "weak-hash", "insecure-hash",
                                "weak-crypto"]),
    ("insecure_settings", ["debug"]),
]


def categorize(rule_id, cwe_ids=(), rule_name=""):
    """Decide which category a scanner's finding belongs to."""
    if rule_id in BANDIT_RULES:
        return BANDIT_RULES[rule_id]

    for cwe in cwe_ids:
        if cwe in CWE_CATEGORIES:
            return CWE_CATEGORIES[cwe]

    text = (str(rule_id) + " " + str(rule_name)).lower().replace("_", "-")
    for category, words in KEYWORDS:
        if any(word in text for word in words):
            return category

    return "other"


def severity_for(category, scanner_severity="Low"):
    """Our categories have a fixed severity; 'other' keeps the scanner's."""
    fixed = CATEGORIES[category]["severity"]
    if fixed:
        return fixed
    return scanner_severity if scanner_severity in POINTS else "Low"


def extract_cwe_ids(value):
    """Pull CWE numbers out of whatever shape a scanner reports them in.

    Examples: 89, {"id": 89}, "CWE-89: SQL Injection", ["CWE-79: ...", ...]
    """
    if value is None:
        return []
    if isinstance(value, int):
        return [value]
    if isinstance(value, dict):
        return extract_cwe_ids(value.get("id"))
    if isinstance(value, (list, tuple)):
        ids = []
        for item in value:
            ids.extend(extract_cwe_ids(item))
        return ids
    return [int(number) for number in re.findall(r"CWE-(\d+)", str(value))]
