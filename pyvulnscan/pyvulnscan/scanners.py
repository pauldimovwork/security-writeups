"""
scanners.py - Steps 1 and 2: run the three scanners and read their results.

PyVulnScan does not look for vulnerabilities itself. It runs three free,
well-known scanners and asks each one for its results in JSON (a structured
text format that is easy for a program to read):

    Bandit          - looks for risky Python code
    Semgrep         - matches code against a public library of security rules
    detect-secrets  - looks for passwords and keys written into code

Each scanner reports results in its own format, so this file has one small
"parse" function per scanner that turns its results into the same simple
shape: a list of Finding objects.
"""

import importlib.metadata
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import sysconfig
import time
from dataclasses import dataclass, field

from rules import categorize, extract_cwe_ids, severity_for

# Semgrep rule packs to use (downloaded from semgrep.dev the first time).
SEMGREP_RULE_PACKS = ["p/python", "p/security-audit"]


@dataclass
class Finding:
    """One problem reported at one line of one file."""
    tool: str            # which scanner reported it
    rule: str            # the scanner's own rule ID, e.g. "B608"
    file: str            # full path of the file
    line: int            # line number
    category: str        # one of the keys in rules.CATEGORIES
    severity: str        # "High", "Medium", or "Low"
    message: str         # the scanner's explanation
    tools: list = field(default_factory=list)   # filled in when combining


@dataclass
class ScannerRun:
    """What happened when we ran one scanner."""
    name: str
    status: str                      # "ok", "not installed", or "error"
    findings: list = field(default_factory=list)
    seconds: float = 0.0
    detail: str = ""                 # extra information for the user


# ---------------------------------------------------------------------------
# Parsers: turn each scanner's JSON into a list of Finding objects.
# ---------------------------------------------------------------------------

def parse_bandit(data):
    findings = []
    for item in data.get("results", []):
        rule = item.get("test_id", "")
        cwes = extract_cwe_ids(item.get("issue_cwe"))
        category = categorize(rule, cwes, item.get("test_name", ""))
        scanner_severity = str(item.get("issue_severity", "LOW")).capitalize()
        findings.append(Finding(
            tool="bandit",
            rule=rule,
            file=os.path.abspath(item.get("filename", "")),
            line=int(item.get("line_number", 0)),
            category=category,
            severity=severity_for(category, scanner_severity),
            message=item.get("issue_text", ""),
        ))
    return findings


def parse_semgrep(data):
    severity_names = {
        "CRITICAL": "High", "HIGH": "High", "ERROR": "High",
        "MEDIUM": "Medium", "WARNING": "Medium",
        "LOW": "Low", "INFO": "Low",
    }
    findings = []
    for item in data.get("results", []):
        rule = item.get("check_id", "")
        extra = item.get("extra", {})
        cwes = extract_cwe_ids(extra.get("metadata", {}).get("cwe"))
        category = categorize(rule, cwes)
        scanner_severity = severity_names.get(
            str(extra.get("severity", "INFO")).upper(), "Low")
        findings.append(Finding(
            tool="semgrep",
            rule=rule,
            file=os.path.abspath(item.get("path", "")),
            line=int(item.get("start", {}).get("line", 0)),
            category=category,
            severity=severity_for(category, scanner_severity),
            message=" ".join(str(extra.get("message", "")).split()),
        ))
    return findings


def parse_detect_secrets(data):
    findings = []
    for filename, secrets in data.get("results", {}).items():
        for item in secrets:
            kind = item.get("type", "Secret")
            findings.append(Finding(
                tool="detect-secrets",
                rule=kind,
                file=os.path.abspath(filename),
                line=int(item.get("line_number", 0)),
                category="hardcoded_secret",
                severity=severity_for("hardcoded_secret"),
                message="Possible hardcoded secret (" + kind + ").",
            ))
    return findings


# ---------------------------------------------------------------------------
# How to run each scanner.
# ---------------------------------------------------------------------------

def _semgrep_args(target):
    args = ["scan", "--json", "--quiet", "--metrics=off"]
    for pack in SEMGREP_RULE_PACKS:
        args += ["--config", pack]
    return args + [target]


SCANNERS = {
    "bandit": {
        "command": "bandit",
        "module": "bandit",
        "args": lambda target: ["-r", target, "-f", "json", "-q"],
        "parse": parse_bandit,
        "timeout": 300,
    },
    "semgrep": {
        "command": "semgrep",
        "module": "semgrep",
        "args": _semgrep_args,
        "parse": parse_semgrep,
        "timeout": 600,
    },
    "detect-secrets": {
        "command": "detect-secrets",
        "module": "detect_secrets",
        "args": lambda target: ["scan", "--all-files", target],
        "parse": parse_detect_secrets,
        "timeout": 300,
    },
}

ALL_SCANNERS = list(SCANNERS)


def _script_folders():
    """Folders where pip puts installed programs. On Windows these are often
    NOT on the PATH, so we look in them ourselves."""
    folders = []
    for scheme in (None, "nt_user", "posix_user", "osx_framework_user"):
        try:
            folder = (sysconfig.get_path("scripts") if scheme is None
                      else sysconfig.get_path("scripts", scheme))
        except KeyError:
            continue
        if folder and folder not in folders:
            folders.append(folder)
    return folders


def _find_from_install_record(package, commands):
    """Ask pip's install record where it put a package's programs. This works
    even when Python keeps them in an unusual folder (for example the
    Microsoft Store version of Python on Windows)."""
    try:
        files = importlib.metadata.distribution(package).files or []
    except importlib.metadata.PackageNotFoundError:
        return None
    for command in commands:
        for file in files:
            name = os.path.basename(str(file)).lower()
            if name in (command, command + ".exe"):
                path = os.path.abspath(str(file.locate()))
                if os.path.isfile(path):
                    return path
    return None


def _entry_point_launcher(package, commands):
    """Last resort: start the program the same way its launcher would.

    When pip installs a program it normally creates a small launcher file
    (for example semgrep.exe) that just calls one Python function. Sometimes
    that launcher is missing. The package's install record still says which
    function it would call, so we call that function directly.
    """
    try:
        entry_points = importlib.metadata.distribution(package).entry_points
    except importlib.metadata.PackageNotFoundError:
        return None
    for command in commands:
        for entry in entry_points:
            if entry.group == "console_scripts" and entry.name == command:
                module_name, _, function = entry.value.partition(":")
                code = ("import sys; sys.argv[0] = %r; "
                        "from %s import %s as start; sys.exit(start())"
                        % (command, module_name.strip(), function.strip()))
                return [sys.executable, "-c", code]
    return None


def _find_command(command, module):
    """Find how to start a scanner, or return None if it is not installed."""
    # Semgrep also installs a second program, "pysemgrep", that can be used
    # if "semgrep" itself cannot be found.
    commands = [command, "pysemgrep"] if command == "semgrep" else [command]
    for name in commands:
        path = shutil.which(name)
        if path:
            return [path]
        for folder in _script_folders():
            path = shutil.which(name, path=folder)
            if path:
                return [path]
    path = _find_from_install_record(command, commands)
    if path:
        return [path]
    launcher = _entry_point_launcher(command, commands)
    if launcher:
        return launcher
    # Semgrep (version 1.38 and newer) refuses to start as "python -m semgrep",
    # so that fallback is only used for the other scanners.
    if module != "semgrep" and importlib.util.find_spec(module) is not None:
        return [sys.executable, "-m", module]
    return None


def _last_line(text):
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return lines[-1][:300] if lines else ""


def run_scanner(name, target):
    """Run one scanner on the target path and return a ScannerRun."""
    scanner = SCANNERS[name]
    base = _find_command(scanner["command"], scanner["module"])
    if base is None:
        detail = "install it with: pip install " + name
        if name == "semgrep" and importlib.util.find_spec("semgrep") is not None:
            detail = ("semgrep is installed but its program was not found; "
                      "see the README, section 9")
        return ScannerRun(name, "not installed", detail=detail)

    # The command is a LIST of separate arguments and no shell is used, so a
    # strange file name can never be run as a command (no command injection).
    command = base + scanner["args"](target)
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8",
               SEMGREP_ENABLE_VERSION_CHECK="0")

    # Some scanners start helper programs of their own (semgrep.exe starts
    # pysemgrep.exe). Those helpers sit in the same folder as the scanner,
    # which on Windows is often not on the PATH, so we add it here.
    extra_folders = _script_folders()
    if os.path.isabs(base[0]) and base[0] != sys.executable:
        extra_folders.insert(0, os.path.dirname(base[0]))
    env["PATH"] = os.pathsep.join(extra_folders + [env.get("PATH", "")])

    start = time.perf_counter()
    try:
        process = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=scanner["timeout"], env=env)
    except subprocess.TimeoutExpired:
        return ScannerRun(name, "error", detail="timed out",
                          seconds=time.perf_counter() - start)
    except OSError as error:
        return ScannerRun(name, "error", detail=str(error),
                          seconds=time.perf_counter() - start)
    seconds = time.perf_counter() - start

    # Note: Bandit exits with code 1 when it FINDS problems, so we do not
    # treat a non-zero exit code as a failure. We only care whether the
    # scanner gave us JSON we can read.
    output = process.stdout or ""
    try:
        data = json.loads(output[output.index("{"):])
    except ValueError:
        return ScannerRun(name, "error", seconds=seconds,
                          detail=_last_line(process.stderr) or "no results returned")

    findings = scanner["parse"](data)

    errors = data.get("errors") or []
    if errors and not findings and name == "semgrep":
        first = errors[0]
        message = first.get("message", "") if isinstance(first, dict) else str(first)
        return ScannerRun(name, "error", seconds=seconds,
                          detail=_last_line(message) or "semgrep reported an error")

    return ScannerRun(name, "ok", findings=findings, seconds=seconds)


def run_all(target, names=None):
    """Run every requested scanner and return a list of ScannerRun objects."""
    return [run_scanner(name, target) for name in (names or ALL_SCANNERS)]
