# PyVulnScan

**An Automated Tool for Finding Security Vulnerabilities in Python Code**
Paul Dimov

PyVulnScan scans Python code for common security mistakes (SQL injection,
cross-site scripting, hardcoded passwords and secrets, weak password
security), gives the code a score from 0 to 100 with a letter grade, and
produces a report that explains each problem and how to fix it.

It does this by running three free scanners (Bandit, Semgrep, and
detect-secrets), combining their results into one list, and scoring that list.

---

## 1. Setup (one time)

You need Python 3.9 or newer. Open a terminal in this folder and run:

```
pip install -r requirements.txt
```

This installs Bandit, Semgrep, detect-secrets, and Jinja2.

Notes:

- If `python` or `pip` is not recognized, try `python3` / `pip3`, or on
  Windows `py` and `py -m pip`.
- Semgrep downloads its rules the first time it runs, so that first scan
  needs an internet connection and is slower.
- If Semgrep will not install or run on your computer (this sometimes happens
  on Windows), PyVulnScan still works with the other two scanners and tells
  you Semgrep was skipped. Windows Subsystem for Linux (WSL) is the fallback
  if you need it.

## 2. How to run it

Scan a folder or a single file:

```
python pyvulnscan.py samples
python pyvulnscan.py samples/vulnerable_sql.py
python pyvulnscan.py C:\path\to\any\python\project
```

You get two things:

1. A text report in the terminal.
2. `pyvulnscan_report.html` in the current folder. Double-click it to open
   it in a web browser.

Options:

| Option | What it does |
|---|---|
| `--tools bandit` | Use only the scanners you list (comma separated). Useful for comparing. |
| `--html my_report.html` | Choose the name of the HTML report. |
| `--json results.json` | Also save the raw results as a JSON file. |

Other commands:

```
python evaluate.py           (measure how well the tool works, see section 6)
python -m unittest -v        (run the tool's own self-checks)
```

## 3. How to read the result

Code starts at 100 points and loses points for each problem:

| Severity | Points lost | Used for |
|---|---|---|
| High | 10 | SQL injection, XSS, hardcoded secrets |
| Medium | 5 | Weak password hashing |
| Low | 2 | Debug mode left on |

| Score | Grade | Meaning |
|---|---|---|
| 100 | A+ | No vulnerabilities found (best result) |
| 90-99 | A | Very secure, only minor issues |
| 75-89 | B | Mostly secure, some issues to fix |
| 60-74 | C | Several problems, needs attention |
| Below 60 | F | Serious security risks |

Example: one High and two Low problems = 100 - 10 - 2 - 2 = **86, a B**.

## 4. How it works (the four steps)

```
   your code
       |
       v
 +-----------+   +-----------+   +----------------+
 |  Bandit   |   |  Semgrep  |   | detect-secrets |     Step 1: run the scanners
 +-----------+   +-----------+   +----------------+
       \              |               /
        v             v              v
   read each scanner's results into one format         Step 2: read the results
                      |
                      v
        merge duplicates, sort into categories         Step 3: combine
                      |
                      v
        score 0-100, letter grade, report              Step 4: score and report
```

**Step 1 - Run the scanners** (`scanners.py`). PyVulnScan starts each
scanner as a separate program, points it at your code, and asks for its
results in JSON, a structured text format that programs can read easily.
The scanners only *read* the code. Nothing in the scanned code is ever run.
This is called static analysis.

**Step 2 - Read the results** (`scanners.py`). Each scanner describes its
results differently. Bandit says `line_number`, Semgrep says `start.line`,
and so on. One small "parse" function per scanner translates its results
into the same simple record, called a `Finding`: which file, which line,
what category, how severe, and the scanner's message.

Sorting a finding into a category (`rules.py`) is tried three ways, in order:

1. The scanner's rule ID, if we know it (Bandit's `B608` is SQL injection).
2. Its CWE number. CWE is a standard numbered list of weakness types; for
   example CWE-89 is SQL injection and CWE-79 is XSS.
3. Keywords in the rule's name (a Semgrep rule with `sql` in its name).

Anything that fits none of these goes into "Other Security Issue".

**Step 3 - Combine** (`combine.py`). Scanners often report the same
problem. If two findings have the same file, line, and category, they are
merged into one, and the report shows which scanners agreed ("Found by:
bandit, semgrep"). Without this step, one mistake would lose points twice.

**Step 4 - Score and report** (`scoring.py`, `report.py`). The score is
100 minus the points for each remaining finding, never below 0. The report
adds a plain-language "why it matters" and "how to fix" for each category.

### What each file is for

| File | Purpose |
|---|---|
| `pyvulnscan.py` | The main program. Runs the four steps in order. |
| `scanners.py` | Steps 1-2: runs the three scanners and reads their results. |
| `rules.py` | The rule book: points, grades, categories, explanations, fixes. |
| `combine.py` | Step 3: merges duplicates. |
| `scoring.py` | Step 4: calculates the score and grade. |
| `report.py` + `report_template.html` | Step 4: the text and HTML reports. |
| `evaluate.py` | Measures detection rate and false alarms on the example files. |
| `samples/` | Example files: 5 vulnerable, 5 safe. |
| `test_pyvulnscan.py` | Self-checks for the combining and scoring logic. |

## 5. The example files

`samples/` has one vulnerable file and one safe file for each category:

| Vulnerable file | Known vulnerabilities | Safe version |
|---|---|---|
| `vulnerable_sql.py` | 4 SQL injections | `safe_sql.py` |
| `vulnerable_xss.py` | 4 XSS | `safe_xss.py` |
| `vulnerable_secrets.py` | 4 hardcoded secrets | `safe_secrets.py` |
| `vulnerable_passwords.py` | 4 weak password hashes | `safe_passwords.py` |
| `vulnerable_settings.py` | 1 debug mode | `safe_settings.py` |

That is 17 known vulnerabilities. Each one has a comment such as
`# EXPECT: sql_injection` on the line above it. Those comments are the
answer key.

One of them (`hash_password_fast`, plain SHA-256 with no salt) is hard for
scanners to notice. It is included on purpose to show a limit of the tool.

Do not rename the folder to `tests` or `test`: Semgrep skips folders with
those names by default.

## 6. Evaluation

```
python evaluate.py
```

This scans `samples/` and reports:

- **Detection rate**: of the 17 known vulnerabilities, how many were found.
- **False alarms**: anything reported in the `safe_*.py` files.
- The same numbers for **each scanner alone** and for **all three
  combined**, which answers the main question of the project: does
  combining the scanners catch more than Bandit alone?
- A table of every known vulnerability and which scanners found it.

The numbers are also saved to `evaluation_results.json` for the final report.

## 7. Presentation guide

### A five-minute live demo

1. `python pyvulnscan.py samples/safe_sql.py`
   Shows a clean result: 100, A+.
2. Open `samples/vulnerable_sql.py` and point at one line: user input is
   added straight into the SQL text.
3. `python pyvulnscan.py samples/vulnerable_sql.py`
   Walk through one finding: where, why, how to fix, which scanners found it,
   points lost. Then show how the points add up to the score.
4. Open `pyvulnscan_report.html` in the browser.
5. `python pyvulnscan.py samples/vulnerable_xss.py --tools bandit`, then
   the same command without `--tools bandit`. Compare how many problems each
   run finds. This is the argument for combining scanners.
6. `python evaluate.py` and show the overall results table.

Run all of these once before presenting, so Semgrep has already downloaded
its rules and you know what the output looks like.

### One-sentence summary

"PyVulnScan runs three existing security scanners on Python code, merges
their results so each problem is counted once, and turns the result into a
0-100 score and a report that explains each problem in plain language."

### Questions you may be asked

**What did you build, if the scanners already existed?**
The part that makes them usable together: running all three, translating
three different result formats into one, sorting findings into categories,
removing duplicates, the scoring system, the plain-language report, and the
evaluation with a known answer key.

**What is static analysis?**
Checking code by reading it, without running it. It is safe (nothing is
executed) and fast, but it can only see patterns in the code, so it can miss
things and can raise false alarms.

**What is SQL injection?**
When user input is added directly into the text of a database query. The
user can type SQL instead of data and change what the query does. The fix is
a parameterized query: the SQL has a `?` placeholder and the value is sent
separately, so it is always treated as data.

**What is XSS (cross-site scripting)?**
When user input is put into a web page without escaping. An attacker can
insert JavaScript that runs in another user's browser. The fix is to let the
template engine escape values automatically.

**Why are hardcoded secrets a problem?**
Anyone who can read the code, or its Git history, gets the password or key.
The fix is to load secrets from environment variables when the program runs.

**Why is MD5 or SHA-1 bad for passwords?**
They are very fast, so an attacker with stolen hashes can try billions of
guesses per second. Password hashing should be slow and salted: bcrypt,
Argon2, scrypt, or PBKDF2.

**Why three scanners instead of one?**
Each is good at different things. Bandit knows risky Python calls, Semgrep
has a large public rule library that includes web framework patterns, and
detect-secrets specializes in keys and passwords. `evaluate.py` measures
whether combining them actually finds more.

**What is a false alarm (false positive)?**
The tool flags code that is actually safe. Scanners match patterns and
cannot always tell that input was already made safe. Too many false alarms
make people stop trusting a tool, which is why the evaluation counts them.

**How do you know the score can be trusted?**
The tool was tested on files where the answers are known in advance:
17 planted vulnerabilities and 5 safe files. The detection rate and false
alarm count come from that test.

**Does an A+ mean the code is secure?**
No. It means these three scanners found nothing. The tool can only find the
kinds of problems its scanners can detect. Logic errors, missing access
checks, and vulnerable dependencies are outside its reach.

**How did you choose the points?**
They are a design choice: serious problems that lead directly to data theft
cost the most. All of it is in one file (`rules.py`) so it can be adjusted.
One example of a judgment call: debug mode is rated Low here, while Bandit
itself rates it High.

**How are duplicates detected?**
Same file, same line, same category. A limit of this simple rule: if two
scanners report the same problem on different lines of a multi-line
statement, it is counted twice.

**Is the tool itself written securely?**
Two examples. The scanners are started with a list of arguments and no
shell, so a strangely named file cannot be run as a command. And the HTML
report escapes all text taken from the scanned code, so the report cannot be
attacked with XSS.

## 8. Limitations

- Python code only.
- It finds only what Bandit, Semgrep, and detect-secrets can detect.
- A clean result is not proof that code is secure.
- The first Semgrep run needs internet access to download rules.
- Duplicate detection uses exact line numbers.
