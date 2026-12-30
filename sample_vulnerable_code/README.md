# Sample Vulnerable Code

> **Warning:** `vulnerable_app/` is intentionally insecure and exists **only** for local scanner testing.
> All credentials are fake. Never deploy or execute this code.

| # | Vulnerability | File | Expected scanner(s) |
|---|---------------|------|---------------------|
| 1 | Hardcoded credentials (fake) | `vulnerable_app/app.py`, `config.js` | Gitleaks, Bandit (B105) |
| 2 | SQL injection | `vulnerable_app/app.py` | Semgrep, Bandit (B608) |
| 3 | Command injection / `shell=True` | `vulnerable_app/app.py`, `config.js` | Semgrep, Bandit (B602) |
| 4 | Weak hashing (MD5) | `vulnerable_app/app.py` | Semgrep, Bandit (B324) |
| 5 | Unsafe deserialization (pickle) | `vulnerable_app/app.py` | Semgrep, Bandit (B301) |
| 6 | Path traversal | `vulnerable_app/app.py` | Semgrep |
| 7 | Cross-site scripting | `vulnerable_app/app.py`, `config.js` | Semgrep |
| 8 | Vulnerable dependencies | `vulnerable_app/requirements.txt` | pip-audit |
| 9 | eval/exec, insecure random, mktemp, verify=False, yaml.load | `app.py`, `utils.py` | Bandit, Semgrep |

`secure_app/` contains the remediated equivalents.

Create a ZIP for upload testing:

```bash
cd sample_vulnerable_code && zip -r vulnerable_app.zip vulnerable_app
```
