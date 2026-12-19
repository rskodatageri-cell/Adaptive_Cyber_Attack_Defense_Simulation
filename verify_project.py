"""Basic offline project integrity check."""
import ast
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent
errors = []

for source in ROOT.rglob("*.py"):
    if any(part in {".venv", "__pycache__", ".idea"} for part in source.parts):
        continue
    try:
        ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    except (SyntaxError, UnicodeDecodeError) as exc:
        errors.append(f"{source.relative_to(ROOT)}: {exc}")

database = ROOT / "security_tool.db"
if database.exists():
    connection = sqlite3.connect(database)
    tables = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    )}
    required = {"targets", "test_results", "discovered_services",
                "assessments", "security_findings", "defense_learning"}
    missing = required - tables
    if missing:
        errors.append("Database missing tables: " + ", ".join(sorted(missing)))
    connection.close()
else:
    errors.append("Project-root security_tool.db is missing.")

if errors:
    print("PROJECT CHECK FAILED")
    for error in errors:
        print("-", error)
    raise SystemExit(1)

print("Python syntax: OK")
print("Project-root database: found")
print("Required database tables: OK")
required_files = [
    "target/passive_web.py", "attacker/lab_validation.py",
    "defender/action_tracker.py", "ai_engine/deep_learning.py",
    "quantum_shield/pqc_demo.py", "requirements-ml.txt",
    "requirements-pqc.txt", "START_HERE.txt", "install_optional_features.bat",
    "dashboard.py", "website_lab/archive.py", "website_lab/scanner.py",
    "website_lab/runtime.py", "verify_website_lab.py"
]
missing_files = [name for name in required_files if not (ROOT / name).exists()]
if missing_files:
    print("Missing feature files:", ", ".join(missing_files))
    raise SystemExit(1)

print("Optional feature modules: found")
print("This offline check does not replace a live Flask/browser/network test.")
