"""Offline checks for ZIP safety and the Website Lab source scanner."""
import tempfile
import zipfile
from pathlib import Path
from website_lab.archive import safe_extract_zip
from website_lab.scanner import scan_project

with tempfile.TemporaryDirectory() as temp:
    base = Path(temp)
    good_zip = base / "good.zip"
    extracted = base / "extracted"
    with zipfile.ZipFile(good_zip, "w") as archive:
        archive.writestr("demo/index.html", "<h1>Demo</h1>")
        archive.writestr("demo/app.py", "from flask import Flask\nDEBUG = True\npassword = 'sample-password-123'\n")
        archive.writestr("demo/requirements.txt", "flask==3.0.0\n")
    count = safe_extract_zip(good_zip, extracted)
    result = scan_project(extracted / "demo")
    assert count == 3
    assert "Flask" in result["technology"]
    assert result["summary"]["total"] >= 1
    assert result["dependency_inventory"]

    bad_zip = base / "bad.zip"
    with zipfile.ZipFile(bad_zip, "w") as archive:
        archive.writestr("../escape.txt", "not allowed")
    try:
        safe_extract_zip(bad_zip, base / "bad-output")
    except ValueError:
        pass
    else:
        raise AssertionError("Path traversal archive was not rejected")

print("Website Lab archive validation: OK")
print("Website technology detection: OK")
print("Source pattern scan: OK")
print("Dependency inventory: OK")
print("ZIP path traversal rejection: OK")
