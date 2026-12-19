# Adaptive Cyber Attack and Defense Simulation System

A local-first educational cybersecurity assessment and defense-learning project.

## Main features

- Dark cyber-operations dashboard with animated matrix background.
- Private lab target discovery and controlled read-only HTTP assessment.
- Passive checks for explicitly authorized public educational websites.
- HTTP security headers, HSTS, Permissions Policy, COOP/CORP/COEP, CORS, server/framework disclosure and cookie-flag observations.
- Adaptive attacker workflow for private/local lab targets.
- Safe lab validation (OPTIONS and root response checks only; no exploit payloads).
- Defender recommendations with priority ranking.
- Regression-aware assessment comparison and defense learning.
- Defensive action tracker (Pending / In Progress / Completed).
- Rule-based decision engine.
- Optional PyTorch multi-layer perceptron trained only from actual project defense-learning records.
- Optional post-quantum cryptography demonstration using ML-KEM-768 and ML-DSA-65.
- SQLite history, JSON report and hardening-guide export.
- Website Source-Code Lab: validated ZIP upload, safe extraction, technology detection, conservative source-pattern checks and direct dependency inventory.
- Restricted Docker preview for static HTML projects with a root `index.html`; uploaded application scripts are not executed.

## Important scope and safety boundaries

This application is designed for systems you own or have explicit permission to assess.

**Private/local lab mode**
- Supports localhost, private IP and link-local targets.
- Uses the existing fixed common-port discovery and adaptive read-only assessment workflow.
- The added lab validation uses non-destructive HTTP OPTIONS and GET requests.
- It does not run brute force, credential attacks, injection payloads, destructive actions or automated exploitation.

**Public website mode**
- The target form accepts a public hostname or public IP only after the operator checks the authorization confirmation.
- Public mode performs a single GET to the supplied root URL and reviews response headers/cookie flags.
- It does not scan ports, crawl pages, probe login routes, follow redirects or run exploit automation.
- Public targets that resolve to private, loopback, link-local, reserved or mixed addresses are blocked.
- Only standard HTTP/HTTPS ports 80 and 443 are accepted in public mode.
- A website URL alone cannot reveal "all vulnerabilities." Results are observations, not proof that a site is secure or compromised.

The project intentionally does not automate real exploit payloads against arbitrary websites. For coursework, this package provides safe lab verification and passive checks. Use a dedicated intentionally vulnerable lab such as OWASP Juice Shop or DVWA only inside an isolated environment and follow its instructions.

## What "AI", "deep learning" and "quantum" mean here

- The existing decision engine is transparent rule-based decision support; it is not itself a trained AI model.
- The optional PyTorch MLP is a real trainable multi-layer neural network. It trains on the project's historical `defense_learning` labels. It requires at least 20 real records and two outcome classes; it refuses to invent sample data. With a small dataset it can overfit, so treat its output as experimental support, not a security verdict.
- The PQC demo uses standardized post-quantum algorithms ML-KEM-768 and ML-DSA-65 when the optional `pqcrypto` package is installed. Post-quantum cryptography is designed to resist quantum-capable attackers; it is **not** quantum key distribution (QKD), and it does not make the scanned website use PQC.

## Requirements

- Windows 10/11 or Linux
- Python 3.10+
- Docker Desktop is optional and needed only if you use OWASP Juice Shop.
- Base requirements: Flask and Requests.

## Windows setup

1. Extract the ZIP to a normal writable folder, for example:
   `C:\Users\YourName\Projects\AdaptiveCyberSecurityTool`
2. Open PowerShell in the extracted project folder.
3. Create a virtual environment:

   ```powershell
   py -m venv .venv
   ```

4. Install base requirements:

   ```powershell
   .venv\Scripts\python.exe -m pip install --upgrade pip
   .venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

5. Start the dashboard:

   ```powershell
   .venv\Scripts\python.exe dashboard.py
   ```

6. Open:

   `http://127.0.0.1:5001`

Or double-click `run_dashboard.bat` after installing requirements.

To attempt installation of both optional advanced modules in one go, run `install_optional_features.bat`. It reports if your Python version has no compatible package wheel; the base dashboard still works.

## Optional modules

### Deep learning (PyTorch)

Install only if you want to train the experimental MLP. PyTorch wheels depend on the Python version; if pip reports that no compatible wheel exists for your installed Python, create this optional environment with Python 3.12:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements-ml.txt
```

In the dashboard click **Train deep-learning model**. The model will not train until there are at least 20 real defense-learning records and at least two outcome classes. This is deliberate; the project does not fabricate training examples.

### Post-quantum cryptography demonstration

Install:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements-pqc.txt
```

Then click **Run real PQC demo**. The demonstration performs a local ML-KEM-768 key encapsulation/decapsulation round-trip and an ML-DSA-65 signature verification. It does not change your website's TLS settings.


## Website Source-Code Lab (new)

1. Open the dashboard and find **Website Source-Code Lab**.
2. Upload a ZIP containing the complete website project. ZIP uploads are limited to 25 MB and expanded content to 100 MB; unsafe paths and symbolic links are rejected.
3. Review detected technologies, source findings, dependency inventory and the downloadable JSON report.
4. For a static site with `index.html` at the project root, start Docker Desktop and choose **Launch isolated static preview**.
5. Open the local preview link when it appears. Choose **Stop preview** when finished.

**Runtime boundary:** this initial release only previews static HTML/CSS/JavaScript files. It does not execute uploaded Python, Node.js, PHP or other application code. Framework projects are still source-scanned and their technology is detected, but they are not launched yet. The static preview runs in a Docker container with a read-only source mount, non-root user, dropped Linux capabilities, no-new-privileges, memory/CPU/PID limits and a loopback-only published port. Its Content Security Policy disables JavaScript, forms, external connections and embedded objects during preview. When launched, its local URL is automatically selected as the dashboard assessment target; stopping the preview restores the previous target. Docker must be installed and running. The first run may need to download the `python:3.12-slim` image.

The source scanner uses conservative text patterns and can produce false positives or miss issues. Dependency inventory is not a vulnerability database lookup; no CVE-free claim is made. Findings need manual review. Do not upload real secrets or confidential third-party code without permission.

## Private lab: OWASP Juice Shop

If Docker Desktop is installed and the `juice-shop` container already exists:

```powershell
docker start juice-shop
docker ps
```

Typical target:

- Target host/IP: `127.0.0.1`
- Target URL: `http://127.0.0.1:3000`

Security proxy (if you have started `security_proxy/proxy.py`):

- Target host/IP: `127.0.0.1`
- Target URL: `http://127.0.0.1:3001`

Ensure the target application is running before starting an assessment. Port discovery checks a small fixed list of common ports. Add a port in `target/discovery.py` only when your own lab uses a different port.

## Dashboard workflow

1. Save the target host/IP and URL.
2. For a private lab, leave the public authorization box unchecked.
3. For a public educational website you own or are explicitly allowed to assess, check the authorization box. Only passive root-page checks are enabled.
4. Run the full assessment.
5. Review findings and recommended defensive actions.
6. Generate the defense plan and update each action's status.
7. Select two completed assessments of the same exact target URL and click **Compare selected assessments and learn**.
8. Review improved, unchanged, regressed, new and other-change counts.
9. Export the JSON report or hardening guide.

## Database and existing project history

The existing `security_tool.db` file is included to preserve assessment and learning history from the uploaded project. Back it up before making further changes. New tables are created automatically when the dashboard starts.

## Offline verification

From the project folder, run:

```powershell
.venv\Scripts\python.exe verify_project.py
.venv\Scripts\python.exe verify_website_lab.py
```

The Website Lab verification checks safe ZIP extraction, technology detection, source-pattern scanning, dependency inventory and rejection of a path-traversal ZIP. It does not require Docker or a live Flask server.

## Troubleshooting

- If Flask is missing, install `requirements.txt` inside the project's `.venv`.
- If the dashboard port is occupied, stop the other local process using port 5001 before restarting.
- If Juice Shop is unavailable, check Docker Desktop and `docker ps`.
- If public URL validation fails, confirm the hostname resolves only to globally routable addresses and that you have permission.
- If PyTorch or pqcrypto is missing, install its optional requirements file. Base dashboard operation does not require either package.

## Project honesty / limitations

- Header and cookie checks are limited observations; they do not constitute a full penetration test.
- Public assessment does not crawl all pages or identify every vulnerability.
- Safe lab validation is intentionally non-destructive, not an automated exploit framework.
- The MLP is experimental and can overfit.
- The PQC demonstration validates local library operations only; it does not perform quantum communication or configure the target's TLS.
- Hardening recommendations are downloadable suggestions. The tool does not silently modify the target server.
