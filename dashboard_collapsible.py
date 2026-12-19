import ipaddress
import io
import json
import sqlite3
import socket
import os
import re
import secrets
import uuid
import zipfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
from flask import Flask, flash, redirect, render_template_string, request, send_file, url_for
from attacker.engine import AttackEngine
from target.discovery import TargetDiscovery
from target.http_checker import HTTPSecurityChecker
from target.passive_web import PassiveWebAssessment
from attacker.lab_validation import LabValidationSuite
from database.engine import DatabaseEngine
from defender.engine import DefenderEngine
from defender.prioritizer import DefensePrioritizer
from defender.learning import DefenseLearning
from defender.action_tracker import DefenseActionTracker
from quantum_shield.assessment import QuantumAssessment
from ai_engine.decision import AIDecisionEngine
from ai_engine.deep_learning import DefenseDeepLearning
from quantum_shield.pqc_demo import run_pqc_demo
from core.assessment_comparator import AssessmentComparator
from website_lab.archive import safe_extract_zip
from website_lab.scanner import scan_project
from website_lab.runtime import launch_static_preview, stop_container

app = Flask(__name__)
app.secret_key = os.environ.get("ACS_FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "security_tool.db"
CONFIG_PATH = ROOT / "dashboard_config.json"
WEBSITE_LAB_ROOT = ROOT / "website_lab"
WEBSITE_LAB_UPLOADS = WEBSITE_LAB_ROOT / "uploads"
WEBSITE_LAB_STATE = WEBSITE_LAB_ROOT / "state.json"
DEFAULT_TARGET_IP = "127.0.0.1"
DEFAULT_TARGET_URL = "http://127.0.0.1:3001"
db = DatabaseEngine()
db.initialize()
action_tracker = DefenseActionTracker(DB_PATH)

def validate_target(target_ip, target_url, allow_public=False):
    parsed = urlsplit((target_url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Target URL must be a complete HTTP or HTTPS URL.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials must not be embedded in the target URL.")
    host = parsed.hostname.encode("idna").decode("ascii").lower()
    supplied = (target_ip or "").strip().strip("[]").lower()
    if supplied != host:
        raise ValueError("Target host/IP must match the hostname in the Target URL.")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            addresses = {ipaddress.ip_address(row[4][0])
                         for row in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
        except OSError as exc:
            raise ValueError(f"Target host could not be resolved: {exc}") from exc
    if not addresses:
        raise ValueError("Target hostname did not resolve.")
    local_scope = all(a.is_private or a.is_loopback or a.is_link_local for a in addresses)
    public_scope = all(a.is_global for a in addresses)
    if not (local_scope or (allow_public and public_scope)):
        raise ValueError("Mixed, reserved or internal destinations are blocked. Public checks require explicit authorization.")
    if not local_scope and (
        (parsed.scheme == "http" and port != 80)
        or (parsed.scheme == "https" and port != 443)
    ):
        raise ValueError("Public passive checks are limited to HTTP port 80 and HTTPS port 443.")
    scope = "LOCAL_LAB" if local_scope else "PASSIVE_PUBLIC"
    return host, target_url.strip(), scope

def db_rows(query, params=()):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in connection.execute(query, params).fetchall()]
    finally:
        connection.close()

def load_target_config():
    if CONFIG_PATH.exists():
        try:
            config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            allow_public = bool(config.get("allow_public", False))
            ip, url, _ = validate_target(config.get("target_ip", DEFAULT_TARGET_IP),
                                         config.get("target_url", DEFAULT_TARGET_URL),
                                         allow_public)
            return ip, url, allow_public
        except (ValueError, OSError, json.JSONDecodeError):
            pass
    return DEFAULT_TARGET_IP, DEFAULT_TARGET_URL, False

def latest_assessment_id():
    rows = db_rows("SELECT assessment_id FROM assessments WHERE status='Completed' ORDER BY id DESC LIMIT 1")
    return rows[0]["assessment_id"] if rows else None

def dashboard_data():
    db.initialize()
    DefenseLearning()  # Ensure the learning table exists before reading its history.
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    try:
        cur = connection.cursor()
        cur.execute("SELECT COUNT(*) AS n FROM assessments")
        assessment_count = cur.fetchone()["n"]
        cur.execute("SELECT assessment_id,target_ip,target_url,status,started_at,completed_at FROM assessments ORDER BY id DESC LIMIT 1")
        latest = cur.fetchone()
        latest = dict(latest) if latest else None
        findings = []
        if latest:
            cur.execute("SELECT check_name,status,severity,finding,recommendation FROM security_findings WHERE assessment_id=? ORDER BY id", (latest["assessment_id"],))
            findings = [dict(row) for row in cur.fetchall()]
        cur.execute("SELECT assessment_id,target_ip,target_url,status,started_at,completed_at FROM assessments ORDER BY id DESC LIMIT 12")
        history = [dict(row) for row in cur.fetchall()]
        cur.execute("SELECT check_name,previous_status,current_status,outcome,lesson,recorded_at FROM defense_learning ORDER BY id DESC LIMIT 12")
        learning = [dict(row) for row in cur.fetchall()]
        cur.execute("SELECT name,target_type,status FROM targets ORDER BY id DESC LIMIT 10")
        targets = [dict(row) for row in cur.fetchall()]
        defense_plan = []
        ai_decisions = []
        if latest and latest["status"] == "Completed":
            priority_result = DefensePrioritizer().prioritize(latest["assessment_id"])
            if priority_result:
                defense_plan = priority_result.get("ranked_actions", [])
                action_tracker.sync(latest["assessment_id"], defense_plan)
            ai_engine = AIDecisionEngine()
            for finding in findings:
                matching = next((item for item in defense_plan
                                 if item.get("check", "").lower() == finding["check_name"].lower()), None)
                ai_decisions.append(ai_engine.analyze_result({
                    "check": finding["check_name"],
                    "finding": finding["finding"],
                    "status": finding["status"],
                    "severity": finding["severity"],
                    "priority": matching.get("priority", "Review") if matching else "Review",
                    "learning_outcome": matching.get("learning_outcome", "No history") if matching else "No history",
                    "learning_note": matching.get("learning_note", "") if matching else "",
                    "recommended_action": matching.get("action", finding["recommendation"]) if matching else finding["recommendation"]
                }))
        completed = db_rows("SELECT assessment_id,target_ip,target_url,started_at FROM assessments WHERE status='Completed' ORDER BY id DESC LIMIT 30")
        actions = action_tracker.list()
        with sqlite3.connect(DB_PATH) as extra:
            extra.execute("""CREATE TABLE IF NOT EXISTS assessment_comparisons (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                older_assessment_id TEXT NOT NULL,
                newer_assessment_id TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL)""")
        comparison_rows = db_rows("SELECT older_assessment_id,newer_assessment_id,summary_json,details_json,created_at FROM assessment_comparisons ORDER BY id DESC LIMIT 1")
        comparison = None
        if comparison_rows:
            comparison = comparison_rows[0]
            comparison["summary"] = json.loads(comparison.pop("summary_json"))
            comparison["details"] = json.loads(comparison.pop("details_json"))
        if defense_plan and latest:
            action_tracker.sync(latest["assessment_id"], defense_plan)
            actions = action_tracker.list()
        return {"assessment_count":assessment_count,"latest":latest,"findings":findings,
                "history":history,"learning":learning,"targets":targets,
                "defense_plan":defense_plan,"ai_decisions":ai_decisions,
                "completed":completed,"actions":actions,"comparison":comparison}
    finally:
        connection.close()

PAGE = r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Adaptive Cybersecurity Control Centre</title><style>
:root{--bg:#050b13;--panel:#0a1b29;--line:#16483f;--cyan:#31f5d0;--green:#55ff9a;--text:#d7f8f1;--muted:#83aaa5}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 20% 0%,#0d2931,transparent 45%),#050b13;color:var(--text);font:14px "Segoe UI",Arial,sans-serif}
#matrix{position:fixed;inset:0;width:100%;height:100%;z-index:-1;opacity:.16;pointer-events:none}
header{background:rgba(3,10,17,.92);border-bottom:1px solid var(--line);color:white;padding:22px max(20px,calc((100% - 1250px)/2));box-shadow:0 0 28px #00ffb322}
header h1{margin:0 0 7px;font-size:23px;letter-spacing:2px;color:#eafffb}header p{margin:0;color:#8db8b0}
main{max-width:1250px;margin:22px auto;padding:0 18px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px}
.panel,.metric{background:linear-gradient(145deg,rgba(10,29,43,.96),rgba(5,16,26,.96));border:1px solid var(--line);border-radius:9px;padding:18px;margin-bottom:16px;box-shadow:0 8px 30px #0005;position:relative;animation:rise .45s ease both}
.panel:before,.metric:before{content:"";position:absolute;top:0;left:0;width:42px;height:2px;background:var(--cyan);box-shadow:0 0 12px var(--cyan)}
.metric small{color:var(--muted);letter-spacing:1px;text-transform:uppercase}.metric strong{display:block;color:var(--green);font-size:25px;margin-top:7px;overflow-wrap:anywhere;text-shadow:0 0 14px #55ff9a44}
h2{font-size:16px;margin:8px 0 14px;color:var(--cyan);letter-spacing:1px;text-transform:uppercase}h2:before{content:"// ";color:var(--green)}
.collapsible summary{font-size:16px;font-weight:bold;color:var(--cyan);letter-spacing:1px;text-transform:uppercase;cursor:pointer;list-style:none;display:flex;justify-content:space-between;align-items:center;padding:5px 0}
.collapsible summary::-webkit-details-marker{display:none}
.collapsible summary::before{content:"// ";color:var(--green)}
.collapsible summary::after{content:"▼";color:var(--green);font-size:14px}
.collapsible[open] summary::after{content:"▲"}
.collapsible[open] summary{margin-bottom:15px}
label{display:block;font-weight:600;margin:10px 0 5px;color:#b5ddd5}input,select{width:100%;padding:11px;background:#06131e;border:1px solid #22594f;border-radius:6px;color:var(--text);font-size:14px}
input[type=checkbox]{width:auto;margin-right:8px}
button,.button{display:inline-block;border:1px solid #31d7b4;border-radius:6px;background:linear-gradient(90deg,#087c70,#0b9c80);color:white;padding:10px 14px;font-weight:700;cursor:pointer;text-decoration:none;margin:8px 6px 0 0;transition:.2s}
button:hover,.button:hover{transform:translateY(-2px);box-shadow:0 0 16px #31f5d055}button.secondary,.button.secondary{background:#112b3d;border-color:#28566c}button.green{background:#087443}button.warn{background:#58212c;border-color:#a34b5b}
.actions{display:flex;flex-wrap:wrap;gap:7px}.actions form{margin:0}.note{color:var(--muted);font-size:12px;line-height:1.55}
.alert{padding:12px 14px;border-radius:7px;background:#0c3035;border:1px solid #21665c;margin:12px 0;color:#7dffca}.alert.error{background:#351820;color:#ff9daa;border-color:#8a3447}
table{width:100%;border-collapse:collapse;min-width:650px}th,td{text-align:left;padding:10px;border-bottom:1px solid #16353a;vertical-align:top;color:#c8e7df}th{background:#0c202d;color:var(--cyan);font-size:11px;text-transform:uppercase;letter-spacing:.7px}.tablewrap{overflow-x:auto}.pill{padding:4px 8px;border-radius:20px;background:#10372f;color:var(--green);font-size:12px;display:inline-block}
footer{text-align:center;color:#638b85;padding:25px;font-size:11px;letter-spacing:1px}
@keyframes rise{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}@media(max-width:600px){header{padding:18px}main{padding:0 11px}.panel{padding:13px}}

details.collapsible{padding:0;overflow:hidden}
details.collapsible>summary{list-style:none;cursor:pointer;display:flex;align-items:center;justify-content:space-between;gap:14px;padding:18px;user-select:none}
details.collapsible>summary::-webkit-details-marker{display:none}
details.collapsible>summary h2{margin:8px 0}
details.collapsible>summary::after{content:"▼";color:var(--green);font-size:15px;font-weight:800;flex:0 0 auto;transition:transform .2s}
details.collapsible[open]>summary::after{content:"▲"}
details.collapsible>.section-content{padding:0 18px 18px}
@media(max-width:600px){details.collapsible>summary{padding:13px}details.collapsible>.section-content{padding:0 13px 13px}}
</style></head><body><canvas id="matrix"></canvas><header><h1>ADAPTIVE // CYBER DEFENSE COMMAND</h1><p>AUTHORIZED SECURITY OPERATIONS · LOCAL CONTROL CENTRE · BUILD 2.0</p></header><main>
{% with messages=get_flashed_messages(with_categories=true) %}{% for category,message in messages %}<div class="alert {{'error' if category=='error' else 'success'}}">{{message}}</div>{% endfor %}{% endwith %}
<div class="grid"><div class="metric"><small>Assessments recorded</small><strong>{{data.assessment_count}}</strong></div><div class="metric"><small>Latest assessment</small><strong style="font-size:18px">{{data.latest.assessment_id if data.latest else 'Not run yet'}}</strong></div><div class="metric"><small>Latest status</small><strong>{{data.latest.status if data.latest else 'Ready'}}</strong></div><div class="metric"><small>Latest findings</small><strong>{{data.findings|length}}</strong></div></div>
<div class="alert">● SYSTEM ONLINE &nbsp; | &nbsp; SAFE MODE ENABLED &nbsp; | &nbsp; DEFENSE INTELLIGENCE</div><section class="panel"><h2>1. Target configuration</h2><form method="post" action="{{url_for('save_target')}}"><div class="grid"><div><label>Target host / IP</label><input id="targetHost" name="target_ip" value="{{target_ip}}" required></div><div><label>Target URL</label><input id="targetUrl" name="target_url" value="{{target_url}}" required></div></div><label><input type="checkbox" name="allow_public" value="yes" {% if allow_public %}checked{% endif %}> I own this public website or have explicit permission for passive checks.</label><button>Save target</button></form><p class="note">Local targets use controlled lab checks. Public websites are limited to one passive root request. Internal/reserved destinations are blocked.</p></section>
<section class="panel"><h2>2. Execute security operations</h2><div class="actions">
<form method="post" action="{{url_for('discover')}}"><input type="hidden" name="target_ip" value="{{target_ip}}"><input type="hidden" name="target_url" value="{{target_url}}"><input type="hidden" name="allow_public" value="{{'yes' if allow_public else 'no'}}"><button class="secondary">Run target discovery</button></form>
<form method="post" action="{{url_for('run_assessment')}}"><input type="hidden" name="target_ip" value="{{target_ip}}"><input type="hidden" name="target_url" value="{{target_url}}"><input type="hidden" name="allow_public" value="{{'yes' if allow_public else 'no'}}"><button class="green">Start full adaptive assessment</button></form>
<form method="post" action="{{url_for('run_http_check')}}"><input type="hidden" name="target_ip" value="{{target_ip}}"><input type="hidden" name="target_url" value="{{target_url}}"><input type="hidden" name="allow_public" value="{{'yes' if allow_public else 'no'}}"><button>Run HTTP security checks</button></form>
<form method="post" action="{{url_for('run_quantum')}}"><button class="secondary">Run Quantum Shield review</button></form>
<form method="post" action="{{url_for('run_lab_validation')}}"><input type="hidden" name="target_ip" value="{{target_ip}}"><input type="hidden" name="target_url" value="{{target_url}}"><input type="hidden" name="allow_public" value="{{'yes' if allow_public else 'no'}}"><button class="secondary">Run safe lab validation</button></form>
<form method="post" action="{{url_for('run_pqc')}}"><button class="secondary">Run real PQC demo</button></form>
<form method="post" action="{{url_for('train_deep_learning')}}"><button class="secondary">Train deep-learning model</button></form></div>
<p class="note">Local lab: fixed common-port discovery and read-only assessment. Public mode: passive single-page checks only; no port scans, crawling, login probes or exploit payloads. Active lab validation is restricted to private/local targets.</p></section>
<section class="panel"><h2>3. Website Source-Code Lab</h2>
<form method="post" action="{{url_for('website_lab_upload')}}" enctype="multipart/form-data">
<label>Upload complete website project (.zip)</label><input type="file" name="website_zip" accept=".zip,application/zip" required>
<button class="green">Upload and scan source code</button></form>
<p class="note">The lab validates ZIP paths and size limits, detects common technologies, and performs conservative rule-based source checks. Uploaded scripts are not executed. Only static HTML with a root index.html can be previewed in a restricted Docker container.</p>
{% if lab_state %}
<div class="grid"><div class="metric"><small>Project</small><strong style="font-size:16px">{{lab_state.project_name}}</strong></div><div class="metric"><small>Files scanned</small><strong>{{lab_state.scan.scanned_files}}</strong></div><div class="metric"><small>Source findings</small><strong>{{lab_state.scan.summary.total}}</strong></div><div class="metric"><small>Preview</small><strong style="font-size:16px">{{'Running' if lab_state.runtime else 'Stopped'}}</strong></div></div>
<p><b>Detected technology:</b> {{lab_state.scan.technology|join(', ')}}</p>
<div class="actions">
{% if lab_state.preview_supported and not lab_state.runtime %}<form method="post" action="{{url_for('website_lab_launch')}}"><button class="secondary">Launch isolated static preview</button></form>{% endif %}
{% if lab_state.runtime %}<a class="button" href="{{lab_state.runtime.url}}" target="_blank" rel="noopener">Open local preview</a><form method="post" action="{{url_for('website_lab_stop')}}"><button class="warn">Stop preview</button></form>{% endif %}
<a class="button secondary" href="{{url_for('website_lab_report')}}">Download source scan report (JSON)</a>
<a class="button secondary" href="{{url_for('website_lab_sbom')}}">Download dependency inventory (SBOM)</a></div>
{% if lab_state.scan.dependency_inventory %}<p><b>Declared dependencies:</b></p><div class="tablewrap"><table><tr><th>Package</th><th>Declared version</th><th>Manifest</th><th>Group</th></tr>{% for dep in lab_state.scan.dependency_inventory %}<tr><td>{{dep.name}}</td><td>{{dep.declared_version}}</td><td>{{dep.manifest}}</td><td>{{dep.group}}</td></tr>{% endfor %}</table></div>{% else %}<p class="note">No supported direct dependency manifest was found.</p>{% endif %}
{% if lab_state.scan.findings %}<div class="tablewrap"><table><tr><th>Check</th><th>Severity</th><th>File</th><th>Line</th><th>Evidence</th><th>Recommendation</th></tr>{% for f in lab_state.scan.findings %}<tr><td>{{f.check}}</td><td>{{f.severity}}</td><td>{{f.file}}</td><td>{{f.line}}</td><td>{{f.evidence}}</td><td>{{f.recommendation}}</td></tr>{% endfor %}</table></div>{% else %}<p class="note">No configured source patterns were detected. This does not prove the project is vulnerability-free.</p>{% endif %}
{% if not lab_state.preview_supported %}<p class="note">This project is not eligible for the static preview. Its source was scanned, but framework applications are not launched by this initial version.</p>{% endif %}
{% for limitation in lab_state.scan.limitations %}<p class="note">• {{limitation}}</p>{% endfor %}
{% endif %}</section>
<section class="panel"><h2>4. Defensive operations</h2><div class="actions">
<form method="post" action="{{url_for('build_defense')}}"><button class="green">Generate defense plan and priorities</button></form>
<form method="post" action="{{url_for('learn')}}"><button class="secondary">Compare assessments and learn</button></form>
<form method="post" action="{{url_for('download_hardening')}}"><button class="warn">Generate hardening configuration</button></form>
<a class="button secondary" href="{{url_for('download_report')}}">Download assessment report (JSON)</a></div>
<p class="note">The hardening file contains suggested response headers. It does not silently change your Ubuntu server. Review and apply it manually, then run a new assessment to verify.</p></section>
<details class="panel collapsible"><summary><h2>Assessment comparison and learning</h2></summary><div class="section-content">
<form method="post" action="{{url_for('compare_learn')}}"><div class="grid">
<div><label>Older completed assessment</label><select name="older_id" required>{% for a in data.completed %}<option value="{{a.assessment_id}}">{{a.assessment_id}} — {{a.target_url}}</option>{% endfor %}</select></div>
<div><label>Newer completed assessment</label><select name="newer_id" required>{% for a in data.completed %}<option value="{{a.assessment_id}}">{{a.assessment_id}} — {{a.target_url}}</option>{% endfor %}</select></div></div>
<button>Compare selected assessments and learn</button></form>
{% if data.comparison %}<p class="note">Latest comparison: {{data.comparison.older_assessment_id}} → {{data.comparison.newer_assessment_id}}</p>
<div class="grid">{% for k,v in data.comparison.summary.items() %}<div class="metric"><small>{{k.replace('_',' ')}}</small><strong>{{v}}</strong></div>{% endfor %}</div>
<div class="tablewrap"><table><tr><th>Check</th><th>Before</th><th>After</th><th>Outcome</th><th>Explanation</th></tr>{% for d in data.comparison.details %}<tr><td>{{d.check}}</td><td>{{d.before or '—'}}</td><td>{{d.after or '—'}}</td><td>{{d.classification|upper}}</td><td>{{d.explanation}}</td></tr>{% endfor %}</table></div>{% endif %}
<p class="note">Comparison requires two completed assessments of the exact same target URL. Regressions are counted separately.</p></div></details>
<details class="panel collapsible"><summary><h2>Latest security findings</h2></summary><div class="section-content">{% if data.findings %}<div class="tablewrap"><table><tr><th>Check</th><th>Status</th><th>Severity</th><th>Finding</th><th>Recommendation</th></tr>{% for f in data.findings %}<tr><td>{{f.check_name}}</td><td><span class="pill">{{f.status}}</span></td><td>{{f.severity}}</td><td>{{f.finding}}</td><td>{{f.recommendation}}</td></tr>{% endfor %}</table></div>{% else %}<p class="note">No findings yet. Run an assessment.</p>{% endif %}</div></details>
<details class="panel collapsible"><summary><h2>Recommended defensive actions</h2></summary><div class="section-content">{% if data.defense_plan %}<div class="tablewrap"><table><tr><th>Check</th><th>Current status</th><th>Priority</th><th>Action to perform</th><th>Reason</th></tr>{% for item in data.defense_plan %}<tr><td>{{item.check}}</td><td>{{item.current_status}}</td><td>{{item.priority}}</td><td>{{item.action}}</td><td>{{item.reason}}</td></tr>{% endfor %}</table></div>{% else %}<p class="note">No pending recommendations for the latest assessment.</p>{% endif %}<p class="note">Use the hardening configuration action above to export suggested header settings. Apply changes only on the lab server, then run a new assessment to verify them.</p></div></details>
<details class="panel collapsible"><summary><h2>Defensive action tracker</h2></summary><div class="section-content">{% if data.actions %}<div class="tablewrap"><table><tr><th>Assessment</th><th>Check</th><th>Priority</th><th>Action</th><th>Status</th><th>Update</th></tr>{% for a in data.actions %}<tr><td>{{a.assessment_id}}</td><td>{{a.check_name}}</td><td>{{a.priority}}</td><td>{{a.action}}</td><td>{{a.status}}</td><td><form method="post" action="{{url_for('update_action')}}"><input type="hidden" name="item_id" value="{{a.id}}"><select name="status"><option {% if a.status=='Pending' %}selected{% endif %}>Pending</option><option {% if a.status=='In Progress' %}selected{% endif %}>In Progress</option><option {% if a.status=='Completed' %}selected{% endif %}>Completed</option></select><button class="secondary">Save</button></form></td></tr>{% endfor %}</table></div>{% else %}<p class="note">Generate a defense plan to populate the action tracker.</p>{% endif %}</div></details>
<details class="panel collapsible"><summary><h2>Rule-based AI decisions</h2></summary><div class="section-content">{% if data.ai_decisions %}<div class="tablewrap"><table><tr><th>Check</th><th>Decision</th><th>Reason</th><th>Recommended action</th></tr>{% for item in data.ai_decisions %}<tr><td>{{item.check}}</td><td>{{item.decision}}</td><td>{{item.reason}}</td><td>{{item.recommended_action}}</td></tr>{% endfor %}</table></div>{% else %}<p class="note">AI decisions will appear after a completed assessment.</p>{% endif %}<p class="note">These decisions are generated by transparent rule-based logic, not a trained ML model.</p></div></details>
<details class="panel collapsible"><summary><h2>Assessment history</h2></summary><div class="section-content">{% if data.history %}<div class="tablewrap"><table><tr><th>Assessment ID</th><th>Target</th><th>URL</th><th>Status</th><th>Started</th><th>Completed</th></tr>{% for a in data.history %}<tr><td>{{a.assessment_id}}</td><td>{{a.target_ip}}</td><td>{{a.target_url}}</td><td>{{a.status}}</td><td>{{a.started_at}}</td><td>{{a.completed_at or '—'}}</td></tr>{% endfor %}</table></div>{% else %}<p class="note">No assessment history yet.</p>{% endif %}</div></details>
<details class="panel collapsible"><summary><h2>Defense learning records</h2></summary><div class="section-content">{% if data.learning %}<div class="tablewrap"><table><tr><th>Check</th><th>Previous</th><th>Current</th><th>Outcome</th><th>Lesson</th><th>Recorded</th></tr>{% for x in data.learning %}<tr><td>{{x.check_name}}</td><td>{{x.previous_status}}</td><td>{{x.current_status}}</td><td>{{x.outcome}}</td><td>{{x.lesson}}</td><td>{{x.recorded_at}}</td></tr>{% endfor %}</table></div>{% else %}<p class="note">Learning history appears after two completed assessments of the same target.</p>{% endif %}</div></details>
</main><footer>ADAPTIVE CYBER ATTACK & DEFENSE SIMULATION SYSTEM · EDUCATIONAL / AUTHORIZED USE ONLY</footer>
<script>
(()=>{const c=document.getElementById('matrix'),x=c.getContext('2d');let w,h,d;function size(){w=c.width=innerWidth;h=c.height=innerHeight;d=Array(Math.floor(w/18)).fill(1)}size();addEventListener('resize',size);const chars='01アイウエオ<>[]{}#$%';function draw(){x.fillStyle='rgba(3,9,15,.10)';x.fillRect(0,0,w,h);x.fillStyle='#28d8a8';x.font='13px monospace';d.forEach((v,i)=>{x.fillText(chars[Math.floor(Math.random()*chars.length)],i*18,v*18);if(v*18>h&&Math.random()>.978)d[i]=0;d[i]++})}setInterval(draw,65)})();
(()=>{const u=document.getElementById('targetUrl'),h=document.getElementById('targetHost');if(!u||!h)return;const sync=()=>{try{h.value=new URL(u.value).hostname.replace(/^\\[|\\]$/g,'')}catch(e){}};u.addEventListener('change',sync);u.addEventListener('blur',sync)})();
</script></body></html>'''

def load_website_lab_state():
    if not WEBSITE_LAB_STATE.exists():
        return None
    try:
        return json.loads(WEBSITE_LAB_STATE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def save_website_lab_state(state):
    WEBSITE_LAB_ROOT.mkdir(parents=True, exist_ok=True)
    WEBSITE_LAB_STATE.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")


def find_project_root(extracted: Path) -> Path:
    current = extracted
    # ZIPs often contain one enclosing project folder. Descend only when unambiguous.
    while True:
        entries = list(current.iterdir())
        dirs = [x for x in entries if x.is_dir()]
        files = [x for x in entries if x.is_file()]
        if len(dirs) == 1 and not files:
            current = dirs[0]
        else:
            return current


def choose_preview_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def get_target_form():
    allow_public = request.form.get("allow_public") == "yes"
    host, url, _ = validate_target(
        request.form.get("target_ip", DEFAULT_TARGET_IP).strip(),
        request.form.get("target_url", DEFAULT_TARGET_URL).strip(),
        allow_public
    )
    return host, url

@app.get("/")
def home():
    try:
        saved_ip, saved_url, allow_public = load_target_config()
        return render_template_string(
            PAGE, data=dashboard_data(), lab_state=load_website_lab_state(),
            target_ip=request.args.get("target_ip", saved_ip),
            target_url=request.args.get("target_url", saved_url),
            allow_public=allow_public
        )
    except Exception as exc:
        return f"Dashboard could not load database data: {exc}", 500

@app.post("/target/save")
def save_target():
    try:
        ip, url = get_target_form()
        allow_public = request.form.get("allow_public") == "yes"
        db.add_target(ip, "Authorized target", "Configured")
        CONFIG_PATH.write_text(json.dumps({
            "target_ip": ip, "target_url": url, "allow_public": allow_public
        }, indent=2), encoding="utf-8")
        flash(f"Target saved: {url}", "success")
        return redirect(url_for("home", target_ip=ip, target_url=url))
    except Exception as exc:
        flash(str(exc), "error")
        return redirect(url_for("home"))

def create_passive_assessment(host, url):
    result = PassiveWebAssessment().assess(url)
    assessment_id = db.create_assessment(host, url)
    try:
        for finding in result["findings"]:
            db.add_security_finding(
                target_ip=host, check_name=finding["check"],
                finding=finding["finding"], severity=finding["severity"],
                status=finding["status"], recommendation=finding["recommendation"],
                assessment_id=assessment_id
            )
        db.complete_assessment(assessment_id, "Completed")
    except Exception:
        db.complete_assessment(assessment_id, "Failed")
        raise
    return assessment_id, result["findings"]

def run_local_assessment(host, url):
    discovery = TargetDiscovery()
    services = discovery.scan_target(host)
    if discovery.status != "Completed":
        raise RuntimeError("Local discovery failed. Check the lab target.")
    if not services:
        raise RuntimeError("No supported local web service was found. Check the target port and discovery configuration.")
    attacker = AttackEngine()
    attacker.run_adaptive_assessment(url)
    checker = HTTPSecurityChecker()
    findings = checker.check_security(url)
    if checker.status != "Completed" or not checker.assessment_id:
        raise RuntimeError("HTTP security assessment failed; see the PyCharm terminal.")
    if attacker.results:
        db.save_attacker_results(attacker.results, host, checker.assessment_id)
    return checker.assessment_id, findings

def finish_defense_work(assessment_id, host, url):
    defense = DefenderEngine().create_defense_plan(assessment_id)
    priority = DefensePrioritizer().prioritize(assessment_id)
    if defense:
        action_tracker.sync(assessment_id, defense.get("defense_plan", []))
    previous = db_rows("""SELECT assessment_id FROM assessments
        WHERE target_ip=? AND target_url=? AND status='Completed'
        AND assessment_id<>? ORDER BY id DESC LIMIT 1""", (host, url, assessment_id))
    learning_message = "Baseline recorded; run a second assessment to compare."
    if previous:
        result = DefenseLearning().learn_from_assessments(previous[0]["assessment_id"], assessment_id)
        learning_message = "Automatic learning comparison completed." if result is not None else "No new learning records were created."
    return defense, priority, learning_message

@app.post("/actions/discover")
def discover():
    try:
        host, url = get_target_form()
        _, _, scope = validate_target(host, url, request.form.get("allow_public") == "yes")
        if scope != "LOCAL_LAB":
            raise ValueError("Port discovery is disabled for public targets.")
        services = TargetDiscovery().scan_target(host)
        flash(f"Local discovery completed. Verified services: {services or 'none found'}.", "success")
    except Exception as exc:
        flash(f"Discovery failed: {exc}", "error")
    return redirect(url_for("home"))

@app.post("/actions/assess")
def run_assessment():
    try:
        host, url = get_target_form()
        allow_public = request.form.get("allow_public") == "yes"
        # Validate again immediately before the operation.
        _, _, scope = validate_target(host, url, allow_public)
        if scope == "PASSIVE_PUBLIC":
            assessment_id, findings = create_passive_assessment(host, url)
            mode = "Public passive mode: one GET request only; no crawling, port scanning, login probes or exploit payloads."
        else:
            assessment_id, findings = run_local_assessment(host, url)
            mode = "Local lab mode: controlled discovery and non-destructive assessment."
        defense, priority, learning_message = finish_defense_work(assessment_id, host, url)
        flash(f"Assessment completed: {assessment_id}. {len(findings)} observations. {(defense or {}).get('recommended_actions',0)} recommendations; {(priority or {}).get('total_actions',0)} prioritized actions. {mode} {learning_message}", "success")
    except Exception as exc:
        flash(f"Assessment failed: {exc}", "error")
    return redirect(url_for("home"))

@app.post("/actions/http-check")
def run_http_check():
    try:
        host, url = get_target_form()
        allow_public = request.form.get("allow_public") == "yes"
        _, _, scope = validate_target(host, url, allow_public)
        if scope == "PASSIVE_PUBLIC":
            assessment_id, findings = create_passive_assessment(host, url)
        else:
            checker = HTTPSecurityChecker()
            findings = checker.check_security(url)
            assessment_id = checker.assessment_id
            if checker.status != "Completed":
                raise RuntimeError("HTTP check failed.")
        flash(f"HTTP assessment completed: {assessment_id}. {len(findings)} observations.", "success")
    except Exception as exc:
        flash(f"HTTP check failed: {exc}", "error")
    return redirect(url_for("home"))

@app.post("/actions/lab-validation")
def run_lab_validation():
    try:
        host, url = get_target_form()
        _, _, scope = validate_target(host, url, request.form.get("allow_public") == "yes")
        if scope != "LOCAL_LAB":
            raise ValueError("Active lab validation is restricted to private/local targets.")
        result = LabValidationSuite().run(url)
        flash(f"Safe lab validation completed: {len(result['results'])} read-only checks. No exploit payloads were used.", "success")
    except Exception as exc:
        flash(f"Lab validation blocked/failed: {exc}", "error")
    return redirect(url_for("home"))

@app.post("/actions/compare-learn")
def compare_learn():
    try:
        older_id = request.form.get("older_id", "").strip()
        newer_id = request.form.get("newer_id", "").strip()
        comparison = AssessmentComparator().compare(older_id, newer_id)
        if comparison is None:
            raise ValueError("Comparison failed. Choose two completed assessments of the exact same target URL.")
        with sqlite3.connect(DB_PATH) as con:
            con.execute("""CREATE TABLE IF NOT EXISTS assessment_comparisons (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                older_assessment_id TEXT NOT NULL,
                newer_assessment_id TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL)""")
            con.execute("""INSERT INTO assessment_comparisons
                (older_assessment_id,newer_assessment_id,summary_json,details_json,created_at)
                VALUES (?,?,?,?,?)""", (
                older_id, newer_id, json.dumps(comparison["summary"]),
                json.dumps(comparison["details"]), datetime.now().isoformat(timespec="seconds")
            ))
        saved = DefenseLearning().learn_from_assessments(older_id, newer_id)
        flash(f"Comparison complete. Regressions: {comparison['summary']['regressed']}. New learning records: {len(saved or [])}.", "success")
    except Exception as exc:
        flash(f"Comparison/learning failed: {exc}", "error")
    return redirect(url_for("home"))

@app.post("/actions/defense")
def build_defense():
    try:
        assessment_id = latest_assessment_id()
        if not assessment_id:
            raise RuntimeError("Run an assessment first.")
        result = DefenderEngine().create_defense_plan(assessment_id)
        if result:
            action_tracker.sync(assessment_id, result.get("defense_plan", []))
        priority = DefensePrioritizer().prioritize(assessment_id)
        flash(f"Defense plan generated: {(result or {}).get('recommended_actions',0)} recommendations and {(priority or {}).get('total_actions',0)} prioritized actions.", "success")
    except Exception as exc:
        flash(f"Defense planning failed: {exc}", "error")
    return redirect(url_for("home"))

@app.post("/actions/action-status")
def update_action():
    try:
        updated = action_tracker.set_status(request.form.get("item_id"), request.form.get("status"))
        flash("Defensive action updated." if updated else "Action not found.", "success" if updated else "error")
    except Exception as exc:
        flash(str(exc), "error")
    return redirect(url_for("home"))

@app.post("/actions/train-deep-learning")
def train_deep_learning():
    try:
        model = DefenseDeepLearning(DB_PATH)
        result = model.train()
        prediction = model.predict_latest() if result["status"] == "TRAINED" else None
        extra = (f" Latest-record prediction: {prediction.get('predicted_outcome')} "
                 f"(confidence {prediction.get('confidence')})." if prediction and prediction.get("status") == "PREDICTED" else "")
        flash(f"Deep-learning status: {result['status']}. {result['message']}{extra}", "success" if result["status"] == "TRAINED" else "error")
    except Exception as exc:
        flash(f"Deep-learning training failed: {exc}", "error")
    return redirect(url_for("home"))

@app.post("/actions/learn")
def learn():
    try:
        latest = db_rows("""SELECT assessment_id,target_ip,target_url FROM assessments
                            WHERE status='Completed' ORDER BY id DESC LIMIT 1""")
        if not latest:
            raise ValueError("No completed assessment is available.")
        current = latest[0]
        previous = db_rows("""SELECT assessment_id FROM assessments
                              WHERE target_ip=? AND target_url=? AND status='Completed'
                              AND assessment_id<>? ORDER BY id DESC LIMIT 1""",
                           (current["target_ip"], current["target_url"], current["assessment_id"]))
        if not previous:
            raise ValueError("A second completed assessment of the same URL is required.")
        saved = DefenseLearning().learn_from_assessments(previous[0]["assessment_id"], current["assessment_id"])
        flash(f"Defense learning completed. New records: {len(saved or [])}.", "success")
    except Exception as exc:
        flash(f"Learning failed: {exc}", "error")
    return redirect(url_for("home"))

@app.post("/actions/quantum")
def run_quantum():
    try:
        result = QuantumAssessment().assess("Modern")
        flash(f"Quantum Shield review completed: {result['status']}. This is a readiness review, not quantum key distribution.", "success")
    except Exception as exc:
        flash(f"Quantum Shield failed: {exc}", "error")
    return redirect(url_for("home"))

@app.post("/actions/pqc")
def run_pqc():
    try:
        result = run_pqc_demo()
        flash(f"PQC demo: {result['status']}. {result['message']}", "success" if result["status"] == "PASSED" else "error")
    except Exception as exc:
        flash(f"PQC demo failed: {exc}", "error")
    return redirect(url_for("home"))

@app.post("/actions/hardening")
def download_hardening():
    latest = latest_assessment_id()
    if not latest:
        flash("Run an assessment before generating hardening recommendations.", "error")
        return redirect(url_for("home"))
    rows = db_rows("SELECT check_name,status,recommendation FROM security_findings WHERE assessment_id=? ORDER BY id", (latest,))
    lines = ["# Suggested HTTP response headers - review before applying", "# Generated by Adaptive Cybersecurity Control Centre", "", "Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Referrer-Policy: strict-origin-when-cross-origin", "", "# Current assessment observations:"]
    lines += [f"# {r['check_name']}: {r['status']} - {r['recommendation']}" for r in rows]
    lines += ["", "# Flask example inside an after_request handler:", "# response.headers['Content-Security-Policy'] = \"default-src 'self'\"", "# response.headers['X-Content-Type-Options'] = 'nosniff'", "# response.headers['X-Frame-Options'] = 'SAMEORIGIN'", "# response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'", "# Configure HTTPS separately; headers do not replace TLS."]
    return send_file(io.BytesIO("\n".join(lines).encode()), mimetype="text/plain", as_attachment=True, download_name=f"defense_recommendations_{latest}.txt")

@app.get("/reports/latest.json")
def download_report():
    latest = latest_assessment_id()
    if not latest:
        flash("No completed assessment report is available.", "error")
        return redirect(url_for("home"))
    report = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "project": "Adaptive Cyber Attack and Defense Simulation System",
        "assessment": db_rows("SELECT * FROM assessments WHERE assessment_id=?", (latest,)),
        "security_findings": db_rows("SELECT * FROM security_findings WHERE assessment_id=? ORDER BY id", (latest,)),
        "attacker_results": db_rows("SELECT * FROM test_results WHERE assessment_id=? ORDER BY id", (latest,)),
        "limitations": ["Rule-based AI remains separate from the optional experimental PyTorch MLP.", "Deep-learning model requires at least 20 real defense-learning records and may overfit.", "Public targets receive passive one-request checks only; active lab validation is local/private only.", "PQC demo uses standardized post-quantum algorithms when the optional pqcrypto package is installed; this is not quantum key distribution."]
    }
    return send_file(io.BytesIO(json.dumps(report, indent=2, ensure_ascii=False, default=str).encode()), mimetype="application/json", as_attachment=True, download_name=f"assessment_{latest}.json")

@app.post("/website-lab/upload")
def website_lab_upload():
    uploaded = request.files.get("website_zip")
    if not uploaded or not uploaded.filename:
        flash("Choose a website ZIP file first.", "error")
        return redirect(url_for("home"))
    if not uploaded.filename.lower().endswith(".zip"):
        flash("Only ZIP uploads are supported.", "error")
        return redirect(url_for("home"))
    old_state = load_website_lab_state()
    if old_state and old_state.get("runtime"):
        try:
            stop_container(old_state["runtime"]["container_name"])
            previous = old_state.get("previous_target")
            if previous:
                CONFIG_PATH.write_text(json.dumps(previous, indent=2), encoding="utf-8")
        except Exception as exc:
            flash(f"Stop the existing Website Lab preview before uploading another project: {exc}", "error")
            return redirect(url_for("home"))
    lab_id = uuid.uuid4().hex
    lab_dir = WEBSITE_LAB_UPLOADS / lab_id
    extracted = lab_dir / "extracted"
    archive = lab_dir / "upload.zip"
    try:
        lab_dir.mkdir(parents=True, exist_ok=False)
        uploaded.save(archive)
        extracted_count = safe_extract_zip(archive, extracted)
        archive.unlink(missing_ok=True)
        if extracted_count == 0:
            raise ValueError("The ZIP archive does not contain any files.")
        project_root = find_project_root(extracted)
        scan = scan_project(project_root)
        preview_supported = (project_root / "index.html").is_file()
        state = {
            "lab_id": lab_id,
            "project_name": Path(uploaded.filename).name[:120],
            "project_root": str(project_root.resolve()),
            "scan": scan,
            "preview_supported": preview_supported,
            "runtime": None,
            "uploaded_at": datetime.now().isoformat(timespec="seconds"),
        }
        save_website_lab_state(state)
        flash(f"Website ZIP inspected successfully. Scanned {scan['scanned_files']} text files and found {scan['summary']['total']} potential issue(s).", "success")
    except (ValueError, zipfile.BadZipFile, OSError) as exc:
        import shutil
        shutil.rmtree(lab_dir, ignore_errors=True)
        flash(f"Website upload rejected: {exc}", "error")
    except Exception as exc:
        import shutil
        shutil.rmtree(lab_dir, ignore_errors=True)
        flash(f"Website source scan failed: {exc}", "error")
    return redirect(url_for("home"))


@app.post("/website-lab/launch")
def website_lab_launch():
    state = load_website_lab_state()
    if not state:
        flash("Upload a website ZIP before launching the lab.", "error")
        return redirect(url_for("home"))
    if state.get("runtime"):
        flash("A Website Lab preview is already recorded as running.", "error")
        return redirect(url_for("home"))
    try:
        runtime = launch_static_preview(Path(state["project_root"]), choose_preview_port())
        previous_ip, previous_url, previous_allow_public = load_target_config()
        state["previous_target"] = {"target_ip": previous_ip, "target_url": previous_url, "allow_public": previous_allow_public}
        state["runtime"] = runtime
        CONFIG_PATH.write_text(json.dumps({"target_ip": "127.0.0.1", "target_url": runtime["url"], "allow_public": False}, indent=2), encoding="utf-8")
        db.add_target("127.0.0.1", "Website Lab preview", "Configured")
        save_website_lab_state(state)
        flash(f"Restricted static preview started at {runtime['url']} and selected as the assessment target. Uploaded application scripts were not executed.", "success")
    except Exception as exc:
        flash(str(exc), "error")
    return redirect(url_for("home"))


@app.post("/website-lab/stop")
def website_lab_stop():
    state = load_website_lab_state()
    if not state or not state.get("runtime"):
        flash("No Website Lab preview is recorded as running.", "error")
        return redirect(url_for("home"))
    try:
        stop_container(state["runtime"]["container_name"])
        state["runtime"] = None
        previous = state.pop("previous_target", None)
        if previous:
            CONFIG_PATH.write_text(json.dumps(previous, indent=2), encoding="utf-8")
        save_website_lab_state(state)
        flash("Website Lab preview stopped and its container removed. The previous assessment target was restored.", "success")
    except Exception as exc:
        flash(str(exc), "error")
    return redirect(url_for("home"))


@app.get("/website-lab/report.json")
def website_lab_report():
    state = load_website_lab_state()
    if not state:
        flash("No Website Lab scan report is available.", "error")
        return redirect(url_for("home"))
    report = {
        "project": state.get("project_name"),
        "uploaded_at": state.get("uploaded_at"),
        "technology": state["scan"].get("technology", []),
        "source_scan": state["scan"],
        "preview_supported": state.get("preview_supported", False),
        "runtime": state.get("runtime"),
    }
    return send_file(io.BytesIO(json.dumps(report, indent=2, ensure_ascii=False).encode()), mimetype="application/json", as_attachment=True, download_name="website_lab_source_report.json")


@app.get("/website-lab/sbom.json")
def website_lab_sbom():
    from urllib.parse import quote
    state = load_website_lab_state()
    if not state:
        flash("Upload a website project before generating its dependency inventory.", "error")
        return redirect(url_for("home"))
    components = []
    for item in state["scan"].get("dependency_inventory", []):
        ecosystem = "npm" if item["manifest"] == "package.json" else "pypi"
        version = item.get("declared_version", "unspecified")
        exact_version = None
        if item["manifest"] == "package.json" and re.fullmatch(r"\d+(?:\.\d+){0,3}(?:[-+][A-Za-z0-9.-]+)?", version):
            exact_version = version
        elif item["manifest"] == "requirements.txt":
            exact_match = re.fullmatch(r"==\s*(\d+(?:\.\d+){0,3}(?:[A-Za-z0-9.+-]+)?)", version)
            if exact_match:
                exact_version = exact_match.group(1)
        component = {
            "type": "library",
            "name": item["name"],
            "bom-ref": f"{ecosystem}:{item['name']}:{version}",
            "properties": [{"name": "acs:declared-version", "value": version}, {"name": "acs:manifest", "value": item["manifest"]}],
            "purl": f"pkg:{ecosystem}/{quote(item['name'], safe='._-')}" + (f"@{quote(exact_version, safe='._-+')}" if exact_version else ""),
        }
        if exact_version:
            component["version"] = exact_version
        components.append(component)
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"timestamp": datetime.now().astimezone().isoformat(timespec="seconds"), "component": {"type": "application", "name": state.get("project_name", "Uploaded website")}},
        "components": components,
        "properties": [{"name": "acs:note", "value": "Inventory of declared direct dependencies only; this file does not indicate whether components are vulnerable."}],
    }
    return send_file(io.BytesIO(json.dumps(bom, indent=2, ensure_ascii=False).encode()), mimetype="application/vnd.cyclonedx+json", as_attachment=True, download_name="website_lab_sbom.cdx.json")


@app.errorhandler(413)
def upload_too_large(_error):
    flash("Upload is too large. Maximum ZIP size is 25 MB.", "error")
    return redirect(url_for("home"))


@app.get("/health")
def health():
    return {"status":"ok","database":DB_PATH.name}

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)