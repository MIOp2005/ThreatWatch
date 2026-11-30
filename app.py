from flask import Flask, jsonify, render_template, request
from pathlib import Path
from database import init_db, add_event, list_events, update_status, dashboard_stats, delete_demo_events
from log_parser import parse_line
from detector import analyze_lines

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
init_db()

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline';"
    return response

@app.get("/")
def index():
    return render_template("index.html")

@app.get("/api/dashboard")
def dashboard():
    source = request.args.get("source")
    if source not in {"Demo", "Uploaded"}:
        source = None
    return jsonify({"stats": dashboard_stats(source), "events": list_events(source=source)})

@app.post("/api/upload")
def upload_logs():
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Choose a log file first."}), 400
    if Path(uploaded.filename).suffix.lower() not in {".txt", ".log"}:
        return jsonify({"error": "Only .txt and .log files are supported."}), 400
    try:
        content = uploaded.read().decode("utf-8", errors="replace")
    except Exception:
        return jsonify({"error": "Could not read the uploaded file."}), 400
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    parsed = [parse_line(line) for line in lines[:5000]]
    detected = analyze_lines(parsed)
    for event in detected:
        add_event(event, source="Uploaded")
    return jsonify({"message": f"Processed {len(lines[:5000])} lines; detected {len(detected)} real log events.", "detected": len(detected)})

@app.post("/api/events/<int:event_id>")
def change_event_status(event_id):
    payload = request.get_json(silent=True) or {}
    status = payload.get("status")
    if status not in {"Open", "Investigating", "Resolved"}:
        return jsonify({"error": "Invalid incident status."}), 400
    if not update_status(event_id, status):
        return jsonify({"error": "Event not found."}), 404
    return jsonify({"success": True})

@app.post("/api/events/switch-to-real")
def switch_to_real_events():
    removed = delete_demo_events()
    return jsonify({
        "success": True,
        "removed": removed,
        "message": f"Removed {removed} demo events. Showing events from uploaded log files only."
    })

@app.post("/api/demo")
def demo_events():
    sample = [
        "Nov 30 10:00:01 server sshd: Failed password for user=admin from 185.22.10.8",
        "Nov 30 10:00:02 server sshd: Failed password for user=admin from 185.22.10.8",
        "Nov 30 10:00:03 server sshd: Failed password for user=admin from 185.22.10.8",
        "Nov 30 10:00:04 server sshd: Failed password for user=admin from 185.22.10.8",
        "Nov 30 10:00:05 server sshd: Failed password for user=admin from 185.22.10.8",
        '192.0.2.44 - - [30/Nov/2026:10:10:10 +0000] "GET /search?q=1%27%20UNION%20SELECT%20password HTTP/1.1" 200',
        '198.51.100.23 - - [30/Nov/2026:10:11:10 +0000] "GET /../../etc/passwd HTTP/1.1" 404',
        "Nov 30 10:15:00 server sshd: Accepted password for user=analyst from 203.0.113.5",
        '203.0.113.9 - - [30/Nov/2026:10:18:10 +0000] "GET / HTTP/1.1" 200 sqlmap'
    ]
    detected = analyze_lines([parse_line(line) for line in sample])
    for event in detected:
        add_event(event, source="Demo")
    return jsonify({"message": f"Added {len(detected)} demonstration events."})

@app.errorhandler(413)
def too_large(_error):
    return jsonify({"error": "File is too large. Maximum size is 2 MB."}), 413

if __name__ == "__main__":
    app.run(debug=True)
