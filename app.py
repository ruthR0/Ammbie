"""AMMBIE // TECHNOPHILE LEK.

Serves the static frontend and exposes the phishing-analysis API.

Run:  python app.py           (listens on http://127.0.0.1:5000)
Port: set the PORT environment variable to change it.
"""
from __future__ import annotations

import os

from flask import Flask, jsonify, request, send_from_directory

import analyzer
import database

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

app = Flask(__name__, static_folder=STATIC_DIR, static_url_path="")
app.config["JSON_SORT_KEYS"] = False
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024  # 256 KB is enough for URL text


@app.get("/")
def index():
    return send_from_directory(STATIC_DIR, "index.html")


# =========================================================
# API
# =========================================================
@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "service": "ammbie-technophile lek"})


@app.post("/api/scan")
def scan():
    """Scan one URL with the 4-pillar heuristic engine.

    Body: {"url": "https://...", "panic_phrases": [...], "source_label": "..."}
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400

    raw_url = body.get("url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        return jsonify({"error": "Field 'url' is required and must be a string."}), 400

    panic = body.get("panic_phrases")
    panic = [str(p) for p in panic] if isinstance(panic, list) else []
    source_label = body.get("source_label")
    source_label = source_label if isinstance(source_label, str) and source_label.strip() else "Direct URL"

    info, result = analyzer.scan_url(raw_url, panic_phrases=panic, source_label=source_label)
    if result is None:
        return jsonify(
            {"error": "Could not parse URL. Enter a valid website address (e.g. https://example.com or sbi-kyc.xyz)."}
        ), 400

    record = database.add_scan(
        input_type="url",
        raw_input=info["raw"],
        url=info["raw"],
        host=result["domainParts"]["registrableDomain"],
        risk=result["risk"],
        level=result["level"],
    )
    return jsonify({"scanId": record["id"], "result": result})


@app.post("/api/scan/message")
def scan_message():
    """Extract URLs and panic phrases from an SMS/WhatsApp message and scan each URL.

    Body: {"text": "..."}
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a JSON object."}), 400

    text = body.get("text")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Field 'text' is required and must be a string."}), 400

    analysis = analyzer.analyze_text(text)

    if analysis["links"]:
        top = max(analysis["links"], key=lambda link: link["result"]["risk"])
        record = database.add_scan(
            input_type="message",
            raw_input=text,
            url=top["url"],
            host=top["result"]["domainParts"]["registrableDomain"],
            risk=top["result"]["risk"],
            level=top["result"]["level"],
        )
    else:
        record = database.add_scan(input_type="message", raw_input=text, url=None, host=None, risk=None, level=None)

    return jsonify({"scanId": record["id"], **analysis})


@app.get("/api/history")
def history():
    try:
        limit = int(request.args.get("limit", 6))
    except ValueError:
        limit = 6
    limit = max(1, min(limit, 50))
    return jsonify({"items": database.list_scans(limit)})


@app.delete("/api/history")
def clear_history():
    deleted = database.clear_scans()
    return jsonify({"deleted": deleted})


@app.get("/api/stats")
def stats():
    return jsonify(database.get_stats())


# =========================================================
# ERRORS
# =========================================================
@app.errorhandler(404)
def not_found(_err):
    return jsonify({"error": "Not found."}), 404


@app.errorhandler(405)
def method_not_allowed(_err):
    return jsonify({"error": "Method not allowed."}), 405


@app.errorhandler(413)
def too_large(_err):
    return jsonify({"error": "Request body is too large."}), 413


database.init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port)
