"""
app.py
------
Flask backend for the Phishing Triage Console.

WHAT THIS FILE DOES:
It exposes your existing Python detection engine (analyzer.py,
red_flags.py, url_utils.py, benchmark.py, sample_emails.py) over HTTP,
so the web page in templates/index.html can call it with fetch()
instead of running a JavaScript copy of the rules.

WHY THIS MATTERS FOR YOUR PROJECT:
Before this file existed, you had TWO implementations of the same
logic — one in Python (red_flags.py) and one in JavaScript (rules.js).
That's a maintenance trap: fix a bug in one, forget the other, and the
demo lies to you. Now there is exactly ONE detection engine (Python),
and the browser is just a "client" that asks it questions. This is the
same architecture real products use: a backend that owns the logic,
a frontend that only displays it.

ENDPOINTS:
  GET  /                      -> serves the web page
  POST /api/analyze           -> analyze one email, returns verdict + flags
  GET  /api/samples           -> returns the labeled sample dataset
  GET  /api/benchmark         -> returns confusion matrix + metrics

HOW TO RUN:
  pip install flask
  python3 app.py
  Then open http://127.0.0.1:5000 in your browser.
"""

from flask import Flask, request, jsonify, render_template
from dataclasses import asdict

from analyzer import analyze_email, Email
import sample_emails
import benchmark

app = Flask(__name__)


# ----------------------------------------------------------------------
# Helper: convert an AnalysisResult dataclass into plain JSON-friendly data
# ----------------------------------------------------------------------
def serialize_result(result):
    return {
        "verdict": result.verdict,
        "totalScore": result.total_score,
        "hits": [
            {"name": h.name, "explanation": h.explanation, "weight": h.weight}
            for h in result.hits
        ],
    }


def email_from_json(data):
    """
    Builds an Email object from the JSON body sent by the browser.
    Mirrors exactly the fields the web form collects.
    """
    return Email(
        sender_display_name=data.get("senderDisplayName", ""),
        sender_email=data.get("senderEmail", ""),
        subject=data.get("subject", ""),
        body=data.get("body", ""),
        links=data.get("links", []) or [],
        link_texts=data.get("linkTexts", []) or [],
        attachment_name=data.get("attachmentName", ""),
    )


# ----------------------------------------------------------------------
# ROUTES
# ----------------------------------------------------------------------

@app.route("/")
def index():
    """Serves the main web page (templates/index.html)."""
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """
    Analyzes a single email submitted from the Intake form.

    Expected JSON body:
    {
      "senderDisplayName": "...",
      "senderEmail": "...",
      "subject": "...",
      "body": "...",
      "links": ["..."],
      "linkTexts": ["..."],
      "attachmentName": "..."
    }
    """
    data = request.get_json(silent=True) or {}
    email = email_from_json(data)
    result = analyze_email(email)
    return jsonify(serialize_result(result))


@app.route("/api/samples")
def api_samples():
    """
    Returns the labeled dataset (sample_emails.py) as JSON, including
    each sample's pre-computed verdict, so the Case Log table can
    render without a separate request per row.
    """
    dataset = sample_emails.get_dataset()
    out = []
    for email, true_label in dataset:
        result = analyze_email(email)
        out.append({
            "label": email.subject or email.body[:48],
            "truth": true_label,
            "email": {
                "senderDisplayName": email.sender_display_name,
                "senderEmail": email.sender_email,
                "subject": email.subject,
                "body": email.body,
                "links": email.links,
                "linkTexts": email.link_texts,
                "attachmentName": email.attachment_name,
            },
            "result": serialize_result(result),
        })
    return jsonify(out)


@app.route("/api/benchmark")
def api_benchmark():
    """
    Runs benchmark.py's evaluation and returns the confusion matrix
    and metrics as JSON for the Benchmark tab.
    """
    bench = benchmark.run_benchmark(verbose=False)
    return jsonify({
        "truePositive": bench.true_positive,
        "trueNegative": bench.true_negative,
        "falsePositive": bench.false_positive,
        "falseNegative": bench.false_negative,
        "accuracy": bench.accuracy,
        "precision": bench.precision,
        "recall": bench.recall,
        "f1Score": bench.f1_score,
    })


if __name__ == "__main__":
    import os
    # Debug mode is OFF by default for safety (the Flask debugger can
    # execute arbitrary code if exposed). To enable it while developing
    # locally, run:  FLASK_DEBUG=1 python3 app.py
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(debug=debug_mode)