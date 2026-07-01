# Phishing Triage Console — Flask Web App

This is the full-stack version of the Phishing Awareness Analyzer: a
Flask backend serving your real Python detection engine, with the
case-file styled web UI as the frontend.

## Architecture

```
Browser (templates/index.html + static/app.js)
        │  fetch() calls
        ▼
Flask server (app.py)
        │  calls
        ▼
analyzer.py  ──uses──>  red_flags.py, url_utils.py
        │
sample_emails.py, benchmark.py
```

There is exactly **one** detection engine — the Python code. The
browser never re-implements any rule; it only sends data to the
server and displays whatever comes back. This means editing
`red_flags.py` or `sample_emails.py` instantly changes what the web
page shows, with zero JavaScript changes needed.

## Setup

```bash
cd phishing_app
pip install -r requirements.txt
python3 app.py
```

Then open **http://127.0.0.1:5000** in your browser.

(If you see "command not found" for `pip`, try `pip3`. If port 5000
is already in use on your machine, edit the last line of `app.py` to
`app.run(debug=True, port=5050)` and open that port instead.)

## What each part does

| File | Role |
|---|---|
| `app.py` | Flask server — exposes `/api/analyze`, `/api/samples`, `/api/benchmark` |
| `analyzer.py` | Combines all detection rules into a verdict (unchanged from Phase 1) |
| `red_flags.py` | The individual red-flag detectors (unchanged) |
| `url_utils.py` | URL shortener detection (unchanged) |
| `sample_emails.py` | Labeled test dataset (unchanged) |
| `benchmark.py` | Precision/recall/confusion matrix evaluation (unchanged) |
| `templates/index.html` | The web page structure |
| `static/style.css` | Visual design — warm parchment, case-file styling |
| `static/app.js` | Frontend logic — calls the Flask API, renders results |

## API Reference

### `POST /api/analyze`
Body:
```json
{
  "senderDisplayName": "Microsoft Support",
  "senderEmail": "support@logins-updates.com",
  "subject": "Urgent Account Alert",
  "body": "Your account will be locked...",
  "links": ["http://example.com"],
  "linkTexts": ["Click here"],
  "attachmentName": "file.iso"
}
```
Returns:
```json
{
  "verdict": "MALICIOUS",
  "totalScore": 18,
  "hits": [{"name": "...", "explanation": "...", "weight": 5}]
}
```

### `GET /api/samples`
Returns the full labeled dataset with pre-computed verdicts.

### `GET /api/benchmark`
Returns the confusion matrix and precision/recall/F1/accuracy.

## Next step: the NLP swap

When you build the NLP version, create `nlp_analyzer.py` with a
function `analyze_email(email) -> AnalysisResult` matching the same
shape as `analyzer.py`. Then in `app.py`, change one import line:

```python
# from analyzer import analyze_email, Email
from nlp_analyzer import analyze_email, Email
```

Nothing else — not the routes, not the frontend — needs to change.
That's the entire point of this architecture.