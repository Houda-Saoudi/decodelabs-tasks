from flask import Flask, request, jsonify, render_template

app = Flask(__name__)

# ============================================================
#  DecodeLabs Cybersecurity — Project 1
#  Password Strength Checker — Python Logic (UNTOUCHED)
# ============================================================

# ── Block 1: Known leaked passwords ─────────────────────────
LEAKED_PASSWORDS = [
    "password", "123456", "password123", "qwerty", "qwerty123"
    "abc123", "letmein", "monkey", "iloveyou",
    "admin", "welcome", "login", "master",
    "sunshine", "princess", "dragon", "passw0rd",
    "shadow", "superman", "michael", "football", "123456789",

]

# ── Block 2 & 3: Core checker function ──────────────────────
def check_password(password):
    """
    Analyzes a password and returns:
      - a strength label  (string)
      - a list of tips    (list of strings)
      - a score           (int 0–4)
    """
    tips = []

    # Instant fail: leaked / common password
    if password.lower() in LEAKED_PASSWORDS:
        return "WEAK", ["This password is on the most-hacked list. Change it immediately."], 0

    # ── Block 4: Pythonic criterion checks ──────────────────
    has_upper   = any(char.isupper() for char in password)
    has_digit   = any(char.isdigit() for char in password)
    has_symbol  = any(char in "!@#$%^&*()_+-=[]{}|;:,.<>?" for char in password)
    long_enough = len(password) >= 8
    very_long   = len(password) >= 12

    # ── Block 5: Instant fail for short passwords ───────────
    if not long_enough:
        return "WEAK", ["Too short — use at least 8 characters."], 0

    # ── Block 6: Score each criterion ───────────────────────
    score = 0

    if has_upper:
        score += 1
    else:
        tips.append("Add at least one uppercase letter (A–Z).")

    if has_digit:
        score += 1
    else:
        tips.append("Add at least one number (0–9).")

    if has_symbol:
        score += 1
    else:
        tips.append("Add a symbol like !, @, #, or $.")

    if very_long:
        score += 1
    else:
        tips.append("12+ characters would make it much stronger.")

    # ── Block 7: Final verdict ───────────────────────────────
    if score <= 1:
        return "WEAK", tips, score
    elif score <= 3:
        return "MEDIUM", tips, score
    else:
        return "STRONG", ["Your password passes the gatekeeper. No issues found."], score


# ── Flask routes ─────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("pass_check.html")


@app.route("/check", methods=["POST"])
def check():
    data = request.get_json()
    password = data.get("password", "")

    if not password:
        return jsonify({"strength": "EMPTY", "tips": [], "score": 0, "length": 0})

    strength, tips, score = check_password(password)

    return jsonify({
        "strength": strength,
        "tips": tips,
        "score": score,
        "length": len(password)
    })


if __name__ == "__main__":
    app.run(debug=True)