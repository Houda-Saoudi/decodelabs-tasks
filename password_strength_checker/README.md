# 🔐 Password Strength Checker

> **DecodeLabs Industrial Training Kit — Cybersecurity Track**
> Project 1 · Defensive Logic · Batch 2026

A full-stack password strength analyzer built with **Python (Flask)** on the backend and **HTML/CSS/JS** on the frontend. The security logic lives entirely in Python — Flask serves it as a web API.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔴🟡🟢 **Strength Rating** | Classifies passwords as Weak, Medium, or Strong |
| 📊 **Live Strength Bar** | 4-segment bar updates as you type, no page reload |
| ✅ **Criteria Chips** | Real-time indicators for length, uppercase, digit, symbol |
| 💡 **Specific Tips** | Tells you exactly what's missing, not just "too weak" |
| 🚨 **Leaked Password Check** | Instantly blocks the 20 most common hacked passwords |
| 👁️ **Show / Hide Toggle** | Reveal or mask the password while typing |
| 📋 **Copy to Clipboard** | One-click copy with visual confirmation |
| 💾 **Save Hints** | Saves a description of strong passwords locally — never the password itself |

---

## ⚙️ How It Works

The architecture follows a clean separation of concerns:

```
User types password
       ↓
  JS (frontend)
  sends POST /check
       ↓
  Flask receives it
       ↓
  check_password() ← Pure Python logic runs here
       ↓
  Returns JSON { strength, tips, score, length }
       ↓
  JS updates the UI
```

The Python `check_password()` function is the core of the project. It uses the **Pythonic `any()` approach** recommended in the DecodeLabs curriculum:

```python
# Professional approach — short-circuit execution, C-optimized built-in
has_digit = any(char.isdigit() for char in password)

# vs the amateur verbose approach
found = False
for i in range(len(password)):
    if password[i].isdigit():
        found = True
        break
```

---

## 🔒 Scoring System

The checker evaluates 4 criteria and assigns one point each:

| Criterion | Requirement |
|---|---|
| Length | At least 8 characters |
| Uppercase | At least one A–Z |
| Digit | At least one 0–9 |
| Symbol | At least one `!@#$%^&*` etc. |
| Long | 12+ characters (bonus point) |

| Score | Rating |
|---|---|
| 0 – 1 | 🚨 Weak |
| 2 – 3 | ⚠️ Medium |
| 4 | ✅ Strong |

Passwords under 8 characters or found in the leaked passwords list are immediately rated **Weak**, regardless of other criteria.

---

## 🚀 Getting Started

### Prerequisites

- Python 3.8 or higher
- pip

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/Houda-Saoudi/password-strength-checker.git
cd password-strength-checker

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
python app.py
```

### Open in browser

```
http://127.0.0.1:5000
```

---

## 🔐 Security Notes

- **Passwords are never stored.** The "Save Hint" feature stores only a description (e.g. `12 chars · uppercase · number · symbol`), never the actual password.
- Hints are saved in `localStorage` on the user's own device — nothing is sent to any server.

---

## 🛠️ Built With

- **Python 3** — Core security logic
- **Flask** — Minimal web framework (API layer only)
- **HTML5 / CSS3** — Frontend structure and styling
- **Vanilla JavaScript** — UI interactions and live feedback (no frameworks)

---

## 📄 License

This project was built as part of the **DecodeLabs Industrial Training Kit** — Cybersecurity Track, Batch 2026.

---