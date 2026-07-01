# DecodeLabs Project 4 — System Vulnerability Audit Tool

A PowerShell tool that audits your own Windows PC across the 4 checklist domains from
the project brief (Identity, Patch Management, Human Perimeter, Network/Endpoint Hygiene),
scores it, and auto-generates your 1-page Vulnerability Report as a Word document plus a
visual HTML dashboard — all from a single double-click.

## What's in this folder

| File | What it does |
|---|---|
| `RunAudit.bat` | **Start here.** Double-click this. It runs everything else automatically — no typing required. |
| `SecurityAudit.ps1` | The main audit. Scans your PC (including a real open-port scan), prints results, runs the Security Advisor, and saves a proof log to your Desktop. |
| `GenerateReport.ps1` | Auto-builds your required 1-page Word Vulnerability Report from the logs. |
| `GenerateDashboard.ps1` | Builds a visual HTML dashboard from the logs and opens it in your browser. |
| `README.md` | This file. |

## How to run it — the easy way (one double-click)

### Step 1: Put all 5 files in the same folder
For example, a folder called `SecurityAudit` on your Desktop. They need to sit next to
each other since `RunAudit.bat` looks for the other files in its own folder.

### Step 2: (One-time) Allow scripts to run
By default, Windows blocks scripts you didn't write yourself from running, as a safety
feature. Open PowerShell as Administrator (Start menu → type `PowerShell` → right-click
→ Run as administrator) and run this once:

```powershell
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope CurrentUser
```

Type `Y` and press Enter when asked. You can close that PowerShell window afterward —
you won't need to type commands again.

### Step 3: (Optional) Add your free Gemini API key
This powers the live AI Security Advisor. Skip this and the tool still works perfectly
— it just uses the offline rule-based advisor instead.

1. Go to **https://aistudio.google.com/app/apikey**
2. Sign in with any Google account (no credit card needed)
3. Click **"Create API key"** and copy the string that starts with `AIza...`
4. Open `RunAudit.bat` in Notepad (right-click → Edit, or right-click → Open with → Notepad)
5. Find the line that says `set GEMINI_API_KEY=` and paste your key right after the `=`,
   like this: `set GEMINI_API_KEY=AIza...your-key-here`
6. Save the file (Ctrl+S) and close Notepad

**Important:** never share this file once your real key is in it — treat it like a
password. If you plan to post this project on GitHub, clear the key back out first
(see "Posting to GitHub" below).

### Step 4: Double-click `RunAudit.bat`
Click **"Yes"** when Windows asks for Administrator permission (it needs this to read
firewall, BitLocker, and account settings). A window opens and runs the full scan
automatically — takes about 30–60 seconds. When it's done, your browser opens
automatically showing your results dashboard, and a `.log` proof file is saved to
your Desktop.

### Step 5: Fix the issues it found
Both the dashboard and the terminal window show you exactly what's wrong and the exact
command or setting to fix it. For example, if the Guest account is enabled, you'll see
the fix: `Disable-LocalUser -Name "Guest"`. Go through each one — don't rush, read what
each finding means first.

### Step 6: Double-click `RunAudit.bat` again
This re-scans your now-fixed machine, creates a second timestamped log, and your
dashboard updates automatically with a **before/after comparison** showing your score
went up. This is your "Hardened Verification" proof.

### Step 7: Submit
Your Desktop now has: a `.log` file (raw proof), a `Dashboard.html` (visual report,
already includes before/after), and after running `GenerateReport.ps1` once more — a
`Vulnerability_Report.docx` ready to submit to the DecodeLabs portal.

## How to run it — the manual way (more control)

If you'd rather run each step yourself instead of using the one-click launcher:

1. Open PowerShell as Administrator (see Step 2 above for the one-time unlock command)
2. Navigate to the folder: `cd $env:USERPROFILE\Desktop\SecurityAudit` (adjust the path)
3. Optionally set your API key for this session only: `$env:GEMINI_API_KEY = "AIza...your-key-here"`
4. Run the audit: `.\SecurityAudit.ps1`
5. Fix the issues it shows you
6. Run it again: `.\SecurityAudit.ps1` (this creates your "after" log)
7. Build the Word report: `.\GenerateReport.ps1`
8. Build the dashboard: `.\GenerateDashboard.ps1`

## What makes this version stand out

Three additions beyond the base 4-step checklist:

1. **Real open-port scan** (inside `SecurityAudit.ps1`, Step 4). Most people only check
   *configuration* (is the firewall on?). This actually asks Windows which network ports
   are live and listening right now, then flags historically dangerous ones (RDP, SMB,
   Telnet, FTP, VNC). This is genuine reconnaissance — the same first move a real
   penetration tester or attacker makes.

2. **The Security Advisor — now with a real live AI call.** At the end of
   `SecurityAudit.ps1`, the script sends your actual FAIL findings to the **Google
   Gemini API** (free tier, no credit card) and asks it to reason about which
   findings make each other worse and what to fix first — like a real security
   consultant reviewing your results. If no API key is set, the internet is down, or
   you hit Gemini's free daily limit, the script **automatically falls back** to an
   offline rule-based version of the same logic, so it never crashes and always
   produces a result either way. The terminal output tells you which one actually ran
   ("Source: Google Gemini (live API call)" vs "Source: rule-based..."), so you always
   know exactly what generated the advice — useful if anyone asks how it works.

3. **Visual HTML dashboard** (`GenerateDashboard.ps1`). A clean, dark, terminal-styled
   one-pager with a circular score gauge, a 4-domain status grid, and risk-ranked
   findings. Distinct from the formal Word report — this is the "glance at it for 10
   seconds" version, the kind of artifact a manager or grader skimming many submissions
   will actually remember.

## Understanding your Security Score

| Score | Grade | Meaning |
|---|---|---|
| 90-100 | A | Excellent — minor or no issues |
| 80-89 | B | Good — a few medium-risk gaps |
| 70-79 | C | Needs attention — some high-risk issues |
| 60-69 | D | Poor — critical issues present |
| Below 60 | F | Multiple critical exposures — fix immediately |

## Posting this on GitHub

All 5 files are safe to post publicly — nothing in them is machine-specific or secret,
**except your API key if you added one.**

Before uploading:
1. Open `RunAudit.bat` and check the line `set GEMINI_API_KEY=`
2. If there's a real key after the `=`, delete it so the line reads exactly
   `set GEMINI_API_KEY=` (blank)
3. Save the file, then upload

If you ever accidentally post a real key publicly, go back to AI Studio
(aistudio.google.com/app/apikey) and delete/regenerate it immediately — treat it like
a leaked password.

## Ideas to push this even further (optional, for extra polish)

- **Schedule it weekly**: Use Windows Task Scheduler to run `SecurityAudit.ps1`
  automatically every Monday morning, so you build a habit of "continuous assurance"
  (the exact phrase used on the final slide of your project brief).
- **Track your score over time**: Keep every log file instead of deleting them, and
  you'll have a real timeline showing your machine getting more secure over weeks —
  great evidence for a portfolio or LinkedIn post. You could even feed the saved scores
  into a simple line chart in Excel.
- **Try a different free model**: The `Get-AIAdvisorInsights` function calls
  `gemini-2.5-flash`. If you want to compare quality, you can swap the model name in
  the URL to `gemini-2.5-flash-lite` (faster, lighter) or `gemini-2.5-pro` (smarter,
  smaller free quota) — just change the model name in the `$url` variable.
- **Share it (carefully)**: This tool only ever reads settings — it never sends data
  anywhere except your own FAIL findings to Gemini, if you've opted into the AI
  advisor. If you want to share the script with classmates, that's safe structurally,
  but remind them to use their OWN API key, never yours.
