"""
report.py
---------
Bonus Feature: Colored, professional-looking terminal report.

WHY: A tool that just prints "MALICIOUS" in plain white text looks like
a script. A tool that prints a color-coded severity report, with a
verdict banner and a clearly formatted red-flag breakdown, looks like a
SOC (Security Operations Center) analyst dashboard. This is purely
presentation, but presentation is what makes a demo video or screenshot
memorable for a reviewer skimming dozens of CVs.

We use ANSI escape codes — special characters that terminals interpret
as "change text color" instead of printing visible characters. No
external library needed.
"""

from analyzer import AnalysisResult

# ANSI color codes
RESET = "\033[0m"
BOLD = "\033[1m"
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
CYAN = "\033[96m"
GRAY = "\033[90m"

VERDICT_COLORS = {
    "SAFE": GREEN,
    "SUSPICIOUS": YELLOW,
    "MALICIOUS": RED,
}

VERDICT_ACTIONS = {
    "SAFE": "Close — no action needed.",
    "SUSPICIOUS": "Warn User — flag this message and advise caution before acting on it.",
    "MALICIOUS": "Block & Escalate — quarantine immediately and report to the security team.",
}

# Severity bar: turns a weight (1-5) into a little visual bar, e.g. weight 4 -> "■■■■□"
def severity_bar(weight, max_weight=5):
    filled = "■" * weight
    empty = "□" * (max_weight - weight)
    return filled + empty


def print_report(result: AnalysisResult, email_label: str = ""):
    color = VERDICT_COLORS.get(result.verdict, RESET)

    print("\n" + "─" * 64)
    if email_label:
        print(f"{BOLD}{CYAN}Analyzing: {email_label}{RESET}")

    print(f"{BOLD}Verdict: {color}{result.verdict}{RESET}   "
          f"{GRAY}(risk score: {result.total_score}){RESET}")
    print(f"{color}-> Recommended action: {VERDICT_ACTIONS[result.verdict]}{RESET}")

    if not result.hits:
        print(f"{GREEN}No red flags detected.{RESET}")
    else:
        print(f"\n{BOLD}Red flags detected ({len(result.hits)}):{RESET}")
        # Show most severe first — helps the reader focus on what matters
        for hit in sorted(result.hits, key=lambda h: -h.weight):
            bar_color = RED if hit.weight >= 4 else (YELLOW if hit.weight >= 2 else GRAY)
            print(f"  {bar_color}{severity_bar(hit.weight)}{RESET} "
                  f"{BOLD}{hit.name}{RESET} (severity {hit.weight}/5)")
            print(f"      {GRAY}{hit.explanation}{RESET}")

    print("─" * 64)