"""
analyzer.py
-----------
This is the "brain" of the project. It takes a structured email
(subject, sender, body, links, attachment) and runs it through every
detector in red_flags.py, then combines the results into:

  1. A total risk score
  2. A verdict: SAFE / SUSPICIOUS / MALICIOUS
     (this is EXACTLY the decision tree from PDF page 24)
  3. A full list of triggered red flags with explanations

>>> FUTURE NLP UPGRADE POINT <<<
Later, you can create `nlp_analyzer.py` with the same function signature
(analyze_email(email) -> AnalysisResult) but where the scoring comes from
a trained model instead of keyword rules. main.py would then only need
ONE line changed: which analyzer it imports.
"""

from dataclasses import dataclass, field
from typing import List
import red_flags as rf
import url_utils


@dataclass
class Email:
    """
    A simple container for everything we know about one message.
    Using a dataclass means we get a clean, labeled structure instead
    of passing around five separate loose variables.
    """
    sender_display_name: str = ""
    sender_email: str = ""
    subject: str = ""
    body: str = ""
    links: List[str] = field(default_factory=list)       # raw URLs found in the email
    link_texts: List[str] = field(default_factory=list)   # the clickable text shown for each link
    attachment_name: str = ""


@dataclass
class RedFlagHit:
    name: str
    explanation: str
    weight: int


@dataclass
class AnalysisResult:
    verdict: str                  # "SAFE", "SUSPICIOUS", or "MALICIOUS"
    total_score: int
    hits: List[RedFlagHit]


# ----------------------------------------------------------------------
# THRESHOLDS — this is literally the decision tree from PDF page 24
# ----------------------------------------------------------------------
# Tune these numbers as you test more emails. They're intentionally
# simple now so you can explain/justify them later in your report.
SUSPICIOUS_THRESHOLD = 4   # score >= 4  -> Suspicious -> Warn User
MALICIOUS_THRESHOLD = 8    # score >= 8  -> Malicious  -> Block & Escalate


def analyze_email(email: Email) -> AnalysisResult:
    hits = []

    # --- Run every keyword-based detector on subject + body together ---
    full_text = f"{email.subject} {email.body}"

    keyword_detectors = [
        ("Urgency Language", rf.detect_urgency),
        ("Authority Impersonation", rf.detect_authority_impersonation),
        ("Fear/Greed Manipulation", rf.detect_fear_or_greed),
        ("Secrecy/Bypass Request", rf.detect_secrecy_request),
        ("Sensitive Info Request", rf.detect_sensitive_info_request),
        ("Generic Greeting", rf.detect_generic_greeting),
    ]

    for name, detector_fn in keyword_detectors:
        triggered, explanation, weight = detector_fn(full_text)
        if triggered:
            hits.append(RedFlagHit(name, explanation, weight))

    # --- Sender / display name check ---
    triggered, explanation, weight = rf.detect_display_name_mismatch(
        email.sender_display_name, email.sender_email
    )
    if triggered:
        hits.append(RedFlagHit("Display Name Spoofing", explanation, weight))

    # --- Check every link in the email ---
    for i, url in enumerate(email.links):
        triggered, explanation, weight = rf.detect_typosquatting(url)
        if triggered:
            hits.append(RedFlagHit(f"Typosquatting (link {i+1})", explanation, weight))

        triggered, explanation, weight = rf.detect_subdomain_trap(url)
        if triggered:
            hits.append(RedFlagHit(f"Subdomain Trap (link {i+1})", explanation, weight))

        # Bonus: URL shortener detection (PDF p.26 suggestion)
        triggered, explanation, weight = url_utils.analyze_url_for_shortening(url)
        if triggered:
            hits.append(RedFlagHit(f"URL Shortener (link {i+1})", explanation, weight))

        # If we also have the displayed clickable text for this link, compare them
        if i < len(email.link_texts):
            triggered, explanation, weight = rf.detect_link_text_mismatch(
                email.link_texts[i], url
            )
            if triggered:
                hits.append(RedFlagHit(f"Link Text Mismatch (link {i+1})", explanation, weight))

    # --- Attachment check ---
    triggered, explanation, weight = rf.detect_dangerous_attachment(email.attachment_name)
    if triggered:
        hits.append(RedFlagHit("Dangerous Attachment", explanation, weight))

    # --- Combine everything into a final score and verdict ---
    total_score = sum(hit.weight for hit in hits)

    if total_score >= MALICIOUS_THRESHOLD:
        verdict = "MALICIOUS"
    elif total_score >= SUSPICIOUS_THRESHOLD:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return AnalysisResult(verdict=verdict, total_score=total_score, hits=hits)