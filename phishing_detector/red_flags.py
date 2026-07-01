"""
red_flags.py
-------------
This file contains every individual "detector" — a small function that
looks at one piece of an email and decides if it smells suspicious.

Each detector returns a tuple: (triggered: bool, explanation: str, weight: int)
- triggered   -> True if this red flag was found
- explanation -> human-readable reason (this is what the PDF asks for:
                  "Explain why the message is unsafe")
- weight      -> how serious this red flag is (1 = minor, 5 = severe)

Why weights? Not all red flags are equal. A typo in a domain (amaz0n.com)
is more dangerous than a generic "Dear Customer" greeting. Weights let us
build a *score*, not just a checklist.
"""

import re

# ----------------------------------------------------------------------
# 1. KEYWORD-BASED DETECTORS
# ----------------------------------------------------------------------
# These look for specific words/phrases. This is the simplest form of
# "NLP" — literally just keyword matching. Your future NLP version will
# replace this with something smarter (sentiment analysis, embeddings,
# intent classification) but the CONCEPT stays identical: scan the text,
# find signals, score them.

URGENCY_PHRASES = [
    "act now", "urgent", "immediately", "act immediately", "asap",
    "act fast", "expires today", "account will be locked",
    "account locked", "verify now", "final notice", "last chance",
    "within 24 hours", "within 30 minutes", "time-sensitive",
    "suspended", "limited time", "respond immediately"
]

AUTHORITY_PHRASES = [
    "ceo", "chief executive", "law enforcement", "irs", "government",
    "legal action", "tax authority", "executive office", "the boss",
    "compliance department", "official notice"
]

FEAR_GREED_PHRASES = [
    "you have won", "claim your prize", "lottery", "free gift",
    "unclaimed funds", "account suspended", "legal action will be taken",
    "your account has been compromised", "unauthorized login detected",
    "suspicious activity detected", "click to avoid penalty"
]

SECRECY_PHRASES = [
    "do not discuss", "strictly confidential", "keep this between us",
    "don't tell", "bypass standard procedure", "skip the usual process",
    "between you and me"
]

SENSITIVE_INFO_REQUESTS = [
    "verify your password", "confirm your password", "enter your pin",
    "social security number", "ssn", "confirm your mfa code",
    "provide your otp", "update your billing", "wire transfer",
    "bank account number", "card number", "cvv"
]

GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear valued customer",
    "dear account holder", "dear sir/madam", "dear member"
]


def check_phrase_list(text, phrase_list, label, weight):
    """
    Generic helper: scans `text` for any phrase in `phrase_list`.
    This ONE function powers five different detectors below —
    no need to repeat the same loop five times.
    """
    text_lower = text.lower()
    found = [p for p in phrase_list if p in text_lower]
    if found:
        explanation = f"{label} language detected: " + ", ".join(f'"{f}"' for f in found[:3])
        return True, explanation, weight
    return False, "", 0


def detect_urgency(text):
    return check_phrase_list(text, URGENCY_PHRASES, "Urgency", weight=3)


def detect_authority_impersonation(text):
    return check_phrase_list(text, AUTHORITY_PHRASES, "Authority-impersonation", weight=2)


def detect_fear_or_greed(text):
    return check_phrase_list(text, FEAR_GREED_PHRASES, "Fear/Greed manipulation", weight=4)


def detect_secrecy_request(text):
    return check_phrase_list(text, SECRECY_PHRASES, "Secrecy/bypass-procedure", weight=5)


def detect_sensitive_info_request(text):
    return check_phrase_list(text, SENSITIVE_INFO_REQUESTS, "Sensitive-information request", weight=5)


def detect_generic_greeting(text):
    return check_phrase_list(text, GENERIC_GREETINGS, "Generic/impersonal greeting", weight=1)


# ----------------------------------------------------------------------
# 2. SENDER / DOMAIN DETECTORS
# ----------------------------------------------------------------------
# These look at the "From:" address and any URLs in the message.
# This maps directly to PDF pages 11-13 (Display Name Spoofing,
# Typosquatting, Homoglyphs, Subdomain Trap).

FREE_EMAIL_DOMAINS = [
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
    "aol.com", "protonmail.com", "icloud.com"
]

# Common brand names attackers impersonate, used to check for typosquatting
WATCHED_BRANDS = ["amazon", "paypal", "microsoft", "google", "apple",
                   "netflix", "bank", "chase", "facebook", "linkedin"]


def detect_display_name_mismatch(sender_display_name, sender_email):
    """
    Red Flag 1 (PDF p.15): The display name claims to be someone
    trustworthy (e.g. 'Microsoft Support') but the actual email
    domain is unrelated or free webmail (e.g. @gmail.com).
    """
    if not sender_display_name or not sender_email:
        return False, "", 0

    display_lower = sender_display_name.lower()
    domain = sender_email.split("@")[-1].lower() if "@" in sender_email else ""

    # Does the display name mention a brand that ISN'T in the domain?
    for brand in WATCHED_BRANDS:
        if brand in display_lower and brand not in domain:
            return True, (
                f"Display name says '{sender_display_name}' (implying {brand.title()}) "
                f"but the actual sending domain is '{domain}', which does not match. "
                f"This is classic Display Name Spoofing (PDF Red Flag 1)."
            ), 5

    if domain in FREE_EMAIL_DOMAINS and any(
        word in display_lower for word in ["support", "security", "admin", "billing", "it department", "hr"]
    ):
        return True, (
            f"Sender claims an official role ('{sender_display_name}') but sends "
            f"from a free public email domain ('{domain}'). Legitimate companies "
            f"never use free webmail for official notices."
        ), 4

    return False, "", 0


def detect_typosquatting(url, brand_list=WATCHED_BRANDS):
    """
    Red Flag (PDF p.12): Typosquatting / Combosquatting.
    Looks for brand names with extra words, numbers replacing letters,
    or extra hyphens — e.g. amaz0n.com, paypal-secure-login.com
    """
    if not url:
        return False, "", 0

    domain = extract_domain(url)
    domain_lower = domain.lower()

    # Check for a brand name that appears but is NOT the exact clean domain
    for brand in brand_list:
        exact_match = f"{brand}.com" in domain_lower or domain_lower == f"{brand}.com"
        contains_brand = brand in domain_lower

        if contains_brand and not exact_match:
            return True, (
                f"URL domain '{domain}' contains the brand name '{brand}' but is not "
                f"the legitimate '{brand}.com' domain. This looks like typosquatting "
                f"or combosquatting (PDF Red Flag: Visual illusions, p.12)."
            ), 5

    # Check for number-for-letter substitution (e.g. amaz0n, payp4l)
    leet_pattern = re.sub(r'[0-9]', lambda m: {'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's'}.get(m.group(), m.group()), domain_lower)
    for brand in brand_list:
        if brand in leet_pattern and brand not in domain_lower:
            return True, (
                f"URL domain '{domain}' uses number-for-letter substitution that "
                f"resembles '{brand}' when decoded. Classic homoglyph/leet trick."
            ), 5

    return False, "", 0


def detect_subdomain_trap(url):
    """
    Red Flag (PDF p.13): The Subdomain Trap.
    A real-looking domain is buried as a SUBDOMAIN of a suspicious
    root domain. e.g. www.microsoft.com.login-verify-secure.net
    The TRUE root domain is always the LAST two segments before the
    path (login-verify-secure.net), not the first ones.
    """
    if not url:
        return False, "", 0

    domain = extract_domain(url)
    parts = domain.split(".")

    if len(parts) <= 2:
        return False, "", 0  # not enough parts to hide a trap

    # crude but effective heuristic: if a known brand appears
    # anywhere EXCEPT in the final two segments, it's likely a trap
    root_domain = ".".join(parts[-2:])
    front_part = ".".join(parts[:-2])

    for brand in WATCHED_BRANDS:
        if brand in front_part.lower() and brand not in root_domain.lower():
            return True, (
                f"The domain '{domain}' buries the trusted name '{brand}' inside a "
                f"longer subdomain string. Reading right-to-left, the TRUE root "
                f"domain is actually '{root_domain}' — an unrelated, untrusted domain. "
                f"This matches the Subdomain Trap pattern (PDF p.13)."
            ), 5

    return False, "", 0


def extract_domain(url):
    """Pulls just the domain out of a full URL, stripping protocol/path."""
    cleaned = re.sub(r'^https?://', '', url.strip())
    cleaned = cleaned.split('/')[0]
    return cleaned


# ----------------------------------------------------------------------
# 3. ATTACHMENT / LINK DETECTORS
# ----------------------------------------------------------------------

DANGEROUS_EXTENSIONS = [".iso", ".js", ".scr", ".exe", ".bat", ".vbs", ".jar", ".hta", ".lnk"]


def detect_dangerous_attachment(attachment_name):
    """
    Red Flag 4 (PDF p.15): Dangerous Attachments.
    """
    if not attachment_name:
        return False, "", 0

    lower = attachment_name.lower()
    for ext in DANGEROUS_EXTENSIONS:
        if lower.endswith(ext):
            return True, (
                f"Attachment '{attachment_name}' uses a dangerous, uncommon file "
                f"extension ('{ext}'). These types can execute code directly when "
                f"opened (PDF Red Flag 4: Dangerous Attachments)."
            ), 5
    return False, "", 0


def detect_link_text_mismatch(displayed_text, actual_url):
    """
    Checks if the CLICKABLE text shown to the user (e.g. "Click here to
    verify your account at paypal.com") doesn't match where the link
    ACTUALLY goes. This is a very common and very telling red flag that
    isn't explicitly named in the PDF but is implied by "Identify
    suspicious links" in the Key Requirements (p.4).
    """
    if not displayed_text or not actual_url:
        return False, "", 0

    # if the displayed text itself contains a URL-looking brand name,
    # compare it against the real domain
    for brand in WATCHED_BRANDS:
        if brand in displayed_text.lower():
            real_domain = extract_domain(actual_url).lower()
            if brand not in real_domain:
                return True, (
                    f"The link text mentions '{brand}' but actually points to "
                    f"'{real_domain}'. The visible text and the real destination "
                    f"do not match — never trust the displayed text alone."
                ), 5
    return False, "", 0