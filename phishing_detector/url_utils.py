"""
url_utils.py
------------
Bonus Feature: URL Shortener Detection & Unwrapping.

The PDF's conclusion (page 26) explicitly suggests: "analyzing how URL
shorteners are used to hide malicious domains" as a way to go beyond
the basic requirements. This file does exactly that.

WHY THIS MATTERS: A link like "bit.ly/3xK9z" tells you NOTHING about
where it actually goes. Attackers love shorteners because they hide
typosquatted or malicious domains behind a trustworthy-looking wrapper.
A human (or a basic script) can't see the red flags in red_flags.py
until the link is "unwrapped" to its real destination.

NOTE ON NETWORK ACCESS: In this sandboxed environment we cannot make
live HTTP requests to arbitrary shortener services. So this module
works in two modes:
  1. DETECTION (always works): flags that a URL uses a known shortener
     service, even without resolving it.
  2. RESOLUTION (works when you run this on your own machine with
     internet access): actually follows the redirect to find the real
     destination, using Python's `requests` library.
"""

import re

# Known URL shortener domains. This list is the "fingerprint" we check
# against — same conceptual pattern as red_flags.py's WATCHED_BRANDS.
KNOWN_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "shorturl.at", "cutt.ly", "tiny.cc",
    "rb.gy", "shorte.st", "adf.ly", "lnkd.in"
]


def is_shortened_url(url):
    """
    Checks if a URL belongs to a known shortening service.
    Returns (is_shortened: bool, service_name: str or None)
    """
    domain = re.sub(r'^https?://', '', url.strip()).split('/')[0].lower()
    domain = domain.replace("www.", "")

    for shortener in KNOWN_SHORTENERS:
        if domain == shortener:
            return True, shortener
    return False, None


def resolve_shortened_url(url, timeout=5):
    """
    Attempts to follow the redirect chain of a shortened URL to find
    its real destination. Requires the `requests` library and an
    active internet connection (works on your own machine, not in
    this sandboxed demo environment).

    Returns the final resolved URL, or None if it couldn't be resolved.

    >>> HOW TO USE ON YOUR OWN MACHINE <<<
    pip install requests
    Then call: resolve_shortened_url("https://bit.ly/example")
    """
    try:
        import requests
        response = requests.head(url, allow_redirects=True, timeout=timeout)
        return response.url
    except ImportError:
        return None  # requests not installed
    except Exception:
        return None  # network error, timeout, invalid URL, etc.


def analyze_url_for_shortening(url):
    """
    Main entry point used by analyzer.py. Returns a red-flag-style
    tuple (triggered, explanation, weight) so it plugs directly into
    the same scoring system as everything in red_flags.py.
    """
    shortened, service = is_shortened_url(url)
    if not shortened:
        return False, "", 0

    # Try to resolve it for extra context (works if requests + internet available)
    resolved = resolve_shortened_url(url)

    if resolved and resolved != url:
        explanation = (
            f"URL uses the '{service}' shortening service, which hides the true "
            f"destination. It actually resolves to: '{resolved}'. Always unwrap "
            f"shortened links before trusting them."
        )
    else:
        explanation = (
            f"URL uses the '{service}' shortening service. The real destination "
            f"is hidden — shorteners are frequently abused to mask phishing domains "
            f"because the link itself gives no visual clue about danger."
        )

    return True, explanation, 3