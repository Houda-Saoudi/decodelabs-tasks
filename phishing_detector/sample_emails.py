"""
sample_emails.py
-----------------
Ready-made test cases, inspired directly by the scenarios in your PDF
(Lost Wallet BEC on p.20, Fake ChatGPT billing on p.20, Quishing on
p.21, fake password reset on p.22, etc.)

Each entry is a tuple: (Email object, true_label)
  true_label is "PHISHING" or "SAFE" — the GROUND TRUTH, decided by us
  as humans. This is exactly what a labeled dataset looks like in any
  real-world ML/NLP project. Your future NLP model will be TRAINED on
  data that looks like this, and will be EVALUATED the same way we're
  about to evaluate the rule-engine in benchmark.py.
"""

from analyzer import Email

LABELED_DATASET = [

    # ---------------- PHISHING EXAMPLES ----------------

    (Email(
        sender_display_name="Microsoft Support",
        sender_email="support@logins-updates.com",
        subject="FW: Urgent Your Account Security Alert",
        body=(
            "Dear Customer, we detected suspicious activity on your account. "
            "Your account will be locked within 24 hours unless you verify now. "
            "Click the secure link below immediately to avoid suspension."
        ),
        links=["http://www.microsoft.com.login-update.com/verify"],
        link_texts=["Verify your Microsoft account"],
        attachment_name="Security_Update_2024.iso"
    ), "PHISHING"),  # Directly modeled on PDF page 15 example

    (Email(
        sender_display_name="CEO",
        sender_email="ceo.urgent@executive-update.com",
        subject="IMMEDIATE ACTION REQUIRED: Transfer Authorization",
        body=(
            "URGENT: process the attached wire transfer instruction immediately. "
            "This is critical and must remain strictly confidential. "
            "Do not discuss with anyone. Bypass standard procedure. Thank you."
        ),
        links=[],
        link_texts=[],
        attachment_name="wire_instructions.pdf"
    ), "PHISHING"),  # Modeled on PDF page 16 example

    (Email(
        sender_display_name="CEO",
        sender_email="",
        subject="",
        body="I lost my wallet at the airport. Need you to wire transfer funds for my flight immediately. - CEO",
        links=[],
        link_texts=[],
        attachment_name=""
    ), "PHISHING"),  # Modeled on PDF page 20 "Lost Wallet" BEC scenario

    (Email(
        sender_display_name="ChatGPT Billing",
        sender_email="billing@chatgpt-payments.com",
        subject="Urgent: ChatGPT Payment Failure",
        body="Your subscription payment failed. Please update your billing information immediately to avoid service interruption.",
        links=["https://bit.ly/3xPayFix"],
        link_texts=["Update Billing"],
        attachment_name=""
    ), "PHISHING"),  # Modeled on PDF page 20, plus URL shortener bonus

    (Email(
        sender_display_name="IT Security",
        sender_email="it-alert@company-secure-portal.net",
        subject="Mandatory: Password expires in 24 hrs",
        body="Your password will expire soon. Verify your password immediately by clicking the link below to avoid being locked out.",
        links=["http://paypal-secure-login.com/reset"],
        link_texts=["Reset Password"],
        attachment_name=""
    ), "PHISHING"),  # Modeled on PDF page 22 password reset scenario

    (Email(
        sender_display_name="Microsoft 365",
        sender_email="renewals@micros0ft-billing.com",
        subject="Payment Overdue: Call to cancel immediately",
        body="Your Microsoft Subscription Renewal payment is overdue. Call 1-800-XXX-XXXX to cancel immediately or you will be charged.",
        links=[],
        link_texts=[],
        attachment_name=""
    ), "PHISHING"),  # Modeled on PDF page 21 TOAD/callback scam

    # ---------------- SAFE / LEGITIMATE EXAMPLES ----------------

    (Email(
        sender_display_name="Sarah Lee",
        sender_email="sarah.lee@company.com",
        subject="Q3 Project Status Update - Non-Urgent",
        body="Hi Team, please review the attached project status for Q3 at your earliest convenience. No immediate action is required. Thanks, Sarah.",
        links=[],
        link_texts=[],
        attachment_name="Q3_Status.pdf"
    ), "SAFE"),  # Directly from PDF page 16 "good" example

    (Email(
        sender_display_name="Amazon.com",
        sender_email="auto-confirm@amazon.com",
        subject="Your order has shipped",
        body="Hi, your recent order has shipped and is on its way. Track your package any time from your orders page.",
        links=["https://www.amazon.com/orders"],
        link_texts=["Track your package"],
        attachment_name=""
    ), "SAFE"),

    (Email(
        sender_display_name="GitHub",
        sender_email="noreply@github.com",
        subject="New sign-in to your account",
        body="We noticed a new sign-in to your account from a new device. If this was you, no action is needed.",
        links=["https://github.com/settings/security"],
        link_texts=["Review account security"],
        attachment_name=""
    ), "SAFE"),

    (Email(
        sender_display_name="Mom",
        sender_email="mom@gmail.com",
        subject="Dinner Sunday?",
        body="Hey honey, are you free for dinner this Sunday? Let me know what time works for you. Love, Mom",
        links=[],
        link_texts=[],
        attachment_name=""
    ), "SAFE"),

    (Email(
        sender_display_name="LinkedIn",
        sender_email="messages-noreply@linkedin.com",
        subject="You have a new message",
        body="You have a new message waiting in your LinkedIn inbox. Log in at your convenience to view it.",
        links=["https://www.linkedin.com/messaging"],
        link_texts=["View message"],
        attachment_name=""
    ), "SAFE"),
]


def get_dataset():
    """Returns the full labeled dataset for benchmarking."""
    return LABELED_DATASET


def get_playground_emails():
    """A smaller, friendly subset for the interactive demo in main.py."""
    return LABELED_DATASET[:4]