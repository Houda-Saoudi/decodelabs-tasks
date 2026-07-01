"""
main.py
-------
This is the file YOU run. It gives you a simple menu to:
  1. Analyze a single sample email (from sample_emails.py)
  2. Analyze ALL sample emails in a row (batch mode, bonus feature)
  3. Run the accuracy benchmark (precision/recall/confusion matrix)
  4. Paste in your own custom email to test

HOW TO RUN THIS:
    python3 main.py
"""

import csv
import sys

from analyzer import analyze_email, Email
from report import print_report
import sample_emails
import benchmark


def show_menu():
    print("\n" + "=" * 64)
    print("   PHISHING AWARENESS ANALYZER — DecodeLabs Project 3")
    print("=" * 64)
    print("  1. Analyze one sample email")
    print("  2. Batch-analyze ALL sample emails + export CSV report")
    print("  3. Run accuracy benchmark (precision / recall)")
    print("  4. Paste and analyze a custom email")
    print("  5. Exit")
    print("=" * 64)


def run_single_sample():
    samples = sample_emails.get_playground_emails()
    print("\nChoose a sample email:")
    for i, (email, label) in enumerate(samples):
        title = email.subject or email.body[:40]
        print(f"  {i+1}. [{label}] {title}")

    choice = input("Enter number: ").strip()
    if not choice.isdigit() or not (1 <= int(choice) <= len(samples)):
        print("Invalid choice.")
        return

    email, true_label = samples[int(choice) - 1]
    result = analyze_email(email)
    print_report(result, email_label=(email.subject or email.body[:40]))
    print(f"(Ground truth for this sample: {true_label})")


def run_batch_mode():
    """
    Bonus Feature: Batch processing + CSV export.
    Analyzes every email in the labeled dataset in one pass and writes
    a CSV file — exactly the kind of output a real SOC tool produces
    for a shift report.
    """
    dataset = sample_emails.get_dataset()
    rows = []

    print(f"\nBatch-analyzing {len(dataset)} emails...\n")
    for email, true_label in dataset:
        result = analyze_email(email)
        label = email.subject or email.body[:40]
        print_report(result, email_label=label)

        rows.append({
            "subject_or_snippet": label,
            "ground_truth": true_label,
            "predicted_verdict": result.verdict,
            "risk_score": result.total_score,
            "num_red_flags": len(result.hits),
            "red_flags": "; ".join(h.name for h in result.hits),
        })

    out_path = "/mnt/user-data/outputs/phishing_batch_report.csv"
    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nBatch report exported to: {out_path}")


def run_benchmark_mode():
    benchmark.run_benchmark()


def run_custom_email():
    print("\nLet's analyze your own email.")
    sender_name = input("Sender display name (e.g. 'PayPal Support'): ").strip()
    sender_email = input("Sender email address (e.g. 'support@paypa1-secure.com'): ").strip()
    subject = input("Subject line: ").strip()
    print("Body text (paste it, then press Enter):")
    body = input("> ").strip()
    links_raw = input("Any links? (comma-separated, or leave blank): ").strip()
    links = [l.strip() for l in links_raw.split(",")] if links_raw else []
    attachment = input("Attachment filename, if any (or leave blank): ").strip()

    email = Email(
        sender_display_name=sender_name,
        sender_email=sender_email,
        subject=subject,
        body=body,
        links=links,
        link_texts=[],
        attachment_name=attachment,
    )

    result = analyze_email(email)
    print_report(result, email_label=subject or "Custom Email")


def main():
    while True:
        show_menu()
        choice = input("Choose an option (1-5): ").strip()

        if choice == "1":
            run_single_sample()
        elif choice == "2":
            run_batch_mode()
        elif choice == "3":
            run_benchmark_mode()
        elif choice == "4":
            run_custom_email()
        elif choice == "5":
            print("Goodbye! Stay sharp out there. 🛡️")
            sys.exit(0)
        else:
            print("Invalid choice, try again.")


if __name__ == "__main__":
    main()