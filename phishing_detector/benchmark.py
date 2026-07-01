"""
benchmark.py
------------
Bonus Feature: Quantitative Evaluation (Confusion Matrix, Precision, Recall).

WHY THIS IS THE MOST IMPORTANT FILE IN THE PROJECT:
Anyone can write "if urgent in text: flag as phishing". What separates a
hobby script from a real detection SYSTEM is whether you can answer the
question: "How good is it, actually?"

This file runs the analyzer against sample_emails.py's labeled dataset
and computes the same metrics used to evaluate spam filters, antivirus
engines, and — most relevantly for you — NLP/ML phishing classifiers in
academic papers. When you build the NLP version later, you'll run THIS
EXACT SAME benchmark function against it and be able to directly compare:
  "My rule-based engine got X% recall. My NLP model improved that to Y%."
That comparison is a genuinely compelling thing to put in a CV/portfolio.

KEY TERMS (explained for a non-ML audience):
- True Positive  (TP): Email IS phishing, we correctly flagged it.
- True Negative  (TN): Email IS safe, we correctly left it alone.
- False Positive (FP): Email IS safe, but we wrongly flagged it.
                        ("crying wolf" — annoys users, reduces trust)
- False Negative (FN): Email IS phishing, but we MISSED it.
                        ("the dangerous one" — this is what gets people hacked)

- Precision = TP / (TP + FP)
    "Of all the emails I flagged as phishing, how many actually were?"
    Low precision = too many false alarms.

- Recall = TP / (TP + FN)
    "Of all the ACTUAL phishing emails, how many did I catch?"
    Low recall = dangerous misses slip through.

In security tools, RECALL usually matters more than precision — missing
a real attack (FN) is worse than one extra warning (FP). We'll report
both so you can discuss this exact trade-off in your write-up.
"""

from dataclasses import dataclass
from analyzer import analyze_email
import sample_emails


@dataclass
class BenchmarkResult:
    true_positive: int
    true_negative: int
    false_positive: int
    false_negative: int

    @property
    def precision(self):
        denom = self.true_positive + self.false_positive
        return self.true_positive / denom if denom else 0.0

    @property
    def recall(self):
        denom = self.true_positive + self.false_negative
        return self.true_positive / denom if denom else 0.0

    @property
    def accuracy(self):
        total = self.true_positive + self.true_negative + self.false_positive + self.false_negative
        correct = self.true_positive + self.true_negative
        return correct / total if total else 0.0

    @property
    def f1_score(self):
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0


def run_benchmark(verbose=True):
    """
    Runs the analyzer against the entire labeled dataset and tallies
    up the confusion matrix. Any verdict of SUSPICIOUS or MALICIOUS
    counts as "flagged as phishing" for this binary evaluation
    (since SAFE is the only non-flagged category).
    """
    dataset = sample_emails.get_dataset()

    tp = tn = fp = fn = 0
    mismatches = []

    for email, true_label in dataset:
        result = analyze_email(email)
        predicted_phishing = result.verdict in ("SUSPICIOUS", "MALICIOUS")
        actually_phishing = (true_label == "PHISHING")

        if predicted_phishing and actually_phishing:
            tp += 1
        elif not predicted_phishing and not actually_phishing:
            tn += 1
        elif predicted_phishing and not actually_phishing:
            fp += 1
            mismatches.append((email.subject or email.body[:40], "FALSE POSITIVE", result.verdict))
        elif not predicted_phishing and actually_phishing:
            fn += 1
            mismatches.append((email.subject or email.body[:40], "FALSE NEGATIVE", result.verdict))

    bench = BenchmarkResult(tp, tn, fp, fn)

    if verbose:
        print_benchmark_report(bench, mismatches, total=len(dataset))

    return bench


def print_benchmark_report(bench: BenchmarkResult, mismatches, total):
    print("\n" + "=" * 60)
    print("  PHISHING DETECTOR — ACCURACY BENCHMARK")
    print("=" * 60)
    print(f"  Dataset size: {total} labeled emails\n")

    print("  Confusion Matrix:")
    print(f"  {'':18}| Predicted PHISHING | Predicted SAFE")
    print(f"  {'Actual PHISHING':18}| {bench.true_positive:^19} | {bench.false_negative:^14}")
    print(f"  {'Actual SAFE':18}| {bench.false_positive:^19} | {bench.true_negative:^14}")

    print(f"\n  Accuracy:  {bench.accuracy*100:5.1f}%   (overall correct rate)")
    print(f"  Precision: {bench.precision*100:5.1f}%   (of flagged emails, % truly malicious)")
    print(f"  Recall:    {bench.recall*100:5.1f}%   (of real phishing emails, % caught)")
    print(f"  F1 Score:  {bench.f1_score*100:5.1f}%   (balance of precision & recall)")

    if mismatches:
        print("\n  Mismatches to investigate:")
        for subject, error_type, verdict in mismatches:
            print(f"    [{error_type}] \"{subject}\" -> predicted {verdict}")
    else:
        print("\n  No mismatches — perfect score on this dataset!")

    print("=" * 60 + "\n")


if __name__ == "__main__":
    run_benchmark()