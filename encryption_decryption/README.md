# 🔐 Cryptography Lab — DecodeLabs Project 2

An interactive, browser-based cryptography teaching tool built for the DecodeLabs Cyber Security Internship (Batch 2026), extended well beyond the original brief to cover classical cryptography, modern encryption standards, real-world security failures, and active-recall learning.


## What's inside

### 📜 Classical Cryptography
The original assignment — a fully interactive Caesar Cipher:
- Live encryption with an adjustable shift key (1–25)
- Decryption with verification
- A 25-key brute-force attack demo that auto-highlights likely plaintext, demonstrating why the cipher is broken by modern standards
- A 3-question quiz testing understanding of symmetric encryption, key-space size, and frequency analysis

### ⚡ Modern Cryptography
Real, working cryptography using the browser's native **Web Crypto API** — not a simulation:
- **AES-256-GCM** — generate a real 256-bit key, encrypt, and decrypt with authentication. Tampered ciphertext is detected and rejected automatically.
- **RSA-2048** — generate a real public/private keypair, encrypt with the public key, decrypt with the private key
- **SHA-256** — one-way hashing with a live "avalanche effect" demo showing how a single changed character scrambles the entire output
- **Comparison table** — side-by-side breakdown of all algorithms and how they work together in real-world HTTPS
- A short quiz after each algorithm, testing the *why* behind each design choice (e.g. why GCM needs a fresh IV every time, why RSA can't encrypt large payloads, why hashing isn't encryption)

### ⏱️ Crack-Time Calculator
A real-math tool, not a guess: pick an algorithm (Caesar / AES-128 / AES-256 / AES-256 under a theoretical quantum attack) and an attacker's speed (laptop → "every computer on Earth combined"), and see exactly how long brute-forcing it would take. AES-256 against a trillion-key-per-second cluster comes out to roughly **10⁵⁷ years** — about 10⁴⁷ times the age of the universe. Includes an accurate explanation of Grover's algorithm and why it still doesn't make AES-256 crackable.

### 🩸 Real Breach Case Study — Heartbleed (CVE-2014-0160)
A researched, fact-checked walkthrough of one of the most significant cryptographic-adjacent vulnerabilities in internet history:
- The actual vulnerable code pattern (a missing bounds check before `memcpy`)
- How attackers leaked up to 64KB of server memory per request, including private keys and credentials
- The core lesson: **the cryptography itself was never broken** — the implementation around it failed, which is precisely why strong algorithms alone don't guarantee security

### 🧠 Interactive Quizzes
Every topic — Caesar, AES, RSA, SHA-256, and Heartbleed — ends with a short multiple-choice quiz designed to test understanding rather than vocabulary recall. Each quiz includes:
- Immediate feedback with a plain-language explanation for every answer (right or wrong)
- Visual progress tracking per question
- A final score with a tiered message (Mastered / Proficient / Keep Learning)
- Unlimited retakes

## Tech

Pure HTML/CSS/JavaScript. No frameworks, no build step, no backend, no dependencies.
All cryptographic operations run client-side via `crypto.subtle` (Web Crypto API), which is a native, audited browser implementation — none of the actual encryption logic is hand-rolled. All crack-time math uses logarithmic arithmetic to stay accurate at scales (2²⁵⁶) far beyond standard floating-point precision.

## Run it locally

Just open `index.html` in any modern browser. No installation needed.

## Author

This project was built as part of the DecodeLabs Industrial Training Kit — Cybersecurity Track, Batch 2026.