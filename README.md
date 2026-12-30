# Enterprise IAM Password Analyzer

## 📌 Project Overview
A Python-based CLI tool designed to evaluate password strength against modern enterprise Identity and Access Management (IAM) standards. Unlike basic validators, this tool calculates the mathematical **entropy** of a password to determine its resilience against AI-driven brute-force and credential-stuffing attacks.

## 🎯 Key Features
- **IAM Complexity Validation:** Checks passwords against NIST-aligned enterprise policies (minimum 12 characters, mixed character sets).
- **Mathematical Entropy Calculation:** Computes the exact bits of entropy using the formula $E = L \times \log_2(R)$, providing a quantitative security score.
- **Risk Assessment & Recommendations:** Outputs actionable IAM policy recommendations based on the calculated entropy threshold (Standard vs. Privileged accounts).

## 🛠️ Tech Stack
- **Language:** Python 3.14.10
- **Libraries:** `math`, `re` (Regular Expressions), `string`

## 🚀 How to Run
1. Clone the repository:
   ```bash
   git clone https://github.com/abhimanyukokkarnikal/iam-password-analyzer.git
   cd iam-password-analyzer
   python main.py