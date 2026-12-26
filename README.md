# ScamShield AI

A lightweight, API-key-free, browser-based fraud-warning prototype. The deployed Vercel site is built as a static page and runs its checks locally in the browser.

## Features

- Scan pasted WhatsApp/SMS messages, emails, URLs, and copied document text.
- Hindi and English warning patterns.
- Fraud indicators for banking/UPI/KYC, phishing and suspicious links, jobs, loans, investment promises, delivery/customs messages, government-benefit claims, tech-support/remote-access requests, prizes, and impersonation.
- Upload supported text-based files: `.txt`, `.eml`, `.html`, `.csv`, and `.json`.
- Risk-indicator score, detected signals, and practical safety guidance.
- No API key required. Links are not opened or fetched.

## Run locally

No build step or package installation is required. Clone/download the repository and open `index.html` in a modern browser. You can also serve the folder using any static web server.

## Limitations

This is a rule-based warning prototype, not an antivirus, official fraud database, bank verification service, or guarantee. It can miss new or disguised scams and may flag legitimate messages. It does not automatically monitor WhatsApp/SMS, block calls or messages, inspect PDF/DOCX/image attachments, verify sender identity, or fetch websites. For unsupported documents, extract their text and paste it into the scanner.

## Live deployment

https://scamshield-ai-aditya-sharma121.vercel.app
