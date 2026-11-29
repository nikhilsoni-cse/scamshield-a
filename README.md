# ScamShield AI - Scam & Phishing Checker (hackathon prototype)

Pause. Scan. Stay safe. Paste a suspicious URL, SMS or email and get a risk score, the reasons, and a safe next step.

**Honest label:** the analysis is a transparent, weighted **rule-based demo engine**. It is not a trained or verified AI model, and results are preliminary indicators, not proof of fraud. A low score never means "guaranteed safe".

## Run it
No installs, no API keys, no server.
1. Unzip the folder.
2. Double-click `index.html` (any modern browser).
3. Optional tests: `node tests/engine.test.js` (Node 16+).

## Project structure
```
scamshield-ai/
├── index.html          App shell, navigation, Content-Security-Policy (connect-src 'none')
├── css/styles.css      Dark navy theme, glassmorphism, responsive layout
├── js/engine.js        Analysis engine (pure functions, no DOM, no network)
├── js/app.js           UI: views, loading animation, charts, LocalStorage history
├── tests/engine.test.js  Logic tests for all sample cases and error handling
└── README.md
```

## Architecture
- **UI layer (`app.js`)** reads input, calls the engine, renders gauge, indicators, highlights and recommendations. All user text is HTML-escaped before display.
- **Engine (`engine.js`)**: `analyzeURL` parses the link as text with `new URL()` (never fetched or opened) and adds weighted indicators: IP host (30), brand impersonation (30), look-alike characters (25), URL shortener (20), "@" trick (20), abused TLD (15), keywords (8 each, max 32), no HTTPS (10), many subdomains (10), many hyphens (10), long URL (5). `analyzeText` runs weighted rules for urgency, threats, fake rewards, OTP/PIN requests, payment demands, impersonation, sensitive-info requests, generic greetings and attachments (email only), plus any links found (scored with `analyzeURL`). Four or more signals add a +10 combination bonus. Phrases like "do not share your OTP" are neutralised so safety warnings are not flagged.
- **Score:** sum of weights, capped at 100. 0-24 SAFE, 25-54 SUSPICIOUS, 55-100 HIGH RISK. "SAFE" always comes with "not a guarantee" wording.
- **Storage:** LocalStorage key `scamshield_history_v1`, last 50 scans, only a 70-character preview is saved.
- **Privacy:** no `fetch`, no external scripts or fonts, and a CSP that blocks network connections.

## Sample test cases (also available as one-click chips in the app)
| Type | Input | Expected | Score |
|---|---|---|---|
| URL | `https://www.wikipedia.org` | SAFE | 0 |
| URL | `http://secure-bankverify.example/login` | SUSPICIOUS | 42 |
| URL | `http://paytm-kyc-update.top/login` | HIGH RISK | 89 |
| SMS | Order delivery update text | SAFE | 0 |
| SMS | `Congratulations! You have won a cashback reward. Claim now.` | SUSPICIOUS | 25 |
| SMS | `URGENT: Your account will be blocked today. Update KYC at http://bank-kyc.example` | HIGH RISK | 76 |
| Email | Internal meeting reschedule | SAFE | 0 |
| Email | `Dear customer, your Amazon order needs attention. Please confirm your details...` | SUSPICIOUS | 50 |
| Email | Urgent suspension + password/card request + `sbi-secure-login.top` link | HIGH RISK | 100 |

Error cases tested: empty input, `javascript:` URLs, spaces in URL, text without a domain, too-short and too-long messages.

## Demo flow (about 5 minutes)
1. **Dashboard (30 s):** click **Run sample scans** to fill the stats, donut chart and recent activity.
2. **URL Scanner (60 s):** load "High risk", click Analyze. Point to the loading steps, score gauge, then each indicator with its weight.
3. **SMS Scanner (60 s):** load "High risk". Show highlighted warning words and the safe recommendations.
4. **Contrast check (30 s):** scan the "Safe" sample to show it does not flag everything, and read the "not a guarantee" note.
5. **Email Scanner (45 s):** load "Suspicious" and explain the generic greeting and sensitive-info signals.
6. **History + Tips (45 s):** show saved scans, **Clear history**, then Security Tips (OTP, UPI, phishing, passwords).
7. **Close (30 s):** be upfront that this is a rules engine today, then show the roadmap below.

## Limitations (say these to judges)
Rules catch known patterns and miss new tricks. Accuracy has not been measured against a labelled dataset. Brand and keyword lists are small and India-focused. Hindi and other languages are not supported yet.

## Future scope
- **Real AI analysis:** send only the minimum needed text, with user consent, to an LLM API (for example Claude) for language-based scam classification and plain-language explanations. Keep these rules as the explainable layer on top, and ask the model for structured JSON that is validated before display.
- **Threat intelligence:** check domains against Google Safe Browsing, PhishTank/OpenPhish feeds, URLhaus and WHOIS domain-age data through a small backend proxy that holds the API keys. Send only the domain, never the full message.
- **Product:** browser extension, mobile app, Hindi and regional-language support, a labelled test set to measure precision and recall, and user research with students, families and small businesses.
- **Safety:** rate limiting, consent screen before any data leaves the device, and wording that never says "safe", only "no known warning signs".
