# VeriSafe — Your Digital Trust Companion

**Check Before You Click. Verify Before You Apply.**

VeriSafe is a full-stack cybersecurity and digital safety web application designed for college students, freshers, and everyday internet users. It integrates two transparent, rule-based risk assessment modules into one calm, approachable workspace:

1. **QR Code Safety Check** — Inspects live camera scans, uploaded QR images, or manual URLs/text payloads before your browser ever opens the destination.
2. **Internship Scam Detector** — Evaluates internship posts, recruiter emails, stipends, application links, and fee requests across 14 transparent heuristic indicators.

> **Important Note:** All VeriSafe results are structured **risk assessments**, not guarantees of safety or legal proof of fraud.

---

## Key Features

- **Unified Common Risk Engine**: Shared configurable weights, warning generation, and plain-language explanations (`0–29 Low Risk`, `30–59 Medium Risk`, `60–100 High Risk`) with safeguards against assigning High Risk from a single weak indicator.
- **Offline-Capable QR Scanning**: Powered locally by `html5-qrcode` (served directly from `/vendor/html5-qrcode.min.js`) with camera selection, image drag-and-drop, and safe plain-text rendering.
- **Trusted QR References**: Save verified QR destinations locally and compare new scans to catch altered links.
- **14 Internship Fraud Checks**: Detects registration fees, compulsory training fees, security deposits, unrealistic stipends, guaranteed selection, urgency pressure, suspicious/free email domains, missing company details, vague descriptions, sensitive ID requests, suspicious URLs, template spam, and unclear contacts.
- **Privacy-First Architecture**: Runs locally in the browser by default; stores non-sensitive summaries in `localStorage`; never opens scanned URLs automatically; keeps optional external API keys strictly on the backend.

---

## Project Structure

```text
verisafe/
├── index.html                     # Single-page application shell
├── package.json                   # Dependencies and scripts
├── README.md                      # Setup and overview
├── .gitignore
├── assets/
│   └── icons/
│       └── verisafe-logo.svg      # VeriSafe brand mark
├── frontend/
│   ├── css/
│   │   ├── style.css              # Design tokens, layout, responsive shell
│   │   └── components.css         # Cards, forms, results, badges, modals
│   └── js/
│       ├── risk-engine.js         # Shared scoring, classification & explanation engine
│       ├── qr-analyser.js         # QR payload parser & URL heuristic checks
│       ├── internship-analyser.js # 14-point internship scam detection rules
│       ├── qr-scanner.js          # html5-qrcode camera & image upload wrapper
│       ├── history.js             # Local history storage & filtering
│       ├── trusted-references.js  # Trusted QR reference CRUD store
│       ├── navigation.js          # Page & mobile navigation controller
│       └── app.js                 # UI event wiring & unified result renderer
├── backend/
│   ├── server.js                  # Express static host & security headers
│   └── routes/
│       └── analysis.js            # /api/health, /api/analyze/qr, /api/analyze/internship
├── tests/
│   ├── qr-tests.js                # 13 QR module tests
│   ├── internship-tests.js        # 9 internship module tests
│   └── run-all.js                 # Combined runner including Express API tests
└── docs/
    ├── architecture.md            # System architecture & Mermaid diagram
    ├── testing.md                 # Automated & manual verification guide
    ├── privacy.md                 # Privacy & security boundaries
    └── hackathon-demo-guide.md    # Live walkthrough script
```

---

## Setup & Running Locally

### Prerequisites
- **Node.js** v18 or higher (tested on Node v22.14.0)
- **npm**

### 1. Install Dependencies
```bash
cd verisafe
npm install
```

### 2. Start the Server
```bash
npm start
```
Then open `http://localhost:3000` in your browser.

### 3. Run Automated Tests
```bash
npm test
```
Or run individual suites:
```bash
npm run test:qr
npm run test:internship
```

### 4. Optional Backend Reputation Proxy
By default, VeriSafe performs 100% of analysis locally without sending data to third parties. If you wish to connect an optional URL reputation provider on the backend:

```bash
# Example environment variables (never put API keys in frontend code)
PORT=3000
REPUTATION_API_URL=https://your-provider.example/v1/check
REPUTATION_API_KEY=your-secret-key
```
Users must still explicitly opt in via the consent checkbox in the QR Check UI. If the service is offline or unconfigured, VeriSafe seamlessly completes the local assessment.

---

## Documentation
- [Architecture Overview](docs/architecture.md)
- [Testing Guide](docs/testing.md)
- [Privacy & Security Boundaries](docs/privacy.md)
- [Hackathon Demonstration Guide](docs/hackathon-demo-guide.md)
