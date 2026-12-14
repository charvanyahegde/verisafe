# VeriSafe Architecture

VeriSafe uses a **local-first, isomorphic analysis architecture**. The core rule-based engines (`risk-engine.js`, `qr-analyser.js`, and `internship-analyser.js`) are written as universal modules that run identically inside the browser and inside the Node.js/Express backend.

## Component Diagram

```mermaid
flowchart TD
    User["User (Student / Everyday User)"] --> UI["Web UI (index.html + style.css + components.css)"]

    subgraph Frontend["Browser Runtime (Local-First)"]
        UI --> Nav["navigation.js"]
        UI --> Scanner["qr-scanner.js (html5-qrcode)"]
        UI --> History["history.js (localStorage)"]
        UI --> Refs["trusted-references.js (localStorage)"]
        UI --> App["app.js (Unified Result Renderer)"]

        App --> QRMod["qr-analyser.js"]
        App --> IntMod["internship-analyser.js"]
        QRMod --> Engine["risk-engine.js (Weights, Caps, Explanations)"]
        IntMod --> Engine
    end

    subgraph Backend["Node.js + Express Backend"]
        Server["server.js (Static Host + Security Headers)"]
        Routes["routes/analysis.js (/api/analyze/*)"]
        Server --> Routes
        Routes --> QRMod
        Routes --> IntMod
        Routes -. "Opt-in Only + Env Keys" .-> ExtAPI["Optional External Reputation API"]
    end

    App -. "Optional Opt-In Consent" .-> Routes
```

## Module Responsibilities

1. **Common Risk Engine (`frontend/js/risk-engine.js`)**
   - Stores configurable indicator weights (`DEFAULT_CONFIG.weights`) and risk thresholds (`0–29`, `30–59`, `60–100`).
   - Enforces single-indicator caps (`singleWeakIndicatorMax` and `singleIndicatorMax`) so one isolated weak clue never produces a High Risk label.
   - Generates uniform result payloads containing `riskScore`, `riskCategory`, `detectedIssues`, `positiveSignals`, `explanation`, `recommendedNextSteps`, `evidence`, and `technicalDetails`.

2. **QR Analyser (`frontend/js/qr-analyser.js`)**
   - Safely classifies payloads (`url`, `url_inferred_scheme`, `upi`, `plain_text`, `dangerous_uri`, `malformed_url`) without executing or fetching external links.
   - Inspects protocol, IPv4/IPv6 hosts, URL shorteners, subdomain depth, punycode (`xn--`) and Unicode homographs, brand impersonation tokens, suspicious keywords, redirect query parameters, percent-encoding anomalies, and Trusted QR Reference mismatches.

3. **Internship Analyser (`frontend/js/internship-analyser.js`)**
   - Validates input completeness and email syntax.
   - Checks 14 scam patterns including registration fees, compulsory training fees, security deposits, unrealistic stipends, guaranteed selection, urgency pressure, free/disposable/mismatched recruiter email domains, missing company info, vague descriptions, sensitive ID/OTP harvesting, suspicious links, spam formatting, and unclear contact details.
   - Separates locally verified syntax checks, user-provided claims, heuristic warning signs, and unverified facts.

4. **Express Backend (`backend/server.js` & `backend/routes/analysis.js`)**
   - Serves the frontend and local `html5-qrcode.min.js` offline bundle.
   - Applies defensive headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`).
   - Provides `/api/health`, `/api/analyze/qr`, and `/api/analyze/internship` with request size limits and input validation.
