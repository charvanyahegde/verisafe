# VeriSafe Privacy & Security Policy

## Core Privacy Commitments

1. **Local-First Processing**
   - QR URL analysis and internship scam checks run directly in your browser using deterministic rules.
   - No scanned URLs or internship descriptions are sent to external third-party servers by default.

2. **No Automatic Execution or Navigation**
   - Scanned QR destinations are never opened automatically in a browser tab or external app.
   - Plain-text QR payloads and URLs are rendered using safe `textContent` DOM nodes, preventing script injection.

3. **Minimal Local Storage**
   - Check history and Trusted QR References are stored only in your browser's `localStorage`.
   - History records store concise non-sensitive summaries and risk indicators rather than full raw personal contact fields.
   - Users can clear all history or delete any Trusted QR Reference at any time.
   - If `localStorage` is disabled or full, VeriSafe notifies the user and continues operating in memory for the current session.

4. **Backend API Key Isolation & Consent**
   - Optional external reputation lookups are proxied exclusively through `backend/routes/analysis.js` using server-side environment variables (`REPUTATION_API_URL`, `REPUTATION_API_KEY`).
   - External lookups are skipped unless the user explicitly checks the consent option.
   - If the external provider or network is unavailable, VeriSafe automatically completes local analysis.

5. **Honest Boundaries**
   - VeriSafe provides **risk assessments**, not guarantees of safety or proof of fraud.
   - VeriSafe does not claim to verify corporate registration or detect physical QR sticker tampering without a previously saved Trusted QR Reference.
