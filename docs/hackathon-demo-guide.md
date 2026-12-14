# VeriSafe Hackathon Demonstration Guide

**Time required:** ~4 minutes

## 1. Opening Pitch (30 seconds)
- Start on the **Home** page (`http://localhost:3000`).
- Highlight the calm, student-friendly warm off-white and sage-green interface — intentionally designed to be clear and trustworthy rather than an intimidating dark security dashboard.
- State the core message: **"Check Before You Click. Verify Before You Apply."**

## 2. Live Demo: QR Code Safety Check (90 seconds)
1. Click **Start Scanning QR**.
2. Show the three input modes: **Live Camera** (with camera selector), **Upload Image** (drag-and-drop), and **Manual URL / Text**.
3. Click **Sample: IP + Phishing** or **Sample: Impersonation**.
   - Point out that VeriSafe extracts the raw payload safely without ever opening it.
   - Expand **Technical Breakdown & Scoring Weights** to show exact protocol, domain, punycode, redirect parameter, and weight transparency.
4. Click **Sample: Plain Text** to show how non-URL payloads are displayed safely as plain text.
5. Demonstrate **Trusted QR Reference**:
   - Save a campus portal URL in **Trusted QR** (e.g., `https://payments.university.edu/fees`).
   - Return to **QR Check**, select that reference in the comparison dropdown, and scan `https://evil-mirror.example/pay` to trigger the mismatch warning.

## 3. Live Demo: Internship Scam Detector (90 seconds)
1. Navigate to **Internship Check**.
2. Click **Sample: Genuine-Looking** to show a Low Risk assessment (`0–29`), positive signals, and the **What VeriSafe Could Not Verify** section (demonstrating intellectual honesty).
3. Click **Sample: Registration Fee Scam** or **Sample: Urgent + ID Request**.
   - Show how each triggered indicator explains **why it matters** (registration fees, compulsory training, urgency, Gmail recruiter, Aadhaar/PAN request).
   - Point out the disclaimer that the score is a risk assessment, never a fraud probability.

## 4. History & Safety Education (30 seconds)
- Open **History** to demonstrate search, filtering by module and risk category, and viewing an individual record modal.
- Briefly show **Safety Guide** for student education and privacy boundaries.
