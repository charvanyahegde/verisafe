# VeriSafe Testing Documentation

## Automated Test Suites

VeriSafe includes 27 automated tests across three suites in `tests/`:

1. **QR Module Tests (`tests/qr-tests.js`) — 13 tests**
   - Normal HTTPS URL (Low Risk, positive signals)
   - Plain HTTP URL (flagged without over-escalating)
   - URL shortener (`bit.ly`)
   - Suspicious action keywords (`kyc`, `login`, `otp`)
   - IP-based destination (`http://198.51.100.42/...`)
   - Brand impersonation, punycode (`xn--`), excessive subdomains, and redirect parameter
   - Plain-text QR safe display
   - Dangerous executable URI (`javascript:`)
   - Empty / invalid input handling
   - Trusted QR Reference mismatch warning
   - Trusted QR Reference match confirmation
   - Configurable scoring weights override
   - Single isolated weak/high indicator cap verification

2. **Internship Module Tests (`tests/internship-tests.js`) — 9 tests**
   - Genuine-looking internship description (Low Risk)
   - Registration fees + free email (High Risk)
   - Unrealistic stipend offer
   - Guaranteed selection without interview + compulsory training fee
   - Disposable recruiter email domain (`mailinator.com`)
   - Missing company information
   - Urgent payment request + sensitive ID harvesting (Aadhaar/PAN/deposit)
   - Incomplete / vague job description
   - Empty description & invalid email validation errors

3. **Express Backend API Tests (`tests/run-all.js`) — 5 tests**
   - `GET /api/health` returns `200 OK` and security headers
   - `POST /api/analyze/qr` runs local analysis without external transmission
   - `POST /api/analyze/qr` rejects empty payload with `400`
   - `POST /api/analyze/internship` evaluates scam indicators
   - `POST /api/analyze/internship` rejects invalid email with `400`

### Running Tests
```bash
cd verisafe
npm test
```

## Manual UI & Browser Checklist

- **Camera Scanning**: Open **QR Check → Live Camera**, verify camera dropdown populates, grant permission, scan a sample QR code, confirm payload appears without opening any tab. Test denying camera permission to verify the recovery message.
- **Image Upload**: Switch to **Upload Image**, drag-and-drop a valid PNG QR code and an invalid non-QR photo to verify both decoding and error handling.
- **Trusted QR Reference**: Save a destination in **Trusted QR**, select it in **QR Check**, scan a different URL, and verify the mismatch alert appears.
- **History & Storage Fallback**: Run checks, filter by type/risk and search in **History**, open the detail modal, and test clearing history.
