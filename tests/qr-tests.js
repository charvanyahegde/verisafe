const assert = require('assert');
const QRAnalyser = require('../frontend/js/qr-analyser.js');
const RiskEngine = require('../frontend/js/risk-engine.js');

function runQRTests() {
  let passed = 0;

  function test(name, fn) {
    fn();
    passed += 1;
    console.log(`  [PASS] ${name}`);
  }

  console.log('Running VeriSafe QR Module Tests...');

  test('1. Normal HTTPS URL scores Low Risk with positive signals', () => {
    const res = QRAnalyser.analyzeQRContent('https://careers.microsoft.com/students/us/en');
    assert.strictEqual(res.riskLevel, 'low');
    assert.ok(res.riskScore <= 29, `Expected <=29, got ${res.riskScore}`);
    assert.strictEqual(res.technicalDetails.protocol, 'https:');
    assert.strictEqual(res.technicalDetails.domain, 'careers.microsoft.com');
    assert.ok(res.positiveSignals.length > 0);
  });

  test('2. Plain HTTP URL flags unencrypted HTTP without over-escalating to High Risk', () => {
    const res = QRAnalyser.analyzeQRContent('http://campus-portal.example.edu/schedule');
    assert.ok(res.detectedIssues.some((i) => i.id === 'qr_insecure_http'));
    assert.strictEqual(res.riskLevel, 'low', 'Single weak HTTP indicator should stay Low Risk');
  });

  test('3. Shortened URL is detected and flagged', () => {
    const res = QRAnalyser.analyzeQRContent('https://bit.ly/3xCampusVerify');
    assert.ok(res.detectedIssues.some((i) => i.id === 'qr_url_shortener'));
    assert.strictEqual(res.technicalDetails.isUrlShortener, true);
    assert.ok(res.riskScore > 0 && res.riskScore < 60);
  });

  test('4. Suspicious keywords combined with risky structure are detected', () => {
    const res = QRAnalyser.analyzeQRContent('http://account-verify.example.xyz/kyc/login/otp');
    assert.ok(res.detectedIssues.some((i) => i.id === 'qr_suspicious_keywords'));
    assert.ok(res.detectedIssues.some((i) => i.id === 'qr_insecure_http'));
    assert.ok(res.riskScore >= 30);
  });

  test('5. IP-based destination is detected cleanly', () => {
    const res = QRAnalyser.analyzeQRContent('http://198.51.100.42/login/verify');
    assert.ok(res.detectedIssues.some((i) => i.id === 'qr_ip_address'));
    assert.strictEqual(res.technicalDetails.isIpDestination, true);
    assert.strictEqual(res.riskLevel, 'high');
  });

  test('6. Misleading domain / brand impersonation / punycode / redirect are detected', () => {
    const res = QRAnalyser.analyzeQRContent(
      'https://paypa1.verify.account.xn--p1ai/login?redirect=https%3A%2F%2Fevil.example'
    );
    const ids = res.detectedIssues.map((i) => i.id);
    assert.ok(ids.includes('qr_brand_impersonation'));
    assert.ok(ids.includes('qr_punycode_homograph'));
    assert.ok(ids.includes('qr_excessive_subdomains'));
    assert.ok(ids.includes('qr_redirect_param'));
    assert.strictEqual(res.riskLevel, 'high');
  });

  test('7. Plain-text QR is displayed safely without URL execution', () => {
    const payload = 'Campus Library WiFi: Guest-2F | Password rotates daily <script>alert(1)</script>';
    const res = QRAnalyser.analyzeQRContent(payload);
    assert.strictEqual(res.technicalDetails.contentType, 'Plain Text');
    assert.strictEqual(res.riskLevel, 'low');
    assert.strictEqual(res.technicalDetails.rawContent, payload);
  });

  test('8. Dangerous executable URI scheme (javascript:) is blocked/flagged', () => {
    const res = QRAnalyser.analyzeQRContent('javascript:alert(document.cookie)');
    assert.ok(res.detectedIssues.some((i) => i.id === 'qr_unsafe_scheme'));
    assert.strictEqual(res.technicalDetails.contentType, 'Unsafe URI');
  });

  test('9. Empty / invalid input returns clear error without crashing', () => {
    const res = QRAnalyser.analyzeQRContent('   ');
    assert.ok(res.error);
  });

  test('10. Trusted destination mismatch triggers explicit warning', () => {
    const res = QRAnalyser.analyzeQRContent('https://evil-mirror.example/pay', {
      trustedReference: {
        label: 'Campus Fee Portal',
        destination: 'https://payments.university.edu/pay'
      }
    });
    assert.ok(res.detectedIssues.some((i) => i.id === 'qr_trusted_mismatch'));
    assert.strictEqual(res.technicalDetails.trustedReferenceComparison.matched, false);
  });

  test('11. Trusted destination match produces positive confirmation', () => {
    const res = QRAnalyser.analyzeQRContent('https://payments.university.edu/pay', {
      trustedReference: {
        label: 'Campus Fee Portal',
        destination: 'https://payments.university.edu/pay'
      }
    });
    assert.strictEqual(res.technicalDetails.trustedReferenceComparison.matched, true);
    assert.ok(res.positiveSignals.some((s) => s.title.includes('Matches saved Trusted Reference')));
  });

  test('12. Configurable scoring weights override defaults cleanly', () => {
    const res = QRAnalyser.analyzeQRContent('https://bit.ly/demo-link', {
      scoringConfig: {
        weights: { qr_url_shortener: 28 }
      }
    });
    assert.strictEqual(res.riskScore, 28);
  });

  test('13. Single isolated indicator never auto-escalates to High Risk', () => {
    const singleHigh = RiskEngine.computeRiskScore([
      { id: 'qr_unsafe_scheme', title: 'Unsafe URI', severity: 'high' }
    ]);
    assert.ok(singleHigh.score < 60, `Expected < 60 for single indicator, got ${singleHigh.score}`);
    assert.strictEqual(singleHigh.singleIndicatorCapped, true);

    const singleWeak = RiskEngine.computeRiskScore(
      [{ id: 'qr_insecure_http', title: 'HTTP', severity: 'low' }],
      { weights: { qr_insecure_http: 45 } }
    );
    assert.ok(singleWeak.score <= 24, `Expected <= 24 for single weak indicator, got ${singleWeak.score}`);
    assert.strictEqual(singleWeak.singleIndicatorCapped, true);
  });

  console.log(`QR Tests Completed: ${passed} passed.\n`);
  return passed;
}

if (require.main === module) {
  runQRTests();
}

module.exports = { runQRTests };
