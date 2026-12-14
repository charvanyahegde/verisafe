const assert = require('assert');
const { Readable, PassThrough } = require('stream');
const http = require('http');
const app = require('../backend/server.js');
const { runQRTests } = require('./qr-tests.js');
const { runInternshipTests } = require('./internship-tests.js');
const { runCompanyVerificationTests } = require('./company-verification-tests.js');
const { runBrandVerificationTests } = require('./brand-verification-tests.js');

/**
 * Invokes the real Express application pipeline in-memory without binding a TCP port,
 * allowing API tests to run reliably in restricted/sandboxed environments.
 */
function invokeExpress(method, url, body) {
  return new Promise((resolve, reject) => {
    const rawBody = body ? JSON.stringify(body) : '';
    const req = new Readable({
      read() {
        if (rawBody) this.push(rawBody);
        this.push(null);
      }
    });

    req.method = method;
    req.url = url;
    req.originalUrl = url;
    req.headers = {
      'content-type': 'application/json',
      ...(rawBody ? { 'content-length': String(Buffer.byteLength(rawBody)) } : {})
    };
    const mockSocket = new PassThrough();
    req.connection = mockSocket;
    req.socket = mockSocket;

    const res = new http.ServerResponse(req);
    const chunks = [];
    res.assignSocket(mockSocket);
    res.write = function (chunk) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      return true;
    };
    res.end = function (chunk) {
      if (chunk) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const text = Buffer.concat(chunks).toString('utf8');
      let parsed = text;
      try {
        parsed = JSON.parse(text);
      } catch (e) {}
      resolve({
        status: res.statusCode,
        headers: res.getHeaders(),
        body: parsed
      });
    };

    app.handle(req, res, (err) => {
      if (err) reject(err);
      else resolve({ status: res.statusCode || 404, headers: res.getHeaders(), body: null });
    });
  });
}

async function runApiTests() {
  console.log('Running VeriSafe Express Backend API Tests...');
  let passed = 0;

  const health = await invokeExpress('GET', '/api/health');
  assert.strictEqual(health.status, 200);
  assert.strictEqual(health.body.status, 'ok');
  assert.strictEqual(health.headers['x-content-type-options'], 'nosniff');
  passed += 1;
  console.log('  [PASS] GET /api/health returns 200 OK with security headers');

  const qrOk = await invokeExpress('POST', '/api/analyze/qr', {
    content: 'https://bit.ly/sample-check',
    allowExternalCheck: false
  });
  assert.strictEqual(qrOk.status, 200);
  assert.ok(qrOk.body.detectedIssues.some((i) => i.id === 'qr_url_shortener'));
  assert.strictEqual(qrOk.body.externalReputation.checked, false);
  passed += 1;
  console.log('  [PASS] POST /api/analyze/qr analyses payload locally without external calls');

  const qrBad = await invokeExpress('POST', '/api/analyze/qr', { content: '   ' });
  assert.strictEqual(qrBad.status, 400);
  assert.ok(qrBad.body.error);
  passed += 1;
  console.log('  [PASS] POST /api/analyze/qr rejects empty content with 400');

  const intOk = await invokeExpress('POST', '/api/analyze/internship', {
    description: 'Pay ₹500 registration fee for guaranteed internship without interview!',
    recruiterEmail: 'hr@gmail.com'
  });
  assert.strictEqual(intOk.status, 200);
  assert.strictEqual(intOk.body.riskLevel, 'high');
  passed += 1;
  console.log('  [PASS] POST /api/analyze/internship detects scam indicators');

  const intBad = await invokeExpress('POST', '/api/analyze/internship', {
    description: 'Valid role',
    recruiterEmail: 'bad-email'
  });
  assert.strictEqual(intBad.status, 400);
  passed += 1;
  console.log('  [PASS] POST /api/analyze/internship rejects invalid recruiter email with 400');

  const compSearchBad = await invokeExpress('GET', '/api/company/search?q=');
  assert.strictEqual(compSearchBad.status, 400);
  passed += 1;
  console.log('  [PASS] GET /api/company/search rejects empty query with 400');

  const verifyBad = await invokeExpress('POST', '/api/verify/internship', {});
  assert.strictEqual(verifyBad.status, 400);
  passed += 1;
  console.log('  [PASS] POST /api/verify/internship rejects empty payload with 400');

  const brandSearchBad = await invokeExpress('GET', '/api/brand/search?q=');
  assert.strictEqual(brandSearchBad.status, 400);
  passed += 1;
  console.log('  [PASS] GET /api/brand/search rejects empty query with 400');

  const brandVerifyBad = await invokeExpress('POST', '/api/verify/brand', {});
  assert.strictEqual(brandVerifyBad.status, 400);
  passed += 1;
  console.log('  [PASS] POST /api/verify/brand rejects empty payload with 400');

  console.log(`Backend API Tests Completed: ${passed} passed.\n`);
  return passed;
}

(async () => {
  try {
    const qrCount = runQRTests();
    const intCount = runInternshipTests();
    const compCount = await runCompanyVerificationTests();
    const brandCount = await runBrandVerificationTests();
    const apiCount = await runApiTests();
    console.log(`ALL VERISAFE TESTS PASSED (${qrCount + intCount + compCount + brandCount + apiCount} total tests).`);
  } catch (err) {
    console.error('TEST FAILURE:', err);
    process.exit(1);
  }
})();
