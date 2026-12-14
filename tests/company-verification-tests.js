const assert = require('assert');
const NetworkUtils = require('../backend/services/networkUtils');
const RecruiterVerifier = require('../backend/services/recruiterVerifier');
const CompanyVerificationService = require('../backend/services/companyVerificationService');
const { createRateLimiter } = require('../backend/middleware/rateLimiter');

async function runCompanyVerificationTests() {
  let passed = 0;

  async function test(name, fn) {
    await fn();
    passed += 1;
    console.log(`  [PASS] ${name}`);
  }

  console.log('Running VeriSafe Company Verification Engine Tests...');

  await test('1. SSRF guard blocks localhost, loopback, and private IPv4/IPv6 ranges', async () => {
    assert.strictEqual(NetworkUtils.isPrivateOrReservedIp('127.0.0.1'), true);
    assert.strictEqual(NetworkUtils.isPrivateOrReservedIp('10.0.0.5'), true);
    assert.strictEqual(NetworkUtils.isPrivateOrReservedIp('192.168.1.10'), true);
    assert.strictEqual(NetworkUtils.isPrivateOrReservedIp('169.254.169.254'), true);
    assert.strictEqual(NetworkUtils.isPrivateOrReservedIp('::1'), true);
    assert.strictEqual(NetworkUtils.isPrivateOrReservedIp('93.184.216.34'), false);

    const localCheck = await NetworkUtils.validatePublicHttpUrl('http://localhost:3000');
    assert.strictEqual(localCheck.ok, false);
  });

  await test('2. Recruiter verifier distinguishes official domain, personal email, disposable, and mismatch', async () => {
    const match = RecruiterVerifier.verifyRecruiterEmail({
      recruiterEmail: 'hr@examplecorp.com',
      knownOfficialDomain: 'examplecorp.com'
    });
    assert.strictEqual(match.status, 'matching_evidence');
    assert.ok(match.evidence.some((e) => e.includes('cannot independently confirm')));

    const personal = RecruiterVerifier.verifyRecruiterEmail({
      recruiterEmail: 'recruiter@gmail.com',
      knownOfficialDomain: 'examplecorp.com'
    });
    assert.strictEqual(personal.status, 'personal_email_caution');

    const disposable = RecruiterVerifier.verifyRecruiterEmail({
      recruiterEmail: 'jobs@mailinator.com',
      knownOfficialDomain: 'examplecorp.com'
    });
    assert.strictEqual(disposable.status, 'disposable_email_risk');

    const mismatch = RecruiterVerifier.verifyRecruiterEmail({
      recruiterEmail: 'hr@unrelated-domain.org',
      knownOfficialDomain: 'examplecorp.com'
    });
    assert.strictEqual(mismatch.status, 'domain_mismatch');
  });

  await test('3. Company existence alone never produces GREEN outcome', async () => {
    const report = await CompanyVerificationService.verifyInternshipOffer(
      { companyName: 'Test Org' },
      {
        providers: [
          async () => ({
            provider: 'MockRegistry',
            status: 'ok',
            entities: [{
              entityId: 'test:1',
              provider: 'MockRegistry',
              registeredName: 'Test Org Pvt Ltd',
              registrationNumber: 'U12345',
              status: 'ACTIVE',
              jurisdiction: 'IN',
              officialWebsite: null,
              rawConfidence: 'official_registry'
            }]
          })
        ],
        verifyWebsites: async () => ({
          checkedUrl: null,
          accessible: false,
          httpsAvailable: false,
          notes: ['No website checked.']
        }),
        verifyListing: async () => ({
          status: 'not_found',
          statusLabel: 'Listing not independently confirmed',
          internshipTitle: 'Not specified',
          companyName: 'Test Org',
          officialJobListingUrl: null,
          availability: 'Unconfirmed',
          sourceNotes: [],
          lastCheckedAt: new Date().toISOString()
        })
      }
    );

    assert.notStrictEqual(report.overallOutcome.code, 'GREEN');
    assert.strictEqual(report.overallOutcome.code, 'YELLOW');
    assert.strictEqual(report.internshipAuthenticity.statusLabel, 'Listing not independently confirmed');
  });

  await test('4. Mismatched website vs official record triggers RED outcome', async () => {
    const report = await CompanyVerificationService.verifyInternshipOffer(
      {
        companyName: 'Alpha Systems',
        companyWebsite: 'https://alpha-lookalike.example',
        recruiterEmail: 'hr@alpha-lookalike.example'
      },
      {
        providers: [
          async () => ({
            provider: 'Registry',
            status: 'ok',
            entities: [{
              entityId: 'reg:alpha',
              provider: 'Registry',
              registeredName: 'Alpha Systems Inc',
              registrationNumber: 'REG-99',
              status: 'ACTIVE',
              jurisdiction: 'US',
              officialWebsite: 'https://alphasystems.com',
              rawConfidence: 'official_registry'
            }]
          })
        ],
        verifyWebsites: async () => ({
          checkedUrl: 'https://alpha-lookalike.example',
          accessible: true,
          httpStatus: 200,
          httpsAvailable: true,
          resolvedDomain: 'alpha-lookalike.example',
          knownOfficialDomain: 'alphasystems.com',
          domainMatchesOfficial: false,
          notes: ['Submitted website domain does not match official domain on record.']
        }),
        verifyListing: async () => ({
          status: 'not_found',
          statusLabel: 'Listing not independently confirmed',
          internshipTitle: 'Intern',
          companyName: 'Alpha Systems',
          officialJobListingUrl: null,
          availability: 'Unconfirmed',
          sourceNotes: [],
          lastCheckedAt: new Date().toISOString()
        })
      }
    );

    assert.strictEqual(report.overallOutcome.code, 'RED');
    assert.strictEqual(report.companyIdentity.officialWebsiteVerification.domainMatchesOfficial, false);
  });

  await test('5. Unavailable external providers are clearly reported without inventing records', async () => {
    const report = await CompanyVerificationService.verifyInternshipOffer(
      { companyName: 'Unknown Venture' },
      {
        providers: [
          async () => ({
            provider: 'TestProvider',
            status: 'unavailable',
            entities: [],
            reason: 'Simulated network timeout'
          })
        ],
        verifyWebsites: async () => ({
          checkedUrl: null,
          accessible: false,
          httpsAvailable: false,
          notes: []
        }),
        verifyListing: async () => ({
          status: 'inconclusive',
          statusLabel: 'Listing not independently confirmed',
          internshipTitle: 'Not specified',
          companyName: 'Unknown Venture',
          officialJobListingUrl: null,
          availability: 'Unconfirmed',
          sourceNotes: [],
          lastCheckedAt: new Date().toISOString()
        })
      }
    );

    assert.strictEqual(report.companyIdentity.status, 'inconclusive');
    assert.strictEqual(report.companyIdentity.selectedEntity, null);
    assert.strictEqual(report.companyIdentity.providerStatuses[0].status, 'unavailable');
    assert.notStrictEqual(report.overallOutcome.code, 'GREEN');
  });

  await test('6. Rate limiter middleware returns 429 when request budget is exceeded', async () => {
    const limiter = createRateLimiter({ windowMs: 10000, maxRequests: 2 });
    let nextCount = 0;
    let statusCode = 200;
    const req = { ip: '127.0.0.99' };
    const res = {
      status(code) {
        statusCode = code;
        return this;
      },
      json() {
        return this;
      }
    };

    limiter(req, res, () => { nextCount += 1; });
    limiter(req, res, () => { nextCount += 1; });
    limiter(req, res, () => { nextCount += 1; });

    assert.strictEqual(nextCount, 2);
    assert.strictEqual(statusCode, 429);
  });

  console.log(`Company Verification Tests Completed: ${passed} passed.\n`);
  return passed;
}

if (require.main === module) {
  runCompanyVerificationTests().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}

module.exports = { runCompanyVerificationTests };
