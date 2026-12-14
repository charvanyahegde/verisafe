const assert = require('assert');
const ProductVerifier = require('../backend/services/productVerifier');
const ImageInspector = require('../backend/services/imageInspector');
const RDAPVerifier = require('../backend/services/rdapVerifier');
const BrandVerificationService = require('../backend/services/brandVerificationService');

async function runBrandVerificationTests() {
  let passed = 0;

  async function test(name, fn) {
    await fn();
    passed += 1;
    console.log(`  [PASS] ${name}`);
  }

  console.log('Running VeriSafe Brand & Product Verification Tests...');

  await test('1. GS1 check-digit validation accepts valid EAN-13/UPC-A and rejects invalid digits', () => {
    const valid = ProductVerifier.validateGS1Barcode('3017620422003');
    assert.strictEqual(valid.isNumericGS1, true);
    assert.strictEqual(valid.format, 'EAN-13');
    assert.strictEqual(valid.validCheckDigit, true);

    const invalid = ProductVerifier.validateGS1Barcode('3017620422009');
    assert.strictEqual(invalid.isNumericGS1, true);
    assert.strictEqual(invalid.validCheckDigit, false);

    const indiaPrefix = ProductVerifier.validateGS1Barcode('8901030865213');
    assert.strictEqual(indiaPrefix.isNumericGS1, true);
    assert.strictEqual(indiaPrefix.prefixRegion, 'GS1 India (890)');
  });

  await test('2. Image inspector validates PNG magic bytes, dimensions, and rejects fake image payloads', () => {
    // Minimal 1x1 PNG buffer
    const png1x1 = Buffer.from(
      '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082',
      'hex'
    );
    const validRes = ImageInspector.inspectProductImage({
      name: 'tiny.png',
      dataUrl: `data:image/png;base64,${png1x1.toString('base64')}`
    });
    assert.strictEqual(validRes.valid, true);
    assert.strictEqual(validRes.format, 'PNG');
    assert.strictEqual(validRes.width, 1);
    assert.strictEqual(validRes.height, 1);
    assert.ok(validRes.findings.some((f) => f.title.includes('low-resolution')));

    const fakePayload = ImageInspector.inspectProductImage({
      name: 'fake.png',
      dataUrl: `data:image/png;base64,${Buffer.from('not-actually-a-png-file-at-all').toString('base64')}`
    });
    assert.strictEqual(fakePayload.valid, false);
    assert.ok(fakePayload.error);
  });

  await test('3. RDAP apex domain extractor handles subdomains and two-part ccTLDs cleanly', () => {
    assert.strictEqual(RDAPVerifier.extractApexDomain('shop.store.nike.com'), 'nike.com');
    assert.strictEqual(RDAPVerifier.extractApexDomain('www.titan.co.in'), 'titan.co.in');
  });

  await test('4. Registered brand + working QR alone never produces GREEN outcome', async () => {
    const report = await BrandVerificationService.verifyBrandAndProduct(
      {
        brandName: 'DemoBrand',
        barcodeOrQr: 'https://demobrand.example/verify'
      },
      {
        providers: [
          async () => ({
            provider: 'Registry',
            status: 'ok',
            entities: [{
              entityId: 'demo:1',
              provider: 'Registry',
              registeredName: 'DemoBrand Ltd',
              officialWebsite: 'https://demobrand.example',
              rawConfidence: 'official_registry'
            }]
          })
        ],
        searchTrademarks: async () => ({
          status: 'unavailable',
          statusLabel: 'Unable to independently verify',
          trademarks: [],
          manualLinks: [{ label: 'IP India', url: 'https://ipindiaonline.gov.in/tmrpublicsearch/frmmain.aspx' }],
          reason: 'Not configured'
        }),
        skipWebsiteCheck: true,
        skipExternalBarcode: true
      }
    );

    assert.notStrictEqual(report.overallOutcome.code, 'GREEN');
    assert.strictEqual(report.statuses.trademark.statusLabel, 'Unable to independently verify');
    assert.ok(report.limitations.length >= 2);
  });

  await test('5. Impersonation seller domain + suspicious replica phrasing produces RED outcome', async () => {
    const report = await BrandVerificationService.verifyBrandAndProduct(
      {
        brandName: 'AuroraWatches',
        sellerUrl: 'https://aurorawatches-outlet-vip.example',
        barcodeOrQr: '3017620422009' // invalid check digit
      },
      {
        providers: [
          async () => ({
            provider: 'Registry',
            status: 'ok',
            entities: [{
              entityId: 'aurora:1',
              provider: 'Registry',
              registeredName: 'AuroraWatches SA',
              officialWebsite: 'https://aurorawatches.com',
              rawConfidence: 'official_registry'
            }]
          })
        ],
        searchTrademarks: async () => ({
          status: 'unavailable',
          statusLabel: 'Unable to independently verify',
          trademarks: [],
          manualLinks: [],
          reason: 'Not configured'
        }),
        skipWebsiteCheck: true,
        lookupRdap: async () => ({
          available: true,
          domain: 'aurorawatches-outlet-vip.example',
          registrationDate: new Date().toISOString(),
          ageDays: 12
        }),
        fetchUrl: async () => ({
          ok: true,
          status: 200,
          isHttps: true,
          finalUrl: 'https://aurorawatches-outlet-vip.example',
          finalDomain: 'aurorawatches-outlet-vip.example',
          body: '<html><body>First copy AAA replica! Crypto only 90% off!</body></html>'
        })
      }
    );

    assert.strictEqual(report.overallOutcome.code, 'RED');
    assert.strictEqual(report.statuses.sellerAuthenticity.code, 'RED');
    assert.strictEqual(report.statuses.productAuthenticity.code, 'RED');
  });

  console.log(`Brand Verification Tests Completed: ${passed} passed.\n`);
  return passed;
}

if (require.main === module) {
  runBrandVerificationTests().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}

module.exports = { runBrandVerificationTests };
