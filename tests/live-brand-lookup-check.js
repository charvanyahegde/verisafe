const assert = require('assert');
const BrandVerificationService = require('../backend/services/brandVerificationService');

async function main() {
  console.log('Running LIVE External Brand & Product Verification Lookups (no mocked providers)...\n');

  // 1. Well-known registered brand
  const sony = await BrandVerificationService.verifyBrandAndProduct({
    brandName: 'Sony',
    productName: 'Headphones',
    productCategory: 'Electronics & Audio',
    sellerUrl: 'https://www.sony.com'
  });
  console.log('1) Well-known brand (Sony + sony.com):');
  console.log('   Outcome:', sony.overallOutcome.code, '-', sony.overallOutcome.label);
  console.log('   Brand Identity:', sony.statuses.brandIdentity.code, '| Selected:', sony.statuses.brandIdentity.selectedBrand && sony.statuses.brandIdentity.selectedBrand.registeredName);
  console.log('   Official Website:', sony.statuses.brandIdentity.officialWebsite);
  console.log('   Trademark:', sony.statuses.trademark.statusLabel);
  console.log('   Seller RDAP:', sony.statuses.sellerAuthenticity.domainAge && sony.statuses.sellerAuthenticity.domainAge.reason);

  // 2. Ambiguous brand name
  const lotus = await BrandVerificationService.searchBrands('Lotus');
  console.log('\n2) Ambiguous brand name ("Lotus"):');
  console.log('   Candidates returned:', lotus.candidates.length);
  console.log('   Samples:', lotus.candidates.slice(0, 4).map((c) => `${c.registeredName} [${c.provider}]`).join(' | '));

  // 3. Nonexistent brand name
  const nonexistent = await BrandVerificationService.verifyBrandAndProduct({
    brandName: 'Zxyvutq99812NonExistentBrand'
  });
  console.log('\n3) Nonexistent brand name:');
  console.log('   Outcome:', nonexistent.overallOutcome.code, '| Brand Status:', nonexistent.statuses.brandIdentity.label);
  assert.notStrictEqual(nonexistent.overallOutcome.code, 'GREEN');

  // 4. Genuine product with verifiable GS1 barcode identifier (Nutella Ferrero EAN-13)
  const nutella = await BrandVerificationService.verifyBrandAndProduct({
    brandName: 'Ferrero',
    productName: 'Nutella',
    productCategory: 'Food & Supplements',
    barcodeOrQr: '3017620422003'
  });
  console.log('\n4) Verifiable barcode (3017620422003):');
  console.log('   Product Status:', nutella.statuses.productAuthenticity.code, '-', nutella.statuses.productAuthenticity.label);
  console.log('   Sources:', nutella.sourceLinks.map((s) => s.label).join(', '));

  // 5. Unknown product identifier
  const unknownId = await BrandVerificationService.verifyBrandAndProduct({
    brandName: 'Sony',
    productName: 'Custom Model',
    barcodeOrQr: '8909999999994',
    serialNumber: 'SN-99201-XY'
  });
  console.log('\n5) Unknown product identifier:');
  console.log('   Product Status:', unknownId.statuses.productAuthenticity.label);
  console.log('   QR/Serial Status:', unknownId.statuses.qrSerialVerification.label);

  // 6. Unauthorized / impersonation seller domain
  const unauthorized = await BrandVerificationService.verifyBrandAndProduct({
    brandName: 'Sony',
    sellerUrl: 'https://sony-clearance-outlet.example'
  });
  console.log('\n6) Unauthorized seller domain (Sony + sony-clearance-outlet.example):');
  console.log('   Outcome:', unauthorized.overallOutcome.code);
  console.log('   Seller Status:', unauthorized.statuses.sellerAuthenticity.code, '-', unauthorized.statuses.sellerAuthenticity.label);
  console.log('   Findings:', unauthorized.findings.map((f) => f.title));

  // 7. Suspicious QR / IP website
  const suspiciousQr = await BrandVerificationService.verifyBrandAndProduct({
    brandName: 'Nike',
    barcodeOrQr: 'http://198.51.100.42/nike/verify?urgent=1',
    sellerUrl: 'http://198.51.100.42'
  });
  console.log('\n7) Suspicious IP QR & website:');
  console.log('   Outcome:', suspiciousQr.overallOutcome.code);
  console.log('   QR/Serial:', suspiciousQr.statuses.qrSerialVerification.code, '-', suspiciousQr.statuses.qrSerialVerification.label);

  console.log('\nLive brand verification checks completed cleanly.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
