const QRAnalyser = require('../../frontend/js/qr-analyser.js');
const { normalizeDomain, domainsShareOrganization } = require('./networkUtils');

/**
 * Computes GS1 check-digit validation for EAN-8, UPC-A (12), EAN-13, and GTIN-14.
 */
function validateGS1Barcode(code) {
  const digits = String(code || '').replace(/[\s-]/g, '');
  if (!/^\d{8}$|^\d{12}$|^\d{13}$|^\d{14}$/.test(digits)) {
    return { isNumericGS1: false };
  }

  const nums = digits.split('').map(Number);
  const checkDigit = nums[nums.length - 1];
  let sum = 0;
  // Weight from right (excluding check digit): odd positions x3, even positions x1
  for (let i = nums.length - 2, pos = 1; i >= 0; i--, pos++) {
    sum += nums[i] * (pos % 2 === 1 ? 3 : 1);
  }
  const expected = (10 - (sum % 10)) % 10;

  let prefixRegion = 'Standard GS1 Prefix';
  if (digits.length === 13) {
    const p3 = Number(digits.slice(0, 3));
    if (p3 === 890) prefixRegion = 'GS1 India (890)';
    else if (p3 >= 0 && p3 <= 139) prefixRegion = 'GS1 US / Canada';
    else if (p3 >= 500 && p3 <= 509) prefixRegion = 'GS1 UK';
    else if (p3 >= 690 && p3 <= 699) prefixRegion = 'GS1 China';
    else if (p3 >= 450 && p3 <= 459 || p3 >= 490 && p3 <= 499) prefixRegion = 'GS1 Japan';
  }

  return {
    isNumericGS1: true,
    digits,
    format: digits.length === 8 ? 'EAN-8' : digits.length === 12 ? 'UPC-A' : digits.length === 13 ? 'EAN-13' : 'GTIN-14',
    validCheckDigit: checkDigit === expected,
    prefixRegion
  };
}

async function queryOpenBarcodeDatabases(barcode, options = {}) {
  const endpoints = [
    {
      name: 'Open Products Facts',
      url: `https://world.openproductsfacts.org/api/v2/product/${encodeURIComponent(barcode)}.json`,
      pageUrl: `https://world.openproductsfacts.org/product/${encodeURIComponent(barcode)}`
    },
    {
      name: 'Open Food Facts',
      url: `https://world.openfoodfacts.org/api/v2/product/${encodeURIComponent(barcode)}.json`,
      pageUrl: `https://world.openfoodfacts.org/product/${encodeURIComponent(barcode)}`
    }
  ];

  const statuses = [];
  for (const ep of endpoints) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs || 4500);
    try {
      const resp = await fetch(ep.url, {
        signal: controller.signal,
        headers: {
          Accept: 'application/json',
          'User-Agent': 'VeriSafe-BrandVerifier/1.0'
        }
      });
      if (!resp.ok) {
        statuses.push({ provider: ep.name, status: resp.status === 404 ? 'no_match' : 'unavailable' });
        continue;
      }
      const data = await resp.json();
      if (data && data.status === 1 && data.product) {
        return {
          found: true,
          provider: ep.name,
          sourceUrl: ep.pageUrl,
          productName: data.product.product_name || data.product.generic_name || null,
          brands: data.product.brands || null,
          categories: data.product.categories || null,
          statuses: [...statuses, { provider: ep.name, status: 'ok' }]
        };
      }
      statuses.push({ provider: ep.name, status: 'no_match' });
    } catch (err) {
      statuses.push({ provider: ep.name, status: 'unavailable' });
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    found: false,
    statuses
  };
}

/**
 * Verifies product barcode, serial/batch identifier, and QR payload against official brand domain.
 */
async function verifyProductIdentifiers({
  brandName,
  productName,
  productCategory,
  barcodeOrQr,
  serialNumber,
  officialBrandDomain
}, options = {}) {
  const checkedAt = new Date().toISOString();
  const cleanCode = String(barcodeOrQr || '').trim();
  const cleanSerial = String(serialNumber || '').trim();

  const productReport = {
    status: 'inconclusive',
    statusLabel: 'Unable to independently verify',
    productName: productName || 'Not specified',
    productCategory: productCategory || 'Not specified',
    barcodeDetails: null,
    externalProductMatch: null,
    serialStatus: cleanSerial ? 'Unable to independently verify' : 'Not provided',
    findings: [],
    evidence: [],
    sourceLinks: [],
    lastCheckedAt: checkedAt
  };

  const qrSerialReport = {
    status: 'not_provided',
    statusLabel: cleanSerial || cleanCode ? 'Partial check' : 'No QR, barcode, or serial provided',
    qrAnalysis: null,
    matchesOfficialBrandDomain: null,
    serialNumber: cleanSerial || null,
    findings: [],
    evidence: [],
    lastCheckedAt: checkedAt
  };

  // 1. Check numeric GTIN/EAN/UPC barcode
  if (cleanCode) {
    const gs1 = validateGS1Barcode(cleanCode);
    if (gs1.isNumericGS1) {
      productReport.barcodeDetails = gs1;
      if (!gs1.validCheckDigit) {
        productReport.status = 'suspicious';
        productReport.statusLabel = 'Invalid GS1 barcode check digit';
        productReport.findings.push({
          severity: 'high',
          title: `Invalid ${gs1.format} barcode check digit`,
          explanation: `Barcode "${gs1.digits}" failed the standard GS1 mathematical check-digit validation, which can indicate a fabricated or misprinted label.`
        });
        qrSerialReport.status = 'suspicious';
        qrSerialReport.statusLabel = 'Invalid barcode check digit';
        qrSerialReport.findings.push(productReport.findings[0]);
      } else {
        productReport.evidence.push(`Valid ${gs1.format} check digit (${gs1.prefixRegion}).`);
        qrSerialReport.status = 'valid_format';
        qrSerialReport.statusLabel = `Valid ${gs1.format} format (check digit verified)`;
        qrSerialReport.evidence.push(`GS1 check digit verified for ${gs1.digits} (${gs1.prefixRegion}).`);

        const dbLookup = options.skipExternalBarcode
          ? { found: false, statuses: [] }
          : await queryOpenBarcodeDatabases(gs1.digits, options);

        if (dbLookup.found) {
          productReport.externalProductMatch = dbLookup;
          productReport.sourceLinks.push({ label: dbLookup.provider, url: dbLookup.sourceUrl });
          const matchedBrandLower = String(dbLookup.brands || '').toLowerCase();
          const targetBrandLower = String(brandName || '').trim().toLowerCase();

          if (targetBrandLower && matchedBrandLower && !matchedBrandLower.includes(targetBrandLower.split(/\s+/)[0])) {
            productReport.status = 'mismatch';
            productReport.statusLabel = 'Barcode belongs to a different brand in open database';
            productReport.findings.push({
              severity: 'high',
              title: `Barcode registered to "${dbLookup.brands}" instead of "${brandName}"`,
              explanation: `${dbLookup.provider} lists barcode ${gs1.digits} under "${dbLookup.brands}" (${dbLookup.productName || 'product'}).`
            });
          } else {
            productReport.status = 'found';
            productReport.statusLabel = `Barcode matched in ${dbLookup.provider}`;
            productReport.evidence.push(
              `${dbLookup.provider} matched "${dbLookup.productName || gs1.digits}"${dbLookup.brands ? ` (brand: ${dbLookup.brands})` : ''}.`
            );
          }
        } else {
          productReport.status = 'unverified';
          productReport.statusLabel = 'Unable to independently verify';
          productReport.evidence.push(
            'Barcode passed format validation, but no matching record was returned by open product databases (many electronics, apparel, and luxury brands are not listed in open consumer catalogs).'
          );
        }
      }
    } else {
      // Treat as QR payload or URL/text identifier
      const qrResult = QRAnalyser.analyzeQRContent(cleanCode);
      qrSerialReport.qrAnalysis = qrResult;
      if (!qrResult.error) {
        const qrDomain = qrResult.technicalDetails && qrResult.technicalDetails.domain
          ? normalizeDomain(qrResult.technicalDetails.domain)
          : '';

        if (qrResult.riskLevel === 'high') {
          qrSerialReport.status = 'suspicious';
          qrSerialReport.statusLabel = 'QR payload triggered high-risk indicators';
          for (const iss of qrResult.detectedIssues || []) {
            qrSerialReport.findings.push({
              severity: iss.severity,
              title: `QR warning: ${iss.title}`,
              explanation: iss.explanation
            });
          }
        } else if (officialBrandDomain && qrDomain) {
          const matchesBrand = domainsShareOrganization(qrDomain, officialBrandDomain);
          qrSerialReport.matchesOfficialBrandDomain = matchesBrand;
          if (!matchesBrand) {
            qrSerialReport.status = 'mismatch';
            qrSerialReport.statusLabel = 'QR destination domain does not match official brand';
            qrSerialReport.findings.push({
              severity: 'high',
              title: `Product QR domain (${qrDomain}) differs from official brand domain (${officialBrandDomain})`,
              explanation: 'Authentic brand verification QR codes normally resolve to the brand\'s official domain rather than an unrelated third-party domain.'
            });
          } else {
            qrSerialReport.status = 'consistent';
            qrSerialReport.statusLabel = 'QR domain aligns with official brand (not proof alone)';
            qrSerialReport.evidence.push(
              `QR destination (${qrDomain}) matches the official brand domain (${officialBrandDomain}). Note: A working official QR link alone does not guarantee an individual physical unit is authentic, since stickers can be copied.`
            );
          }
        } else {
          qrSerialReport.status = 'inconclusive';
          qrSerialReport.statusLabel = 'Unable to independently verify QR destination against brand';
          qrSerialReport.evidence.push(
            `Parsed QR payload (${qrResult.technicalDetails ? qrResult.technicalDetails.contentType : 'text'}), but no official brand domain was available to confirm ownership.`
          );
        }
      }
    }
  }

  // 2. Serial / Batch Number check
  if (cleanSerial) {
    if (cleanSerial.length < 4 || /^(test|demo|0000|1234|xxxx|aaaa)+$/i.test(cleanSerial)) {
      qrSerialReport.findings.push({
        severity: 'medium',
        title: 'Placeholder or overly short serial/batch format',
        explanation: `The identifier "${cleanSerial}" looks too short or repetitive to be a standard manufacturer serial/batch code.`
      });
      if (qrSerialReport.status === 'not_provided') {
        qrSerialReport.status = 'suspicious';
        qrSerialReport.statusLabel = 'Suspicious serial/batch format';
      }
    } else {
      qrSerialReport.evidence.push(
        `Serial/batch "${cleanSerial}" has valid non-placeholder syntax, though manufacturer serial verification requires the brand's proprietary portal.`
      );
      if (qrSerialReport.status === 'not_provided') {
        qrSerialReport.status = 'unverified';
        qrSerialReport.statusLabel = 'Unable to independently verify serial/batch number';
      }
    }
  }

  return {
    productReport,
    qrSerialReport
  };
}

module.exports = {
  validateGS1Barcode,
  verifyProductIdentifiers
};
