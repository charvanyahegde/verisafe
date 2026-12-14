const { TTLCache } = require('./cache');
const { searchGLEIF } = require('./providers/gleifProvider');
const { searchWikidata } = require('./providers/wikidataProvider');
const { searchTrademarks } = require('./providers/trademarkProvider');
const { verifyProductIdentifiers } = require('./productVerifier');
const { inspectProductImage } = require('./imageInspector');
const { verifySeller } = require('./sellerVerifier');
const { safeFetchWithRedirects, normalizeDomain } = require('./networkUtils');
const RiskEngine = require('../../frontend/js/risk-engine.js');

const brandSearchCache = new TTLCache(10 * 60 * 1000, 150);
const brandVerifyCache = new TTLCache(5 * 60 * 1000, 120);

function rankBrandCandidate(entity, query) {
  const q = String(query || '').trim().toLowerCase();
  const name = String(entity.registeredName || '').trim().toLowerCase();
  let score = 0;
  if (name === q) score += 50;
  else if (name.startsWith(q)) score += 30;
  else if (name.includes(q)) score += 15;
  if (entity.officialWebsite) score += 25;
  if (entity.rawConfidence === 'official_registry') score += 20;
  return score;
}

async function searchBrands(brandName, options = {}) {
  const cleanBrand = RiskEngine.sanitizeText(brandName);
  if (!cleanBrand) {
    return { error: 'Please enter a brand name to search.' };
  }

  const cacheKey = cleanBrand.toLowerCase();
  if (!options.bypassCache && !options.providers) {
    const cached = brandSearchCache.get(cacheKey);
    if (cached) return Object.assign({}, cached, { cached: true });
  }

  const providers = options.providers || [searchWikidata, searchGLEIF];
  const results = await Promise.all(
    providers.map((fn) =>
      Promise.resolve(fn(cleanBrand, options)).catch((err) => ({
        provider: fn.name || 'Brand Provider',
        status: 'unavailable',
        entities: [],
        reason: err.message || 'Provider error'
      }))
    )
  );

  const candidates = [];
  const providerStatuses = [];
  for (const r of results) {
    providerStatuses.push({
      provider: r.provider,
      status: r.status,
      reason: r.reason,
      matchCount: Array.isArray(r.entities) ? r.entities.length : 0
    });
    if (Array.isArray(r.entities)) candidates.push(...r.entities);
  }

  candidates.sort((a, b) => rankBrandCandidate(b, cleanBrand) - rankBrandCandidate(a, cleanBrand));

  const payload = {
    query: cleanBrand,
    candidates: candidates.slice(0, 12),
    providerStatuses,
    anyProviderReachable: providerStatuses.some((p) => p.status === 'ok' || p.status === 'no_match'),
    cached: false,
    checkedAt: new Date().toISOString()
  };

  if (!options.providers && payload.anyProviderReachable) {
    brandSearchCache.set(cacheKey, payload);
  }
  return payload;
}

/**
 * Full Brand & Product Authenticity Verification Orchestrator.
 */
async function verifyBrandAndProduct(rawInput, options = {}) {
  const input = {
    brandName: RiskEngine.sanitizeText(rawInput && rawInput.brandName),
    selectedBrandId: RiskEngine.sanitizeText(rawInput && rawInput.selectedBrandId),
    productName: RiskEngine.sanitizeText(rawInput && rawInput.productName),
    productCategory: RiskEngine.sanitizeText(rawInput && rawInput.productCategory),
    barcodeOrQr: RiskEngine.sanitizeText(rawInput && rawInput.barcodeOrQr),
    serialNumber: RiskEngine.sanitizeText(rawInput && rawInput.serialNumber),
    sellerUrl: RiskEngine.sanitizeText(rawInput && rawInput.sellerUrl),
    productImage: rawInput && rawInput.productImage && rawInput.productImage.dataUrl
      ? {
          name: RiskEngine.sanitizeText(rawInput.productImage.name),
          dataUrl: String(rawInput.productImage.dataUrl)
        }
      : null
  };

  if (!input.brandName && !input.barcodeOrQr && !input.sellerUrl) {
    return {
      error: 'Please enter at least a brand name, barcode/QR code, or seller website to verify.'
    };
  }

  // Validate uploaded product image before running external network calls
  const imageCheck = inspectProductImage(input.productImage);
  if (imageCheck.provided && !imageCheck.valid) {
    return { error: imageCheck.error };
  }

  const cacheKey = JSON.stringify({
    b: input.brandName,
    id: input.selectedBrandId,
    p: input.productName,
    c: input.productCategory,
    q: input.barcodeOrQr,
    s: input.serialNumber,
    u: input.sellerUrl
  }).toLowerCase();

  if (!options.bypassCache && !options.providers && !input.productImage) {
    const cached = brandVerifyCache.get(cacheKey);
    if (cached) return Object.assign({}, cached, { cached: true });
  }

  // 1. Brand Identity + Trademark lookups in parallel
  const brandSearch = input.brandName
    ? await searchBrands(input.brandName, options)
    : { candidates: [], providerStatuses: [], anyProviderReachable: false };

  const trademarkFn = options.searchTrademarks || searchTrademarks;
  const trademarkRes = await trademarkFn(input.brandName, options);

  const selectedBrand = input.selectedBrandId
    ? (brandSearch.candidates.find((c) => c.entityId === input.selectedBrandId) || brandSearch.candidates[0] || null)
    : (brandSearch.candidates.find((c) => c.officialWebsite) || brandSearch.candidates[0] || null);

  const officialBrandWebsite = (selectedBrand && selectedBrand.officialWebsite) || null;
  const officialBrandDomain = normalizeDomain(officialBrandWebsite) || null;

  // Verify accessibility of official brand website if discovered
  let officialSiteLive = null;
  if (officialBrandWebsite && !options.skipWebsiteCheck) {
    const fetchFn = options.fetchUrl || safeFetchWithRedirects;
    officialSiteLive = await fetchFn(officialBrandWebsite, { method: 'GET', timeoutMs: 4500 });
  }

  // 2. Product Identifiers + Seller Verification in parallel
  const [{ productReport, qrSerialReport }, sellerReport] = await Promise.all([
    verifyProductIdentifiers(
      {
        brandName: input.brandName,
        productName: input.productName,
        productCategory: input.productCategory,
        barcodeOrQr: input.barcodeOrQr,
        serialNumber: input.serialNumber,
        officialBrandDomain
      },
      options
    ),
    verifySeller(
      {
        sellerInput: input.sellerUrl,
        brandName: input.brandName,
        officialBrandDomain
      },
      options
    )
  ]);

  // Attach image findings into product authenticity
  if (imageCheck.provided) {
    productReport.imageInspection = imageCheck;
    productReport.evidence.push(...imageCheck.notes);
    productReport.findings.push(...imageCheck.findings);
  }

  // 3. Separate 5 module statuses
  const brandIdentityStatus = !input.brandName
    ? { code: 'YELLOW', label: 'Brand name not provided' }
    : selectedBrand
      ? {
          code: 'GREEN',
          label: brandSearch.candidates.length > 1
            ? `Brand identity matched (${brandSearch.candidates.length} candidates — confirm selection)`
            : 'Brand entity identified in public records'
        }
      : {
          code: 'YELLOW',
          label: brandSearch.anyProviderReachable
            ? 'Unable to independently verify (no matching brand found)'
            : 'Unable to independently verify (providers unavailable)'
        };

  const trademarkStatus = trademarkRes.status === 'found'
    ? { code: 'GREEN', label: trademarkRes.statusLabel }
    : { code: 'YELLOW', label: trademarkRes.statusLabel || 'Unable to independently verify' };

  const productHasHigh = productReport.findings.some((f) => f.severity === 'high');
  const productStatus = productHasHigh
    ? { code: 'RED', label: productReport.statusLabel }
    : productReport.status === 'found'
      ? { code: 'GREEN', label: productReport.statusLabel }
      : { code: 'YELLOW', label: productReport.statusLabel || 'Unable to independently verify' };

  const sellerHasHigh = sellerReport.findings.some((f) => f.severity === 'high');
  const sellerStatus = sellerHasHigh
    ? { code: 'RED', label: sellerReport.statusLabel }
    : sellerReport.status === 'official_match'
      ? { code: 'GREEN', label: sellerReport.statusLabel }
      : { code: 'YELLOW', label: sellerReport.statusLabel || 'Unable to independently verify' };

  const qrHasHigh = qrSerialReport.findings.some((f) => f.severity === 'high');
  const qrStatus = qrHasHigh
    ? { code: 'RED', label: qrSerialReport.statusLabel }
    : qrSerialReport.status === 'consistent'
      ? { code: 'YELLOW', label: qrSerialReport.statusLabel }
      : { code: 'YELLOW', label: qrSerialReport.statusLabel || 'Unable to independently verify' };

  // 4. Overall Assessment (GREEN / YELLOW / RED)
  const allFindings = [
    ...productReport.findings,
    ...sellerReport.findings,
    ...qrSerialReport.findings
  ];

  const hasRed =
    productStatus.code === 'RED' ||
    sellerStatus.code === 'RED' ||
    qrStatus.code === 'RED' ||
    allFindings.some((f) => f.severity === 'high');

  // Never declare GREEN solely because brand is registered or QR works!
  const strongSupport = Boolean(
    !hasRed &&
    brandIdentityStatus.code === 'GREEN' &&
    officialBrandDomain &&
    allFindings.length === 0 &&
    (
      sellerStatus.code === 'GREEN' ||
      (productStatus.code === 'GREEN' && (qrSerialReport.matchesOfficialBrandDomain === true || !input.sellerUrl))
    )
  );

  let overallOutcome;
  if (hasRed) {
    overallOutcome = {
      code: 'RED',
      label: 'Significant Suspicious or Impersonation Indicators',
      tone: 'risk-high',
      summary: 'Strong evidence of domain impersonation, invalid barcode check digit, suspicious seller activity, or risky QR destination was detected.'
    };
  } else if (strongSupport) {
    overallOutcome = {
      code: 'GREEN',
      label: 'Strong Supporting Evidence',
      tone: 'risk-low',
      summary: 'Verified brand identity, official domain/storefront alignment, and supporting product evidence matched without red-flag indicators. Always inspect physical packaging and return policies.'
    };
  } else {
    overallOutcome = {
      code: 'YELLOW',
      label: 'Incomplete Evidence — Further Checking Required',
      tone: 'risk-medium',
      summary: 'Some signals could not be independently verified (such as trademark ownership, manufacturer serial numbers, or third-party seller authorization). A registered brand or working QR code alone never proves a product is genuine.'
    };
  }

  const evidence = [
    ...(selectedBrand ? [`Brand record: ${selectedBrand.registeredName} (${selectedBrand.provider}).`] : []),
    ...(officialBrandWebsite ? [`Official website on record: ${officialBrandWebsite}`] : []),
    ...(officialSiteLive && officialSiteLive.ok ? [`Official brand domain responded (HTTP ${officialSiteLive.status}).`] : []),
    ...productReport.evidence,
    ...sellerReport.evidence,
    ...qrSerialReport.evidence
  ];

  const sourceLinks = [];
  if (selectedBrand && selectedBrand.sourceUrl) {
    sourceLinks.push({ label: `${selectedBrand.provider} Brand Record`, url: selectedBrand.sourceUrl });
  }
  if (officialBrandWebsite) {
    sourceLinks.push({ label: 'Official Brand Website', url: officialBrandWebsite });
  }
  sourceLinks.push(...(trademarkRes.manualLinks || []));
  sourceLinks.push(...(productReport.sourceLinks || []));
  sourceLinks.push(...(sellerReport.sourceLinks || []));

  const limitations = [
    'VeriSafe never declares a physical product genuine simply because its brand is registered or its QR code opens a link.',
    'Manufacturer serial numbers and sealed packaging holograms cannot be verified without direct access to each brand\'s private serial database.',
    imageCheck.provided
      ? imageCheck.limitationNote
      : 'No product image was uploaded; visual metadata inspection was skipped.'
  ];

  const recommendedNextAction = [];
  if (overallOutcome.code === 'RED') {
    recommendedNextAction.push('Avoid purchasing or paying via unverified links, crypto, or personal transfers.');
  }
  if (officialBrandWebsite) {
    recommendedNextAction.push(`Visit the official brand website (${officialBrandWebsite}) directly to check their authorized retailers or warranty registration portal.`);
  } else {
    recommendedNextAction.push('Search the brand independently and verify its official domain and authorized distributor list before buying.');
  }
  if (trademarkRes.status === 'unavailable') {
    recommendedNextAction.push('Use the official IP India / USPTO trademark links provided to confirm wordmark ownership and active status.');
  }

  const lastCheckedAt = new Date().toISOString();

  const report = {
    lastCheckedAt,
    cached: false,
    overallOutcome,
    statuses: {
      brandIdentity: Object.assign({}, brandIdentityStatus, {
        selectedBrand,
        candidateBrands: brandSearch.candidates,
        officialWebsite: officialBrandWebsite,
        officialDomain: officialBrandDomain,
        providerStatuses: brandSearch.providerStatuses
      }),
      trademark: Object.assign({}, trademarkStatus, trademarkRes),
      productAuthenticity: Object.assign({}, productStatus, productReport),
      sellerAuthenticity: Object.assign({}, sellerStatus, sellerReport),
      qrSerialVerification: Object.assign({}, qrStatus, qrSerialReport)
    },
    evidence,
    findings: allFindings,
    sourceLinks,
    limitations,
    recommendedNextAction
  };

  if (!options.providers && !input.productImage && brandSearch.anyProviderReachable) {
    brandVerifyCache.set(cacheKey, report);
  }

  return report;
}

module.exports = {
  searchBrands,
  verifyBrandAndProduct,
  _caches: { brandSearchCache, brandVerifyCache }
};
