const { safeFetchWithRedirects, normalizeDomain, domainsShareOrganization } = require('./networkUtils');
const { lookupDomainAgeRDAP } = require('./rdapVerifier');

/**
 * Verifies seller website accessibility, RDAP domain age, brand domain alignment,
 * contact signals, impersonation indicators, and suspicious payment wording.
 */
async function verifySeller({ sellerInput, brandName, officialBrandDomain }, options = {}) {
  const cleanSeller = String(sellerInput || '').trim();
  const checkedAt = new Date().toISOString();

  const report = {
    status: 'not_provided',
    statusLabel: 'Seller website not provided',
    sellerNameOrUrl: cleanSeller || null,
    sellerDomain: null,
    accessible: false,
    httpsAvailable: false,
    domainAge: null,
    matchesOfficialBrand: null,
    contactSignalsFound: false,
    findings: [],
    evidence: [],
    sourceLinks: [],
    lastCheckedAt: checkedAt
  };

  if (!cleanSeller) {
    report.evidence.push('No seller website or store URL was provided.');
    return report;
  }

  // Check for suspicious payment or informal-only seller descriptions
  const suspiciousPaymentRegex = /(crypto\s*only|usdt\s*only|gift\s*card|wire\s*transfer\s*only|whatsapp\s*only\s*to\s*order|dm\s*for\s*price|pay\s*via\s*personal\s*upi|90%\s*off|first\s*copy|master\s*copy|aaa\s*replica|mirror\s*quality)/i;
  if (suspiciousPaymentRegex.test(cleanSeller)) {
    report.status = 'suspicious';
    report.statusLabel = 'Suspicious seller or payment phrasing';
    report.findings.push({
      severity: 'high',
      title: 'High-risk seller payment or replica phrasing detected',
      explanation: 'References to replica/copy terms, crypto/gift-card-only payment, or messaging-only ordering are strong indicators of unauthorized or counterfeit sellers.'
    });
  }

  const looksLikeUrlOrDomain = /\./.test(cleanSeller) && !/\s/.test(cleanSeller);
  if (!looksLikeUrlOrDomain) {
    if (report.status === 'not_provided') {
      report.status = 'unverified';
      report.statusLabel = 'Unable to independently verify';
      report.evidence.push(`Seller entered as "${cleanSeller}" (no URL provided to inspect domain or authorization).`);
    }
    return report;
  }

  const sellerDomain = normalizeDomain(cleanSeller);
  report.sellerDomain = sellerDomain || null;

  const rdapFn = options.lookupRdap || lookupDomainAgeRDAP;
  const fetchFn = options.fetchUrl || safeFetchWithRedirects;

  const [rdap, webRes] = await Promise.all([
    rdapFn(cleanSeller, options),
    fetchFn(cleanSeller, { method: 'GET', timeoutMs: 5500 })
  ]);

  report.domainAge = rdap;
  if (rdap && rdap.sourceUrl) {
    report.sourceLinks.push({ label: 'RDAP Domain Record', url: rdap.sourceUrl });
  }

  if (rdap && rdap.available && typeof rdap.ageDays === 'number') {
    report.evidence.push(`Domain ${rdap.domain} registered ${rdap.ageDays} days ago (${rdap.registrationDate.slice(0, 10)}).`);
    if (rdap.ageDays < 90) {
      report.findings.push({
        severity: 'high',
        title: `Newly registered seller domain (${rdap.ageDays} days old)`,
        explanation: 'Fake brand storefronts and counterfeit shops frequently operate on domains registered within the past few months.'
      });
    } else if (rdap.ageDays < 180) {
      report.findings.push({
        severity: 'medium',
        title: `Relatively young seller domain (${rdap.ageDays} days old)`,
        explanation: 'Domains under 6 months old require extra verification before ordering branded goods.'
      });
    }
  } else if (rdap && rdap.reason) {
    report.evidence.push(`Domain age: Unable to independently verify (${rdap.reason}).`);
  }

  if (webRes.ok) {
    report.accessible = webRes.status >= 200 && webRes.status < 400;
    report.httpsAvailable = Boolean(webRes.isHttps);
    report.sellerDomain = webRes.finalDomain || report.sellerDomain;
    report.sourceLinks.push({ label: 'Checked Seller URL', url: webRes.finalUrl });

    if (!report.httpsAvailable) {
      report.findings.push({
        severity: 'medium',
        title: 'Seller website does not use HTTPS',
        explanation: 'Checkout or contact pages without HTTPS expose customer data in transit.'
      });
    }

    const bodyLower = String(webRes.body || '').toLowerCase();
    if (suspiciousPaymentRegex.test(bodyLower)) {
      report.findings.push({
        severity: 'high',
        title: 'Seller page contains replica or high-risk payment terms',
        explanation: 'The seller webpage text mentions high-risk payment methods or replica/copy terminology.'
      });
    }

    report.contactSignalsFound = /(mailto:|tel:|contact\s*us|support@|customer\s*care)/i.test(bodyLower);
    if (report.accessible && !report.contactSignalsFound) {
      report.findings.push({
        severity: 'low',
        title: 'No clear store contact details found on landing page',
        explanation: 'Legitimate retailers typically publish clear support emails, return policies, and business contact details.'
      });
    }
  } else {
    report.findings.push({
      severity: 'medium',
      title: 'Seller website unreachable',
      explanation: webRes.reason || 'Could not reach the seller website.'
    });
  }

  // Official brand alignment & impersonation check
  const activeDomain = report.sellerDomain || sellerDomain;
  if (officialBrandDomain && activeDomain) {
    const matchesOfficial = domainsShareOrganization(activeDomain, officialBrandDomain);
    report.matchesOfficialBrand = matchesOfficial;
    if (matchesOfficial) {
      report.evidence.push(`Seller domain (${activeDomain}) matches the official brand domain (${officialBrandDomain}).`);
    } else {
      const brandToken = String(brandName || '').toLowerCase().replace(/[^a-z0-9]/g, '');
      if (brandToken.length >= 4 && activeDomain.replace(/[^a-z0-9]/g, '').includes(brandToken)) {
        report.findings.push({
          severity: 'high',
          title: `Possible brand impersonation in seller domain (${activeDomain})`,
          explanation: `The seller domain embeds "${brandName}" while resolving to "${activeDomain}", which is not the official brand domain (${officialBrandDomain}).`
        });
      } else {
        report.evidence.push(
          `Third-party seller domain (${activeDomain}) differs from the official brand domain (${officialBrandDomain}); confirm whether it is an authorized retailer listed on the brand's official site.`
        );
      }
    }
  }

  const hasHigh = report.findings.some((f) => f.severity === 'high');
  if (hasHigh) {
    report.status = 'suspicious';
    report.statusLabel = 'Significant seller risk indicators detected';
  } else if (report.matchesOfficialBrand && report.accessible && report.findings.length === 0) {
    report.status = 'official_match';
    report.statusLabel = 'Matches official brand storefront';
  } else {
    report.status = 'unverified';
    report.statusLabel = 'Unable to independently confirm seller authorization';
  }

  return report;
}

module.exports = { verifySeller };
