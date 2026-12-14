/**
 * Public RDAP (Registration Data Access Protocol) Domain Age Verifier
 * Queries rdap.org for legitimate domain registration timestamps without WHOIS scraping.
 */
const TWO_PART_PUBLIC_SUFFIXES = new Set([
  'co.in', 'org.in', 'net.in', 'gov.in', 'ac.in',
  'co.uk', 'org.uk', 'ac.uk', 'com.au', 'com.br', 'co.jp'
]);

function extractApexDomain(hostname) {
  if (!hostname) return '';
  const clean = hostname.toLowerCase().replace(/^www\./, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (TWO_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

async function lookupDomainAgeRDAP(domainOrUrl, options = {}) {
  let hostname = '';
  try {
    const norm = /^[a-zA-Z]+:\/\//.test(domainOrUrl) ? domainOrUrl : `https://${domainOrUrl}`;
    hostname = new URL(norm).hostname;
  } catch (e) {
    return { available: false, reason: 'Invalid domain for RDAP lookup.' };
  }

  const apex = extractApexDomain(hostname);
  if (!apex) return { available: false, reason: 'Could not determine registrable domain.' };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || 5000);

  try {
    const response = await fetch(`https://rdap.org/domain/${encodeURIComponent(apex)}`, {
      signal: controller.signal,
      headers: {
        Accept: 'application/rdap+json, application/json',
        'User-Agent': 'VeriSafe-BrandVerifier/1.0'
      }
    });

    if (!response.ok) {
      return {
        available: false,
        domain: apex,
        reason: `RDAP returned HTTP ${response.status} for ${apex}.`
      };
    }

    const data = await response.json();
    const events = Array.isArray(data.events) ? data.events : [];
    const regEvent = events.find((ev) => /registration/i.test(ev.eventAction || ''));
    const registrationDate = regEvent && regEvent.eventDate ? regEvent.eventDate : null;

    let ageDays = null;
    if (registrationDate) {
      const regMs = Date.parse(registrationDate);
      if (Number.isFinite(regMs)) {
        ageDays = Math.max(0, Math.floor((Date.now() - regMs) / (1000 * 60 * 60 * 24)));
      }
    }

    let registrar = null;
    if (Array.isArray(data.entities)) {
      const regEntity = data.entities.find((ent) => Array.isArray(ent.roles) && ent.roles.includes('registrar'));
      if (regEntity && Array.isArray(regEntity.vcardArray) && Array.isArray(regEntity.vcardArray[1])) {
        const fnField = regEntity.vcardArray[1].find((f) => Array.isArray(f) && f[0] === 'fn');
        if (fnField && fnField[3]) registrar = String(fnField[3]);
      }
    }

    return {
      available: Boolean(registrationDate),
      domain: apex,
      registrationDate,
      ageDays,
      registrar,
      sourceUrl: `https://rdap.org/domain/${encodeURIComponent(apex)}`,
      reason: registrationDate
        ? `Domain ${apex} registered on ${registrationDate.slice(0, 10)} (~${ageDays} days old).`
        : `RDAP record found for ${apex}, but registration timestamp was omitted by registrar.`
    };
  } catch (err) {
    return {
      available: false,
      domain: apex,
      reason: err.name === 'AbortError'
        ? `RDAP lookup timed out for ${apex}.`
        : `RDAP unavailable for ${apex} (${err.message || 'network error'}).`
    };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = {
  extractApexDomain,
  lookupDomainAgeRDAP
};
