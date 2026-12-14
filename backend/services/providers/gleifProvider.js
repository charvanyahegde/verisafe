/**
 * GLEIF (Global Legal Entity Identifier Foundation) Public Registry Provider
 * Authoritative open corporate registry API (no API key or CAPTCHA required).
 */
async function searchGLEIF(companyName, options = {}) {
  const query = String(companyName || '').trim();
  const providerName = 'GLEIF Global Business Registry';
  if (!query) {
    return { provider: providerName, status: 'skipped', entities: [], reason: 'No company name supplied.' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || 6000);

  try {
    const url = `https://api.gleif.org/api/v1/lei-records?filter[fulltext]=${encodeURIComponent(query)}&page[size]=8`;
    const response = await fetch(url, {
      signal: controller.signal,
      headers: {
        Accept: 'application/vnd.api+json',
        'User-Agent': 'VeriSafe-CompanyVerifier/1.0'
      }
    });

    if (!response.ok) {
      return {
        provider: providerName,
        status: 'unavailable',
        entities: [],
        reason: `GLEIF API returned HTTP ${response.status}.`
      };
    }

    const payload = await response.json();
    const records = Array.isArray(payload.data) ? payload.data : [];

    const entities = records.map((rec) => {
      const attrs = rec.attributes || {};
      const entity = attrs.entity || {};
      const reg = attrs.registration || {};
      const addr = entity.legalAddress || {};
      const addressParts = [
        ...(Array.isArray(addr.addressLines) ? addr.addressLines : []),
        addr.city,
        addr.region,
        addr.country
      ].filter(Boolean);

      return {
        entityId: `gleif:${rec.id}`,
        provider: providerName,
        registeredName: (entity.legalName && entity.legalName.name) || 'Unknown',
        registrationNumber: entity.registeredAs || rec.id,
        lei: rec.id,
        status: entity.status || reg.status || 'Unknown',
        jurisdiction: entity.jurisdiction || addr.country || 'Unknown',
        address: addressParts.join(', '),
        officialWebsite: null,
        sourceUrl: `https://search.gleif.org/#/record/${rec.id}`,
        rawConfidence: 'official_registry'
      };
    });

    return {
      provider: providerName,
      status: entities.length > 0 ? 'ok' : 'no_match',
      entities,
      reason: entities.length > 0 ? `Found ${entities.length} matching legal entity record(s).` : 'No matching LEI records found.'
    };
  } catch (err) {
    return {
      provider: providerName,
      status: 'unavailable',
      entities: [],
      reason: err.name === 'AbortError'
        ? 'GLEIF registry lookup timed out.'
        : `GLEIF registry unavailable (${err.message || 'network error'}).`
    };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { searchGLEIF };
