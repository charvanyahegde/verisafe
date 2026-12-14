/**
 * OpenCorporates Registry Provider
 * Uses OPENCORPORATES_API_TOKEN from environment variables when available.
 */
async function searchOpenCorporates(companyName, options = {}) {
  const query = String(companyName || '').trim();
  const providerName = 'OpenCorporates';
  if (!query) {
    return { provider: providerName, status: 'skipped', entities: [], reason: 'No company name supplied.' };
  }

  const token = process.env.OPENCORPORATES_API_TOKEN || '';
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || 5500);

  try {
    const tokenParam = token ? `&api_token=${encodeURIComponent(token)}` : '';
    const url = `https://api.opencorporates.com/v0.4/companies/search?q=${encodeURIComponent(query)}&per_page=8${tokenParam}`;

    const response = await fetch(url, {
      signal: controller.signal,
      headers: {
        Accept: 'application/json',
        'User-Agent': 'VeriSafe-CompanyVerifier/1.0'
      }
    });

    if (response.status === 401 || response.status === 403 || response.status === 429) {
      return {
        provider: providerName,
        status: 'unavailable',
        entities: [],
        reason: response.status === 429
          ? 'OpenCorporates rate limit reached; try again later or configure OPENCORPORATES_API_TOKEN.'
          : 'OpenCorporates API requires OPENCORPORATES_API_TOKEN for access from this environment.',
        manualCheckUrl: `https://opencorporates.com/companies?q=${encodeURIComponent(query)}`
      };
    }

    if (!response.ok) {
      return {
        provider: providerName,
        status: 'unavailable',
        entities: [],
        reason: `OpenCorporates returned HTTP ${response.status}.`,
        manualCheckUrl: `https://opencorporates.com/companies?q=${encodeURIComponent(query)}`
      };
    }

    const payload = await response.json();
    const companies = (payload.results && Array.isArray(payload.results.companies))
      ? payload.results.companies
      : [];

    const entities = companies.map((entry) => {
      const c = entry.company || {};
      return {
        entityId: `oc:${c.jurisdiction_code || 'xx'}:${c.company_number || c.name}`,
        provider: providerName,
        registeredName: c.name || 'Unknown',
        registrationNumber: c.company_number || 'Not listed',
        status: c.current_status || (c.inactive ? 'Inactive' : 'Unknown'),
        jurisdiction: (c.jurisdiction_code || 'Unknown').toUpperCase(),
        incorporationDate: c.incorporation_date || null,
        address: c.registered_address_in_full || '',
        officialWebsite: null,
        sourceUrl: c.opencorporates_url || `https://opencorporates.com/companies?q=${encodeURIComponent(query)}`,
        rawConfidence: 'official_registry'
      };
    });

    return {
      provider: providerName,
      status: entities.length > 0 ? 'ok' : 'no_match',
      entities,
      reason: entities.length > 0 ? `Found ${entities.length} record(s) in OpenCorporates.` : 'No matching records found in OpenCorporates.'
    };
  } catch (err) {
    return {
      provider: providerName,
      status: 'unavailable',
      entities: [],
      reason: err.name === 'AbortError'
        ? 'OpenCorporates lookup timed out.'
        : `OpenCorporates unavailable (${err.message || 'network error'}).`,
      manualCheckUrl: `https://opencorporates.com/companies?q=${encodeURIComponent(query)}`
    };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { searchOpenCorporates };
