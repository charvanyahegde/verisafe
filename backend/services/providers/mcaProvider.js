/**
 * India Ministry of Corporate Affairs (MCA) Master Data Provider
 * Queries data.gov.in MCA API when DATA_GOV_IN_API_KEY and MCA_RESOURCE_ID are configured.
 * Never bypasses CAPTCHA or access controls on mca.gov.in.
 */
async function searchMCA(companyName, options = {}) {
  const query = String(companyName || '').trim();
  const providerName = 'Ministry of Corporate Affairs (India)';
  const manualUrl = 'https://www.mca.gov.in/mcafoportal/viewCompanyMasterData.do';

  if (!query) {
    return { provider: providerName, status: 'skipped', entities: [], reason: 'No company name supplied.' };
  }

  const apiKey = process.env.DATA_GOV_IN_API_KEY;
  const resourceId = process.env.MCA_RESOURCE_ID || '4dbe5667-7b6b-41d7-82af-211562424d9a';

  if (!apiKey) {
    return {
      provider: providerName,
      status: 'unavailable',
      entities: [],
      reason: 'Automated MCA lookup requires DATA_GOV_IN_API_KEY in backend environment variables (direct MCA web lookup is CAPTCHA-protected).',
      manualCheckUrl: manualUrl
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || 6000);

  try {
    const url = `https://api.data.gov.in/resource/${encodeURIComponent(resourceId)}?api-key=${encodeURIComponent(apiKey)}&format=json&limit=8&filters[CompanyName]=${encodeURIComponent(query.toUpperCase())}`;
    const response = await fetch(url, {
      signal: controller.signal,
      headers: {
        Accept: 'application/json',
        'User-Agent': 'VeriSafe-CompanyVerifier/1.0'
      }
    });

    if (!response.ok) {
      return {
        provider: providerName,
        status: 'unavailable',
        entities: [],
        reason: `MCA / data.gov.in API returned HTTP ${response.status}.`,
        manualCheckUrl: manualUrl
      };
    }

    const payload = await response.json();
    const rows = Array.isArray(payload.records) ? payload.records : [];

    const entities = rows.map((row) => {
      const cin = row.CIN || row.CorporateIdentificationNumber || row.cin || 'Not listed';
      const name = row.CompanyName || row.company_name || query;
      return {
        entityId: `mca:${cin}`,
        provider: providerName,
        registeredName: name,
        registrationNumber: cin,
        status: row.CompanyStatus || row.company_status || 'Unknown',
        jurisdiction: row.CompanyStateCode || row.ROC || 'India (MCA)',
        incorporationDate: row.CompanyRegistrationdate_date || null,
        address: row.Registered_Office_Address || '',
        officialWebsite: null,
        sourceUrl: manualUrl,
        rawConfidence: 'official_registry'
      };
    });

    return {
      provider: providerName,
      status: entities.length > 0 ? 'ok' : 'no_match',
      entities,
      reason: entities.length > 0 ? `Found ${entities.length} MCA record(s).` : 'No exact MCA master data match returned.'
    };
  } catch (err) {
    return {
      provider: providerName,
      status: 'unavailable',
      entities: [],
      reason: err.name === 'AbortError'
        ? 'MCA API request timed out.'
        : `MCA API unavailable (${err.message || 'network error'}).`,
      manualCheckUrl: manualUrl
    };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { searchMCA };
