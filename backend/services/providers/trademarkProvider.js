/**
 * Trademark Registry Provider
 * Supports optional TRADEMARK_API_URL + TRADEMARK_API_KEY from environment variables.
 * Never scrapes CAPTCHA-protected portals (such as India IP India public web search).
 */
async function searchTrademarks(brandName, options = {}) {
  const query = String(brandName || '').trim();
  const lastCheckedAt = new Date().toISOString();

  const manualLinks = [
    {
      label: 'IP India Trademark Public Search',
      url: 'https://ipindiaonline.gov.in/tmrpublicsearch/frmmain.aspx'
    },
    {
      label: 'USPTO Trademark Search',
      url: 'https://tmsearch.uspto.gov/'
    },
    {
      label: 'WIPO Global Brand Database',
      url: 'https://branddb.wipo.int/'
    }
  ];

  if (!query) {
    return {
      status: 'unavailable',
      statusLabel: 'Unable to independently verify',
      trademarks: [],
      manualLinks,
      reason: 'No brand name supplied for trademark lookup.',
      lastCheckedAt
    };
  }

  const apiUrl = process.env.TRADEMARK_API_URL;
  const apiKey = process.env.TRADEMARK_API_KEY;

  if (!apiUrl || !apiKey) {
    return {
      status: 'unavailable',
      statusLabel: 'Unable to independently verify',
      trademarks: [],
      manualLinks,
      reason:
        'Automated trademark database access is not configured (TRADEMARK_API_URL / TRADEMARK_API_KEY). India IP India public search uses CAPTCHA protection, so VeriSafe provides direct official links instead of bypassing CAPTCHA.',
      lastCheckedAt
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || 6000);

  try {
    const targetUrl = `${apiUrl}${apiUrl.includes('?') ? '&' : '?'}q=${encodeURIComponent(query)}`;
    const response = await fetch(targetUrl, {
      signal: controller.signal,
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${apiKey}`,
        'User-Agent': 'VeriSafe-BrandVerifier/1.0'
      }
    });

    if (!response.ok) {
      return {
        status: 'unavailable',
        statusLabel: 'Unable to independently verify',
        trademarks: [],
        manualLinks,
        reason: `Configured trademark API returned HTTP ${response.status}.`,
        lastCheckedAt
      };
    }

    const payload = await response.json();
    const list = Array.isArray(payload.trademarks) ? payload.trademarks : [];
    return {
      status: list.length > 0 ? 'found' : 'not_found',
      statusLabel: list.length > 0 ? 'Trademark record(s) found' : 'Unable to independently verify (no matching trademark record)',
      trademarks: list.map((tm) => ({
        wordmark: tm.wordmark || query,
        owner: tm.owner || 'Unknown',
        registrationNumber: tm.registrationNumber || 'Not listed',
        status: tm.status || 'Unknown',
        jurisdiction: tm.jurisdiction || 'Unknown',
        sourceUrl: tm.sourceUrl || manualLinks[0].url
      })),
      manualLinks,
      reason: list.length > 0 ? `Found ${list.length} trademark record(s).` : 'No matching trademark records returned.',
      lastCheckedAt
    };
  } catch (err) {
    return {
      status: 'unavailable',
      statusLabel: 'Unable to independently verify',
      trademarks: [],
      manualLinks,
      reason: err.name === 'AbortError'
        ? 'Trademark API lookup timed out.'
        : `Trademark API unavailable (${err.message || 'network error'}).`,
      lastCheckedAt
    };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { searchTrademarks };
