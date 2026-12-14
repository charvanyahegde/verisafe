const dns = require('dns').promises;
const net = require('net');

/**
 * Checks whether an IP address is private, loopback, link-local, or reserved (SSRF protection).
 */
function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10) return true;
    if (parts[0] === 127) return true;
    if (parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
    if (parts[0] >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const norm = ip.toLowerCase();
    if (norm === '::1' || norm === '::') return true;
    if (norm.startsWith('fc') || norm.startsWith('fd') || norm.startsWith('fe80')) return true;
    if (norm.startsWith('::ffff:')) {
      return isPrivateOrReservedIp(norm.replace('::ffff:', ''));
    }
    return false;
  }
  return true;
}

/**
 * Safely parses a user-supplied URL and blocks SSRF targets (localhost, raw private IPs, non-HTTP schemes).
 */
async function validatePublicHttpUrl(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return { ok: false, reason: 'No URL provided.' };

  const normalized = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(normalized);
  } catch (err) {
    return { ok: false, reason: 'Invalid URL syntax.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, reason: `Unsupported protocol "${parsed.protocol}". Only HTTP/HTTPS URLs can be checked.` };
  }

  const host = parsed.hostname.toLowerCase();
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    return { ok: false, reason: 'Local or internal hostnames cannot be externally verified.' };
  }

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      return { ok: false, reason: 'Private or reserved IP addresses are blocked from outbound verification.' };
    }
    return { ok: true, parsed, hostname: host };
  }

  try {
    const resolved = await dns.lookup(host, { all: true });
    if (!resolved || resolved.length === 0) {
      return { ok: false, reason: `Domain "${host}" did not resolve in DNS.` };
    }
    for (const addr of resolved) {
      if (isPrivateOrReservedIp(addr.address)) {
        return { ok: false, reason: `Domain "${host}" resolved to a restricted network address.` };
      }
    }
  } catch (err) {
    return { ok: false, reason: `DNS lookup failed for "${host}" (${err.code || 'unreachable'}).` };
  }

  return { ok: true, parsed, hostname: host };
}

/**
 * Performs a bounded HTTP fetch with manual redirect tracking (to inspect cross-domain redirects safely).
 */
async function safeFetchWithRedirects(rawUrl, options = {}) {
  const maxHops = options.maxHops || 5;
  const timeoutMs = options.timeoutMs || 5500;
  const method = options.method || 'GET';

  let currentUrl = rawUrl;
  const redirectChain = [];

  for (let hop = 0; hop <= maxHops; hop++) {
    const check = await validatePublicHttpUrl(currentUrl);
    if (!check.ok) {
      return {
        ok: false,
        reason: check.reason,
        redirectChain
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetch(check.parsed.href, {
        method,
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'VeriSafe-CompanyVerifier/1.0 (+https://github.com/verisafe)',
          Accept: 'text/html,application/json;q=0.9,*/*;q=0.8'
        }
      });

      const location = response.headers.get('location');
      if (response.status >= 300 && response.status < 400 && location) {
        const nextUrl = new URL(location, check.parsed.href).href;
        redirectChain.push({ from: check.parsed.href, to: nextUrl, status: response.status });
        currentUrl = nextUrl;
        continue;
      }

      let textSnippet = '';
      if (method === 'GET') {
        const rawText = await response.text();
        textSnippet = rawText.slice(0, 180000);
      }

      return {
        ok: true,
        status: response.status,
        finalUrl: check.parsed.href,
        finalDomain: check.parsed.hostname.toLowerCase().replace(/^www\./, ''),
        isHttps: check.parsed.protocol === 'https:',
        redirectChain,
        body: textSnippet
      };
    } catch (err) {
      return {
        ok: false,
        reason: err.name === 'AbortError'
          ? 'Website request timed out.'
          : `Unable to reach website (${err.message || 'network error'}).`,
        redirectChain
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    ok: false,
    reason: 'Too many HTTP redirects encountered.',
    redirectChain
  };
}

function normalizeDomain(urlOrDomain) {
  if (!urlOrDomain) return '';
  try {
    const normalized = /^[a-zA-Z]+:\/\//.test(urlOrDomain) ? urlOrDomain : `https://${urlOrDomain}`;
    return new URL(normalized).hostname.toLowerCase().replace(/^www\./, '');
  } catch (e) {
    return '';
  }
}

function domainsShareOrganization(domainA, domainB) {
  if (!domainA || !domainB) return false;
  const a = domainA.toLowerCase().replace(/^www\./, '');
  const b = domainB.toLowerCase().replace(/^www\./, '');
  return a === b || a.endsWith('.' + b) || b.endsWith('.' + a);
}

module.exports = {
  isPrivateOrReservedIp,
  validatePublicHttpUrl,
  safeFetchWithRedirects,
  normalizeDomain,
  domainsShareOrganization
};
