const {
  safeFetchWithRedirects,
  normalizeDomain,
  domainsShareOrganization
} = require('./networkUtils');

/**
 * Verifies official company website accessibility, HTTPS availability, redirects,
 * and domain consistency against known official entity website & job application URL.
 */
async function verifyCompanyWebsites({ companyWebsite, knownOfficialWebsite, jobApplicationUrl, companyName }) {
  const checkedAt = new Date().toISOString();
  const userDomain = normalizeDomain(companyWebsite);
  const officialDomain = normalizeDomain(knownOfficialWebsite);
  const targetWebsiteUrl = companyWebsite || knownOfficialWebsite || '';

  const result = {
    checkedUrl: targetWebsiteUrl || null,
    accessible: false,
    httpStatus: null,
    httpsAvailable: false,
    resolvedDomain: null,
    knownOfficialDomain: officialDomain || null,
    domainMatchesOfficial: null,
    applicationUrlAnalysis: null,
    redirectChain: [],
    httpsNote: 'HTTPS encrypts data in transit; VeriSafe never treats HTTPS alone as proof of company legitimacy.',
    notes: [],
    checkedAt
  };

  if (!targetWebsiteUrl) {
    result.notes.push('No company website URL was provided or discovered in public records.');
  } else {
    const fetchRes = await safeFetchWithRedirects(targetWebsiteUrl, { method: 'GET' });
    result.redirectChain = fetchRes.redirectChain || [];

    if (!fetchRes.ok) {
      result.notes.push(fetchRes.reason || 'Website could not be reached.');
    } else {
      result.accessible = fetchRes.status >= 200 && fetchRes.status < 400;
      result.httpStatus = fetchRes.status;
      result.httpsAvailable = Boolean(fetchRes.isHttps);
      result.resolvedDomain = fetchRes.finalDomain;

      if (fetchRes.status === 403 || fetchRes.status === 405) {
        result.notes.push(
          `Website responded with HTTP ${fetchRes.status} (automated request filtering / bot protection); domain resolved, though automated content inspection was blocked.`
        );
      } else if (fetchRes.status >= 400) {
        result.notes.push(`Website returned HTTP error status ${fetchRes.status}.`);
      }

      if (!result.httpsAvailable) {
        result.notes.push('Website resolved over plain HTTP rather than HTTPS.');
      }
    }

    if (officialDomain && (result.resolvedDomain || userDomain)) {
      const candidateToCompare = result.resolvedDomain || userDomain;
      result.domainMatchesOfficial = domainsShareOrganization(candidateToCompare, officialDomain);
      if (!result.domainMatchesOfficial) {
        result.notes.push(
          `Submitted website domain (${candidateToCompare}) does not match the official domain listed in public records (${officialDomain}).`
        );
      } else {
        result.notes.push(
          `Website domain (${candidateToCompare}) is consistent with the known official domain (${officialDomain}).`
        );
      }
    } else if (userDomain && companyName) {
      const compactCompany = companyName.toLowerCase().replace(/[^a-z0-9]/g, '');
      const compactDomain = userDomain.split('.')[0].replace(/[^a-z0-9]/g, '');
      if (compactCompany.length >= 4 && !compactDomain.includes(compactCompany.slice(0, 4)) && !compactCompany.includes(compactDomain)) {
        result.notes.push(
          `Provided website domain (${userDomain}) does not clearly reflect the company name "${companyName}" and could not be matched against a registry website.`
        );
      }
    }
  }

  // Analyze job application URL & cross-domain redirects
  if (jobApplicationUrl) {
    const appDomain = normalizeDomain(jobApplicationUrl);
    const appFetch = await safeFetchWithRedirects(jobApplicationUrl, { method: 'GET' });

    const finalAppDomain = appFetch.ok ? appFetch.finalDomain : appDomain;
    const referenceOfficial = officialDomain || result.resolvedDomain || userDomain;
    const redirectsToUnrelated = Boolean(
      referenceOfficial &&
      finalAppDomain &&
      !domainsShareOrganization(finalAppDomain, referenceOfficial)
    );

    result.applicationUrlAnalysis = {
      submittedUrl: jobApplicationUrl,
      accessible: Boolean(appFetch.ok && appFetch.status >= 200 && appFetch.status < 400),
      httpStatus: appFetch.ok ? appFetch.status : null,
      httpsAvailable: appFetch.ok ? Boolean(appFetch.isHttps) : /^https:\/\//i.test(jobApplicationUrl),
      finalUrl: appFetch.ok ? appFetch.finalUrl : jobApplicationUrl,
      finalDomain: finalAppDomain || null,
      redirectChain: appFetch.redirectChain || [],
      redirectsToUnrelatedDomain: redirectsToUnrelated,
      error: appFetch.ok ? null : appFetch.reason
    };

    if (redirectsToUnrelated) {
      result.notes.push(
        `Application URL resolves to "${finalAppDomain}", which is unrelated to the company domain "${referenceOfficial}".`
      );
    }
  }

  return result;
}

module.exports = { verifyCompanyWebsites };
