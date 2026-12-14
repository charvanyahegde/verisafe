const {
  safeFetchWithRedirects,
  normalizeDomain,
  domainsShareOrganization
} = require('./networkUtils');

const KNOWN_ATS_DOMAINS = [
  'greenhouse.io', 'boards.greenhouse.io', 'lever.co', 'jobs.lever.co',
  'myworkdayjobs.com', 'ashbyhq.com', 'jobs.ashbyhq.com', 'smartrecruiters.com',
  'icims.com', 'jobvite.com', 'linkedin.com', 'internshala.com', 'naukri.com', 'indeed.com'
];

function stripHtmlToText(html) {
  return String(html || '')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractRoleKeywords(roleTitle) {
  const stopWords = new Set(['intern', 'internship', 'trainee', 'the', 'and', 'for', 'in', 'of', 'at', 'remote']);
  return String(roleTitle || '')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((tok) => tok.length >= 3 && !stopWords.has(tok));
}

function pageMentionsRole(pageText, roleTitle, companyName) {
  const lower = pageText.toLowerCase();
  if (!lower) return false;
  const fullRole = String(roleTitle || '').trim().toLowerCase();
  if (fullRole && lower.includes(fullRole)) return true;

  const roleKeywords = extractRoleKeywords(roleTitle);
  const companyToken = String(companyName || '').trim().toLowerCase().split(/\s+/)[0];
  const matchedKeywords = roleKeywords.filter((kw) => lower.includes(kw));

  const hasInternshipWord = /intern|internship|student|graduate|early career|apprentice/i.test(lower);
  const hasCompany = !companyToken || companyToken.length < 3 || lower.includes(companyToken);

  return hasCompany && hasInternshipWord && (roleKeywords.length === 0 || matchedKeywords.length >= 1);
}

/**
 * Checks whether the submitted internship role appears on the application URL or official careers paths.
 */
async function verifyInternshipListing({
  companyName,
  internshipRole,
  officialWebsite,
  websiteCheck,
  jobApplicationUrl
}) {
  const checkedAt = new Date().toISOString();
  const baseWebsite = officialWebsite || (websiteCheck && websiteCheck.checkedUrl) || '';
  const officialDomain = (websiteCheck && (websiteCheck.knownOfficialDomain || websiteCheck.resolvedDomain)) ||
    normalizeDomain(baseWebsite);

  const report = {
    status: 'not_found',
    statusLabel: 'Listing not independently confirmed',
    internshipTitle: internshipRole || 'Not specified',
    companyName: companyName || 'Not specified',
    officialJobListingUrl: null,
    availability: 'Unconfirmed',
    sourceNotes: [],
    lastCheckedAt: checkedAt
  };

  if (!internshipRole && !jobApplicationUrl) {
    report.status = 'inconclusive';
    report.statusLabel = 'Listing not independently confirmed (no role or application URL provided)';
    report.sourceNotes.push('Provide an internship role title and application URL or official company website to verify listing presence.');
    return report;
  }

  // 1. Check submitted application URL directly if it lives on the official domain or a known ATS
  if (jobApplicationUrl && websiteCheck && websiteCheck.applicationUrlAnalysis) {
    const appInfo = websiteCheck.applicationUrlAnalysis;
    const appDomain = appInfo.finalDomain || normalizeDomain(jobApplicationUrl);
    const onOfficialSite = officialDomain && appDomain && domainsShareOrganization(appDomain, officialDomain);
    const onKnownAts = appDomain && KNOWN_ATS_DOMAINS.some((ats) => domainsShareOrganization(appDomain, ats));

    if (appInfo.accessible && (onOfficialSite || onKnownAts)) {
      const fetched = await safeFetchWithRedirects(appInfo.finalUrl || jobApplicationUrl, { method: 'GET', timeoutMs: 4500 });
      if (fetched.ok && fetched.status < 400) {
        const plain = stripHtmlToText(fetched.body);
        if (pageMentionsRole(plain, internshipRole, companyName)) {
          report.status = 'found';
          report.statusLabel = onOfficialSite
            ? 'Official company listing verified'
            : 'Listed on recognized recruitment platform';
          report.officialJobListingUrl = fetched.finalUrl;
          report.availability = `Accessible (HTTP ${fetched.status})`;
          report.sourceNotes.push(
            `Found matching role signals on ${onOfficialSite ? 'the official company domain' : appDomain}.`
          );
          return report;
        }
        report.sourceNotes.push(
          `The URL (${fetched.finalUrl}) was reachable, but specific text matching "${internshipRole || 'internship'}" could not be confirmed (the page may load jobs dynamically via JavaScript).`
        );
      }
    } else if (appInfo.error) {
      report.sourceNotes.push(`Application URL check failed: ${appInfo.error}`);
    } else if (appInfo.redirectsToUnrelatedDomain) {
      report.sourceNotes.push(
        `Application URL resolves to "${appDomain}", which does not match "${officialDomain}".`
      );
    }
  }

  // 2. Probe common official careers paths on the verified official company website
  if (baseWebsite && websiteCheck && websiteCheck.accessible) {
    let origin;
    try {
      origin = new URL(/^[a-zA-Z]+:\/\//.test(baseWebsite) ? baseWebsite : `https://${baseWebsite}`).origin;
    } catch (e) {
      origin = '';
    }

    if (origin) {
      const candidatePaths = ['/careers', '/jobs', '/internships'];
      for (const p of candidatePaths) {
        const target = origin + p;
        const resp = await safeFetchWithRedirects(target, { method: 'GET', timeoutMs: 3500 });
        if (resp.ok && resp.status >= 200 && resp.status < 300) {
          const plain = stripHtmlToText(resp.body);
          if (pageMentionsRole(plain, internshipRole, companyName)) {
            report.status = 'found';
            report.statusLabel = 'Matching role signal found on official careers page';
            report.officialJobListingUrl = resp.finalUrl;
            report.availability = `Accessible (HTTP ${resp.status})`;
            report.sourceNotes.push(`Careers page at ${resp.finalUrl} referenced matching internship/role terms.`);
            return report;
          }
          report.officialJobListingUrl = resp.finalUrl;
          report.availability = `Careers page reachable (HTTP ${resp.status})`;
          report.sourceNotes.push(
            `Official careers page (${resp.finalUrl}) is reachable, though this specific listing was not visible in static HTML.`
          );
          break;
        }
      }
    }
  }

  if (report.sourceNotes.length === 0) {
    report.sourceNotes.push(
      'No public job listing matching this role could be independently confirmed. Many official careers portals render listings client-side or require login.'
    );
  }

  return report;
}

module.exports = { verifyInternshipListing };
