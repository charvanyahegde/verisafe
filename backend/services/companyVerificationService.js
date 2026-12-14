const { TTLCache } = require('./cache');
const { searchGLEIF } = require('./providers/gleifProvider');
const { searchOpenCorporates } = require('./providers/openCorporatesProvider');
const { searchMCA } = require('./providers/mcaProvider');
const { searchWikidata } = require('./providers/wikidataProvider');
const { verifyCompanyWebsites } = require('./websiteVerifier');
const { verifyInternshipListing } = require('./listingVerifier');
const { verifyRecruiterEmail } = require('./recruiterVerifier');
const { normalizeDomain, domainsShareOrganization } = require('./networkUtils');
const InternshipAnalyser = require('../../frontend/js/internship-analyser.js');
const RiskEngine = require('../../frontend/js/risk-engine.js');

const searchCache = new TTLCache(10 * 60 * 1000, 150);
const verificationCache = new TTLCache(5 * 60 * 1000, 150);

function getDefaultProviders() {
  return [searchGLEIF, searchWikidata, searchOpenCorporates, searchMCA];
}

function scoreCandidateRelevance(entity, query) {
  const q = String(query || '').trim().toLowerCase();
  const name = String(entity.registeredName || '').trim().toLowerCase();
  let score = 0;

  if (name === q) score += 50;
  else if (name.startsWith(q)) score += 30;
  else if (name.includes(q)) score += 15;

  if (entity.rawConfidence === 'official_registry') score += 25;
  else if (entity.rawConfidence === 'knowledge_base_with_website') score += 18;

  if (entity.officialWebsite) score += 15;
  if (/active/i.test(entity.status || '')) score += 8;
  return score;
}

/**
 * Searches external corporate registry providers for matching company entities.
 */
async function searchCompanies(companyName, options = {}) {
  const cleanName = RiskEngine.sanitizeText(companyName);
  if (!cleanName) {
    return { error: 'Please enter a company name to search.' };
  }

  const cacheKey = cleanName.toLowerCase();
  if (!options.bypassCache && !options.providers) {
    const cached = searchCache.get(cacheKey);
    if (cached) {
      return Object.assign({}, cached, { cached: true });
    }
  }

  const providers = options.providers || getDefaultProviders();
  const providerResults = await Promise.all(
    providers.map((fn) =>
      Promise.resolve(fn(cleanName, options)).catch((err) => ({
        provider: fn.name || 'External Provider',
        status: 'unavailable',
        entities: [],
        reason: err.message || 'Provider error'
      }))
    )
  );

  const allCandidates = [];
  const providerStatuses = [];

  for (const res of providerResults) {
    providerStatuses.push({
      provider: res.provider,
      status: res.status,
      reason: res.reason,
      matchCount: Array.isArray(res.entities) ? res.entities.length : 0,
      manualCheckUrl: res.manualCheckUrl || null
    });
    if (Array.isArray(res.entities)) {
      allCandidates.push(...res.entities);
    }
  }

  allCandidates.sort((a, b) => scoreCandidateRelevance(b, cleanName) - scoreCandidateRelevance(a, cleanName));

  const responsePayload = {
    query: cleanName,
    candidates: allCandidates.slice(0, 15),
    providerStatuses,
    anyProviderReachable: providerStatuses.some((p) => p.status === 'ok' || p.status === 'no_match'),
    cached: false,
    checkedAt: new Date().toISOString()
  };

  if (!options.providers && responsePayload.anyProviderReachable) {
    searchCache.set(cacheKey, responsePayload);
  }

  return responsePayload;
}

function chooseSelectedEntity(candidates, selectedEntityId, companyWebsite) {
  if (!Array.isArray(candidates) || candidates.length === 0) return null;

  if (selectedEntityId) {
    const exact = candidates.find((c) => c.entityId === selectedEntityId);
    if (exact) return exact;
  }

  const userDomain = normalizeDomain(companyWebsite);
  if (userDomain) {
    const domainMatch = candidates.find(
      (c) => c.officialWebsite && domainsShareOrganization(normalizeDomain(c.officialWebsite), userDomain)
    );
    if (domainMatch) return domainMatch;
  }

  return candidates[0];
}

function enrichEntityWithKnownWebsite(selectedEntity, candidates) {
  if (!selectedEntity) return null;
  if (selectedEntity.officialWebsite) return selectedEntity;

  // If the top registry record (e.g., GLEIF) has no website field, check if Wikidata matched a similar entity with an official website
  const targetPrefix = String(selectedEntity.registeredName || '').toLowerCase().split(/\s+/)[0];
  if (targetPrefix.length >= 3) {
    const websiteHolder = candidates.find(
      (c) => c.officialWebsite && String(c.registeredName || '').toLowerCase().includes(targetPrefix)
    );
    if (websiteHolder) {
      return Object.assign({}, selectedEntity, {
        officialWebsite: websiteHolder.officialWebsite,
        websiteSourceUrl: websiteHolder.sourceUrl
      });
    }
  }
  return selectedEntity;
}

/**
 * Performs full end-to-end company, website, listing, recruiter, and heuristic internship verification.
 */
async function verifyInternshipOffer(rawInput, options = {}) {
  const input = {
    companyName: RiskEngine.sanitizeText(rawInput && rawInput.companyName),
    companyWebsite: RiskEngine.sanitizeText(rawInput && rawInput.companyWebsite),
    internshipRole: RiskEngine.sanitizeText(rawInput && rawInput.internshipRole),
    recruiterEmail: RiskEngine.sanitizeText(rawInput && rawInput.recruiterEmail),
    jobApplicationUrl: RiskEngine.sanitizeText(rawInput && (rawInput.jobApplicationUrl || rawInput.website)),
    description: RiskEngine.sanitizeText(rawInput && rawInput.description),
    stipend: RiskEngine.sanitizeText(rawInput && rawInput.stipend),
    feeDetails: RiskEngine.sanitizeText(rawInput && rawInput.feeDetails),
    contactInfo: RiskEngine.sanitizeText(rawInput && rawInput.contactInfo),
    selectedEntityId: RiskEngine.sanitizeText(rawInput && rawInput.selectedEntityId)
  };

  if (!input.companyName && !input.description && !input.companyWebsite && !input.jobApplicationUrl) {
    return {
      error: 'Please enter at least a company name (plus optional website, role, email, or offer text) to verify.'
    };
  }

  if (input.recruiterEmail && !InternshipAnalyser.isValidEmailFormat(input.recruiterEmail)) {
    return { error: 'The recruiter email address format looks invalid.' };
  }

  const cacheKey = JSON.stringify(input).toLowerCase();
  if (!options.bypassCache && !options.providers && !options.skipCache) {
    const cached = verificationCache.get(cacheKey);
    if (cached) {
      return Object.assign({}, cached, { cached: true });
    }
  }

  // 1. Company Registry Search
  const companySearch = input.companyName
    ? await searchCompanies(input.companyName, options)
    : { query: '', candidates: [], providerStatuses: [], anyProviderReachable: false, checkedAt: new Date().toISOString() };

  const rawSelected = chooseSelectedEntity(
    companySearch.candidates,
    input.selectedEntityId,
    input.companyWebsite
  );
  const selectedEntity = enrichEntityWithKnownWebsite(rawSelected, companySearch.candidates);

  // 2. Official Website & Job URL Verification
  const verifyWebFn = options.verifyWebsites || verifyCompanyWebsites;
  const websiteCheck = await verifyWebFn({
    companyWebsite: input.companyWebsite,
    knownOfficialWebsite: selectedEntity && selectedEntity.officialWebsite,
    jobApplicationUrl: input.jobApplicationUrl,
    companyName: input.companyName
  });

  const officialDomainForComparison =
    websiteCheck.knownOfficialDomain ||
    (websiteCheck.accessible ? websiteCheck.resolvedDomain : null) ||
    normalizeDomain(input.companyWebsite) ||
    null;

  // 3. Internship Listing Verification
  const verifyListFn = options.verifyListing || verifyInternshipListing;
  const listingCheck = await verifyListFn({
    companyName: input.companyName || (selectedEntity && selectedEntity.registeredName),
    internshipRole: input.internshipRole,
    officialWebsite: (selectedEntity && selectedEntity.officialWebsite) || input.companyWebsite,
    websiteCheck,
    jobApplicationUrl: input.jobApplicationUrl
  });

  // 4. Recruiter Email Verification
  const recruiterCheck = verifyRecruiterEmail({
    recruiterEmail: input.recruiterEmail,
    knownOfficialDomain: officialDomainForComparison,
    submittedWebsiteDomain: normalizeDomain(input.companyWebsite)
  });

  // 5. Optional 14-point Content Heuristic Analysis (when offer description/details are provided)
  let heuristicResult = null;
  if (input.description) {
    heuristicResult = InternshipAnalyser.analyzeInternship({
      description: input.description,
      companyName: input.companyName,
      recruiterEmail: input.recruiterEmail,
      website: input.jobApplicationUrl || input.companyWebsite,
      stipend: input.stipend,
      feeDetails: input.feeDetails,
      contactInfo: input.contactInfo
    });
  }

  // 6. Synthesize 4-section Evidence & Overall Outcome (GREEN / YELLOW / RED)
  const evidenceWarnings = [];
  const missingVerification = [];
  const positiveEvidence = [];

  // Company identity assessment
  let identityStatus = 'not_found';
  let identityLabel = 'No registered entity found';
  if (!input.companyName) {
    identityStatus = 'inconclusive';
    identityLabel = 'Company name not provided';
    missingVerification.push('Enter a registered company name to search corporate registries.');
  } else if (selectedEntity) {
    identityStatus = 'found';
    identityLabel = companySearch.candidates.length > 1
      ? `Registered entity found (${companySearch.candidates.length} candidate matches — verify the exact entity below)`
      : 'Matching registered entity found';
    positiveEvidence.push(`Registry match: ${selectedEntity.registeredName} (${selectedEntity.provider}).`);
  } else if (!companySearch.anyProviderReachable) {
    identityStatus = 'inconclusive';
    identityLabel = 'Registry providers unavailable — lookup inconclusive';
    missingVerification.push('External company registry APIs were unreachable or require API keys; verify manually via MCA or OpenCorporates.');
  } else {
    missingVerification.push(`No matching corporate record was returned for "${input.companyName}" in available registries.`);
  }

  // Website consistency findings
  if (websiteCheck.domainMatchesOfficial === false) {
    evidenceWarnings.push({
      severity: 'high',
      title: 'Submitted website domain mismatches official company record',
      explanation: `The website provided (${websiteCheck.resolvedDomain || input.companyWebsite}) does not match the official domain on record (${websiteCheck.knownOfficialDomain}).`
    });
  } else if (websiteCheck.accessible && websiteCheck.knownOfficialDomain) {
    positiveEvidence.push(`Official website (${websiteCheck.resolvedDomain}) is accessible and consistent with public records.`);
  } else if (input.companyWebsite && !websiteCheck.accessible) {
    evidenceWarnings.push({
      severity: 'medium',
      title: 'Provided company website could not be reached',
      explanation: websiteCheck.notes[0] || 'The submitted company website failed accessibility verification.'
    });
  } else if (!input.companyWebsite && !(selectedEntity && selectedEntity.officialWebsite)) {
    missingVerification.push('Official company website could not be verified (none supplied or discovered).');
  }

  if (websiteCheck.applicationUrlAnalysis && websiteCheck.applicationUrlAnalysis.redirectsToUnrelatedDomain) {
    evidenceWarnings.push({
      severity: 'high',
      title: 'Application URL redirects to an unrelated domain',
      explanation: `The job application URL resolves to "${websiteCheck.applicationUrlAnalysis.finalDomain}", which does not match "${officialDomainForComparison}".`
    });
  }

  // Recruiter findings
  if (recruiterCheck.status === 'disposable_email_risk') {
    evidenceWarnings.push({
      severity: 'high',
      title: 'Disposable recruiter email domain detected',
      explanation: recruiterCheck.evidence[0]
    });
  } else if (recruiterCheck.status === 'domain_mismatch') {
    evidenceWarnings.push({
      severity: 'high',
      title: 'Recruiter email domain does not match official company domain',
      explanation: recruiterCheck.evidence[0]
    });
  } else if (recruiterCheck.status === 'personal_email_caution') {
    evidenceWarnings.push({
      severity: 'medium',
      title: 'Recruiter uses a personal webmail account',
      explanation: recruiterCheck.evidence[0]
    });
  } else if (recruiterCheck.status === 'matching_evidence') {
    positiveEvidence.push(recruiterCheck.evidence[0]);
  } else if (recruiterCheck.status === 'not_provided') {
    missingVerification.push('Recruiter email was not provided for domain comparison.');
  }

  // Listing findings
  if (listingCheck.status === 'found') {
    positiveEvidence.push(listingCheck.statusLabel + (listingCheck.officialJobListingUrl ? ` (${listingCheck.officialJobListingUrl})` : '.'));
  } else {
    missingVerification.push('Internship listing was not independently confirmed on an official careers page.');
  }

  // Merge heuristic warnings
  if (heuristicResult && !heuristicResult.error) {
    for (const issue of heuristicResult.detectedIssues || []) {
      evidenceWarnings.push({
        severity: issue.severity,
        title: issue.title,
        explanation: issue.explanation
      });
    }
  }

  const hasRedFlag =
    evidenceWarnings.some((w) => w.severity === 'high') ||
    (heuristicResult && heuristicResult.riskLevel === 'high');

  const hasOfficialCompanyMatch = Boolean(
    selectedEntity &&
    (selectedEntity.rawConfidence === 'official_registry' || selectedEntity.rawConfidence === 'knowledge_base_with_website')
  );

  const hasStrongGreenSupport = Boolean(
    !hasRedFlag &&
    evidenceWarnings.length === 0 &&
    hasOfficialCompanyMatch &&
    websiteCheck.accessible &&
    websiteCheck.domainMatchesOfficial !== false &&
    (recruiterCheck.status === 'matching_evidence' || listingCheck.status === 'found')
  );

  let overallOutcome;
  if (hasRedFlag) {
    overallOutcome = {
      code: 'RED',
      label: 'Significant Suspicious Indicators',
      tone: 'risk-high',
      summary: 'Evidence-supported warning signs were detected (such as domain mismatch, unrelated redirects, disposable email, or fee/data demands). Do not share sensitive IDs or pay any fees.'
    };
  } else if (hasStrongGreenSupport) {
    overallOutcome = {
      code: 'GREEN',
      label: 'Strong Supporting Evidence',
      tone: 'risk-low',
      summary: 'Registered entity, accessible official website, and supporting recruiter/listing signals align without detected red flags. Still confirm your offer directly through the company careers portal.'
    };
  } else {
    overallOutcome = {
      code: 'YELLOW',
      label: 'Partially Verified or Insufficient Evidence',
      tone: 'risk-medium',
      summary: 'Some details matched or could not be independently confirmed. A registered company name alone does not confirm an internship offer — verify through official channels before proceeding.'
    };
  }

  const recommendedNextSteps = [];
  if (overallOutcome.code === 'RED') {
    recommendedNextSteps.push('Do not pay registration, training, or deposit fees, and do not share Aadhaar, PAN, passport, or banking credentials.');
  }
  if (listingCheck.status !== 'found') {
    recommendedNextSteps.push('Visit the company\'s verified official website directly via search and check its Careers page to confirm this internship role exists.');
  }
  if (recruiterCheck.status === 'personal_email_caution' || recruiterCheck.status === 'domain_mismatch') {
    recommendedNextSteps.push('Contact the company using an official HR email or careers contact form on their verified domain to confirm the recruiter.');
  }
  if (companySearch.candidates.length > 1) {
    recommendedNextSteps.push('Multiple companies share a similar name; confirm the exact CIN/registration number and jurisdiction match your offer.');
  }
  recommendedNextSteps.push('Ask your university placement office or a mentor if anything feels rushed or unclear.');

  const report = {
    verifiedAt: new Date().toISOString(),
    cached: false,
    overallOutcome,
    companyIdentity: {
      status: identityStatus,
      statusLabel: identityLabel,
      selectedEntity,
      candidateEntities: companySearch.candidates,
      providerStatuses: companySearch.providerStatuses,
      officialWebsiteVerification: websiteCheck
    },
    internshipAuthenticity: listingCheck,
    recruiterAuthenticity: recruiterCheck,
    riskAssessment: {
      outcomeCode: overallOutcome.code,
      outcomeLabel: overallOutcome.label,
      evidenceWarnings,
      positiveEvidence,
      missingVerification,
      heuristicAnalysis: heuristicResult && !heuristicResult.error ? heuristicResult : null,
      recommendedNextSteps
    },
    disclaimer:
      'VeriSafe reports verifiable public data and observable patterns. Even a GREEN result is supporting evidence rather than a guarantee; never assign trust solely from a company name or HTTPS lock icon.'
  };

  if (!options.providers && !options.skipCache && companySearch.anyProviderReachable) {
    verificationCache.set(cacheKey, report);
  }

  return report;
}

module.exports = {
  searchCompanies,
  verifyInternshipOffer,
  _caches: { searchCache, verificationCache }
};
