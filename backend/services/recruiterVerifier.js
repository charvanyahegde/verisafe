const InternshipAnalyser = require('../../frontend/js/internship-analyser.js');
const { domainsShareOrganization } = require('./networkUtils');

/**
 * Evaluates recruiter email domain against the company's official domain.
 * Never claims an employee is verified solely because an email domain matches.
 */
function verifyRecruiterEmail({ recruiterEmail, knownOfficialDomain, submittedWebsiteDomain }) {
  const cleanEmail = String(recruiterEmail || '').trim();
  const checkedAt = new Date().toISOString();

  if (!cleanEmail) {
    return {
      status: 'not_provided',
      statusLabel: 'Recruiter email not provided',
      recruiterEmail: null,
      emailDomain: null,
      officialDomainCompared: knownOfficialDomain || submittedWebsiteDomain || null,
      evidence: ['No recruiter email address was entered to compare against the company domain.'],
      cautionNote: null,
      checkedAt
    };
  }

  if (!InternshipAnalyser.isValidEmailFormat(cleanEmail)) {
    return {
      status: 'invalid_format',
      statusLabel: 'Invalid email format',
      recruiterEmail: cleanEmail,
      emailDomain: null,
      officialDomainCompared: knownOfficialDomain || submittedWebsiteDomain || null,
      evidence: ['The provided recruiter email does not follow standard email address syntax.'],
      cautionNote: 'Verify the exact email address from the original offer.',
      checkedAt
    };
  }

  const emailDomain = cleanEmail.split('@')[1].toLowerCase();
  const referenceDomain = knownOfficialDomain || submittedWebsiteDomain || null;

  if (InternshipAnalyser.DISPOSABLE_OR_SUSPICIOUS_EMAIL_DOMAINS.has(emailDomain)) {
    return {
      status: 'disposable_email_risk',
      statusLabel: 'Disposable email service detected',
      recruiterEmail: cleanEmail,
      emailDomain,
      officialDomainCompared: referenceDomain,
      evidence: [`"${emailDomain}" is a temporary/disposable email provider not used for legitimate corporate hiring.`],
      cautionNote: 'Strong warning sign — treat offers from disposable domains with extreme caution.',
      checkedAt
    };
  }

  if (InternshipAnalyser.FREE_EMAIL_DOMAINS.has(emailDomain)) {
    return {
      status: 'personal_email_caution',
      statusLabel: 'Personal webmail account used',
      recruiterEmail: cleanEmail,
      emailDomain,
      officialDomainCompared: referenceDomain,
      evidence: [
        `Recruiter email uses a free personal webmail service (${emailDomain}) rather than a corporate domain.`
      ],
      cautionNote: 'Additional caution required: anyone can register a free Gmail/Yahoo address using a company name.',
      checkedAt
    };
  }

  if (referenceDomain) {
    if (domainsShareOrganization(emailDomain, referenceDomain)) {
      return {
        status: 'matching_evidence',
        statusLabel: 'Email domain matches company domain',
        recruiterEmail: cleanEmail,
        emailDomain,
        officialDomainCompared: referenceDomain,
        evidence: [
          `Email domain (${emailDomain}) matches the company domain (${referenceDomain}).`,
          'Note: Domain alignment is supporting evidence only — VeriSafe cannot independently confirm that the sender is an authorized employee without checking with the company directly.'
        ],
        cautionNote: 'Check email headers/SPF/DKIM in your inbox and confirm via the company\'s official careers contact.',
        checkedAt
      };
    }

    return {
      status: 'domain_mismatch',
      statusLabel: 'Recruiter email domain does not match official domain',
      recruiterEmail: cleanEmail,
      emailDomain,
      officialDomainCompared: referenceDomain,
      evidence: [
        `Recruiter email domain (${emailDomain}) differs from the company domain (${referenceDomain}).`
      ],
      cautionNote: 'Suspicious domain mismatch unless verified as an authorized staffing partner.',
      checkedAt
    };
  }

  return {
    status: 'unverified_custom_domain',
    statusLabel: 'Custom domain (no official company domain to compare)',
    recruiterEmail: cleanEmail,
    emailDomain,
    officialDomainCompared: null,
    evidence: [
      `Recruiter uses custom domain "${emailDomain}", but no official company domain was confirmed to compare against.`
    ],
    cautionNote: 'Independently check whether this domain belongs to the claimed company.',
    checkedAt
  };
}

module.exports = { verifyRecruiterEmail };
