const assert = require('assert');
const CompanyVerificationService = require('../backend/services/companyVerificationService');

async function main() {
  console.log('Running LIVE External Company Verification Lookups (no mocked providers)...\n');

  // 1. Well-known company with identifiable official website
  const wellKnown = await CompanyVerificationService.verifyInternshipOffer({
    companyName: 'Infosys',
    companyWebsite: 'https://www.infosys.com',
    internshipRole: 'Software Engineering Intern',
    recruiterEmail: 'talent@infosys.com'
  });
  console.log('1) Well-known company (Infosys):');
  console.log('   Outcome:', wellKnown.overallOutcome.code, '-', wellKnown.overallOutcome.label);
  console.log('   Identity:', wellKnown.companyIdentity.status, '| Selected:', wellKnown.companyIdentity.selectedEntity && wellKnown.companyIdentity.selectedEntity.registeredName);
  console.log('   Providers:', wellKnown.companyIdentity.providerStatuses.map((p) => `${p.provider}=${p.status}(${p.matchCount})`).join(', '));
  console.log('   Website:', wellKnown.companyIdentity.officialWebsiteVerification.accessible, wellKnown.companyIdentity.officialWebsiteVerification.resolvedDomain);
  console.log('   Recruiter:', wellKnown.recruiterAuthenticity.status);
  console.log('   Listing:', wellKnown.internshipAuthenticity.statusLabel);
  assert.ok(wellKnown.companyIdentity.providerStatuses.length >= 4);

  // 2. Ambiguous company name
  const ambiguous = await CompanyVerificationService.searchCompanies('Delta');
  console.log('\n2) Ambiguous company name ("Delta"):');
  console.log('   Candidates returned:', ambiguous.candidates.length);
  console.log('   Sample names:', ambiguous.candidates.slice(0, 4).map((c) => `${c.registeredName} [${c.provider}]`).join(' | '));

  // 3. Nonexistent company name
  const nonexistent = await CompanyVerificationService.verifyInternshipOffer({
    companyName: 'Zxyvutq99812NonExistentLabs'
  });
  console.log('\n3) Nonexistent company name:');
  console.log('   Outcome:', nonexistent.overallOutcome.code, '| Identity:', nonexistent.companyIdentity.status);
  assert.notStrictEqual(nonexistent.overallOutcome.code, 'GREEN');

  // 4. Mismatched company website
  const mismatched = await CompanyVerificationService.verifyInternshipOffer({
    companyName: 'Microsoft',
    companyWebsite: 'https://example.org',
    recruiterEmail: 'hr@example.org'
  });
  console.log('\n4) Mismatched company website (Microsoft + example.org):');
  console.log('   Outcome:', mismatched.overallOutcome.code, '-', mismatched.overallOutcome.label);
  console.log('   Domain match official:', mismatched.companyIdentity.officialWebsiteVerification.domainMatchesOfficial);
  console.log('   Warnings:', mismatched.riskAssessment.evidenceWarnings.map((w) => w.title));

  // 5. Personal recruiter email
  const personalEmail = await CompanyVerificationService.verifyInternshipOffer({
    companyName: 'Stripe',
    companyWebsite: 'https://stripe.com',
    recruiterEmail: 'hiring.stripe@gmail.com',
    internshipRole: 'Backend Intern'
  });
  console.log('\n5) Personal recruiter email (Stripe + gmail.com):');
  console.log('   Outcome:', personalEmail.overallOutcome.code, '| Recruiter:', personalEmail.recruiterAuthenticity.status);
  assert.strictEqual(personalEmail.recruiterAuthenticity.status, 'personal_email_caution');
  assert.notStrictEqual(personalEmail.overallOutcome.code, 'GREEN');

  // 6. Internship listing that cannot be independently found
  const unconfirmedListing = await CompanyVerificationService.verifyInternshipOffer({
    companyName: 'Infosys',
    companyWebsite: 'https://www.infosys.com',
    internshipRole: 'Quantum Unicorn Intern 9981',
    recruiterEmail: 'talent@infosys.com'
  });
  console.log('\n6) Unconfirmed internship listing:');
  console.log('   Listing status:', unconfirmedListing.internshipAuthenticity.status, '-', unconfirmedListing.internshipAuthenticity.statusLabel);
  assert.ok(unconfirmedListing.internshipAuthenticity.statusLabel.includes('Listing not independently confirmed'));

  console.log('\nLive lookup check completed cleanly.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
