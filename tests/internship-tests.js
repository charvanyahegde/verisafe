const assert = require('assert');
const InternshipAnalyser = require('../frontend/js/internship-analyser.js');

function runInternshipTests() {
  let passed = 0;

  function test(name, fn) {
    fn();
    passed += 1;
    console.log(`  [PASS] ${name}`);
  }

  console.log('Running VeriSafe Internship Module Tests...');

  test('1. Genuine-looking internship description scores Low Risk', () => {
    const res = InternshipAnalyser.analyzeInternship({
      description:
        'We are looking for a Software Engineering Intern for 12 weeks. Responsibilities include building REST APIs, writing unit tests, and pairing with senior engineers. Required skills: JavaScript, SQL, Git. Candidates complete a coding task and two interviews.',
      companyName: 'CivicStack Software',
      recruiterEmail: 'careers@civicstack.example',
      website: 'https://civicstack.example/careers',
      stipend: '₹20,000/month',
      feeDetails: 'None',
      contactInfo: 'careers@civicstack.example'
    });

    assert.strictEqual(res.riskLevel, 'low');
    assert.ok(res.riskScore <= 29, `Expected <=29, got ${res.riskScore}`);
    assert.ok(res.positiveSignals.length >= 2);
    assert.ok(res.evidence.unverifiedInformation.length > 0);
  });

  test('2. Internship demanding registration fees + free email scores High Risk', () => {
    const res = InternshipAnalyser.analyzeInternship({
      description:
        'Selected for remote internship! Pay ₹799 registration fee before interview to activate your application.',
      companyName: 'FutureCorp',
      recruiterEmail: 'futurecorp.hr@gmail.com',
      website: 'https://bit.ly/future-reg',
      stipend: '₹25,000/month',
      feeDetails: '₹799 registration fee',
      contactInfo: 'WhatsApp only'
    });

    const ids = res.detectedIssues.map((i) => i.id);
    assert.ok(ids.includes('int_registration_fee'));
    assert.ok(ids.includes('int_free_email_official'));
    assert.strictEqual(res.riskLevel, 'high');
    assert.ok(res.detectedIssues.every((i) => i.explanation.includes('Why it matters:')));
  });

  test('3. Unrealistic stipend offer is flagged', () => {
    const res = InternshipAnalyser.analyzeInternship({
      description:
        'Part-time data entry internship! Earn ₹95,000 per month working 1 hour daily from home.',
      companyName: 'QuickEarn Labs',
      recruiterEmail: 'jobs@quickearn.example',
      website: 'https://quickearn.example/apply',
      stipend: '₹95,000/month',
      feeDetails: 'None',
      contactInfo: 'jobs@quickearn.example'
    });

    assert.ok(res.detectedIssues.some((i) => i.id === 'int_unrealistic_stipend'));
    assert.ok(res.riskScore < 60, 'Single medium indicator should not force High Risk');
  });

  test('4. Guaranteed selection without interview is detected', () => {
    const res = InternshipAnalyser.analyzeInternship({
      description:
        'Congratulations! Guaranteed selection without interview for all college students who apply with training fee of ₹1200.',
      companyName: 'EduLaunch',
      recruiterEmail: 'team@edulaunch.example',
      website: 'https://edulaunch.example',
      stipend: 'Unpaid',
      feeDetails: '₹1200 compulsory training fee',
      contactInfo: 'team@edulaunch.example'
    });

    const ids = res.detectedIssues.map((i) => i.id);
    assert.ok(ids.includes('int_guaranteed_selection'));
    assert.ok(ids.includes('int_training_fee'));
    assert.strictEqual(res.riskLevel, 'high');
  });

  test('5. Suspicious / disposable recruiter email domain is flagged', () => {
    const res = InternshipAnalyser.analyzeInternship({
      description:
        'Backend intern role working on Node.js microservices, automated testing, and documentation for 8 weeks with mentor feedback.',
      companyName: 'CloudPulse',
      recruiterEmail: 'hr@mailinator.com',
      website: 'https://cloudpulse.example/jobs',
      stipend: '₹15,000/month',
      feeDetails: 'None',
      contactInfo: 'careers@cloudpulse.example'
    });

    assert.ok(res.detectedIssues.some((i) => i.id === 'int_suspicious_email_domain'));
  });

  test('6. Missing company information triggers indicator cleanly', () => {
    const res = InternshipAnalyser.analyzeInternship({
      description:
        'Looking for marketing interns to manage social media campaigns, draft weekly analytics reports, and collaborate with content designers.',
      companyName: '',
      recruiterEmail: '',
      website: '',
      stipend: '₹8,000/month',
      feeDetails: 'None',
      contactInfo: ''
    });

    const ids = res.detectedIssues.map((i) => i.id);
    assert.ok(ids.includes('int_missing_company_info'));
    assert.ok(ids.includes('int_unclear_contact'));
  });

  test('7. Urgent payment request & sensitive ID harvesting scores High Risk', () => {
    const res = InternshipAnalyser.analyzeInternship({
      description:
        'URGENT HIRING TODAY!! Apply within 2 hours! Send your Aadhaar card, PAN card, and pay ₹1500 security deposit to book your seat immediately!!',
      companyName: 'ApexTech',
      recruiterEmail: 'apextech.hr@yahoo.com',
      website: 'https://t.me/apextech_jobs',
      stipend: '₹30,000/month',
      feeDetails: '₹1500 security deposit',
      contactInfo: 'Telegram only'
    });

    const ids = res.detectedIssues.map((i) => i.id);
    assert.ok(ids.includes('int_payment_to_secure'));
    assert.ok(ids.includes('int_urgency_pressure'));
    assert.ok(ids.includes('int_sensitive_data'));
    assert.ok(ids.includes('int_suspicious_url'));
    assert.strictEqual(res.riskLevel, 'high');
  });

  test('8. Incomplete / vague job description is flagged without falsely calling High Risk', () => {
    const res = InternshipAnalyser.analyzeInternship({
      description: 'Hiring intern now. Good opportunity for students.',
      companyName: 'Local Studio',
      recruiterEmail: 'hello@localstudio.example',
      website: 'https://localstudio.example',
      stipend: '₹10,000/month',
      feeDetails: 'None',
      contactInfo: 'hello@localstudio.example'
    });

    assert.ok(res.detectedIssues.some((i) => i.id === 'int_vague_description'));
    assert.strictEqual(res.riskLevel, 'low');
  });

  test('9. Empty description and invalid email format return clear validation errors', () => {
    const emptyRes = InternshipAnalyser.analyzeInternship({ description: '   ' });
    assert.ok(emptyRes.error);

    const badEmailRes = InternshipAnalyser.analyzeInternship({
      description: 'Valid description with enough details.',
      recruiterEmail: 'not-an-email'
    });
    assert.ok(badEmailRes.error);
  });

  console.log(`Internship Tests Completed: ${passed} passed.\n`);
  return passed;
}

if (require.main === module) {
  runInternshipTests();
}

module.exports = { runInternshipTests };
