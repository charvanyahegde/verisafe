/**
 * VeriSafe Internship Scam & Fraudulent Job Offer Analyser
 * Transparent rule-based detection across 14 fraud indicators.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./risk-engine.js'), require('./qr-analyser.js'));
  } else {
    root.VeriSafeInternshipAnalyser = factory(root.VeriSafeRiskEngine, root.VeriSafeQRAnalyser);
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function (RiskEngine, QRAnalyser) {
  'use strict';

  const FREE_EMAIL_DOMAINS = new Set([
    'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.in', 'ymail.com',
    'outlook.com', 'hotmail.com', 'live.com', 'aol.com', 'icloud.com',
    'proton.me', 'protonmail.com', 'rediffmail.com', 'zoho.com', 'gmx.com'
  ]);

  const DISPOSABLE_OR_SUSPICIOUS_EMAIL_DOMAINS = new Set([
    'mailinator.com', 'tempmail.com', '10minutemail.com', 'guerrillamail.com',
    'yopmail.com', 'sharklasers.com', 'trashmail.com', 'getnada.com'
  ]);

  function isValidEmailFormat(email) {
    if (!email) return true; // empty is handled as missing info
    return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
  }

  function extractDomainFromUrl(urlString) {
    if (!urlString) return '';
    try {
      const normalized = /^[a-zA-Z]+:\/\//.test(urlString) ? urlString : 'https://' + urlString;
      return new URL(normalized).hostname.toLowerCase().replace(/^www\./, '');
    } catch (e) {
      return '';
    }
  }

  function extractNumbersWithContext(text) {
    const matches = [];
    const regex = /(?:rs\.?|inr|₹|\$|usd)?\s*(\d[\d,]{2,7})\s*(?:\/?\s*(?:month|mo|pm|week|wk|per\s*month|per\s*week|stipend|inr|rs))?/gi;
    let m;
    while ((m = regex.exec(text)) !== null) {
      const numeric = Number(m[1].replace(/,/g, ''));
      if (Number.isFinite(numeric)) {
        matches.push({ value: numeric, snippet: m[0].trim() });
      }
    }
    return matches;
  }

  /**
   * Analyses user-provided internship details using 14 transparent heuristic checks.
   * @param {object} input
   * @param {object} [options]
   */
  function analyzeInternship(input, options = {}) {
    const data = {
      description: RiskEngine.sanitizeText(input && input.description),
      companyName: RiskEngine.sanitizeText(input && input.companyName),
      recruiterEmail: RiskEngine.sanitizeText(input && input.recruiterEmail),
      website: RiskEngine.sanitizeText(input && input.website),
      stipend: RiskEngine.sanitizeText(input && input.stipend),
      feeDetails: RiskEngine.sanitizeText(input && input.feeDetails),
      contactInfo: RiskEngine.sanitizeText(input && input.contactInfo)
    };

    if (!data.description) {
      return { error: 'Please paste an internship description before running the analysis.' };
    }

    if (data.recruiterEmail && !isValidEmailFormat(data.recruiterEmail)) {
      return { error: 'The recruiter email address format looks invalid. Please check it or leave it blank.' };
    }

    const combinedText = [
      data.description,
      data.companyName,
      data.stipend,
      data.feeDetails,
      data.contactInfo
    ].filter(Boolean).join('\n');

    const descLower = data.description.toLowerCase();
    const feeLower = data.feeDetails.toLowerCase();
    const stipendLower = data.stipend.toLowerCase();
    const contactLower = data.contactInfo.toLowerCase();
    const allLower = combinedText.toLowerCase();

    const indicators = [];
    const positiveSignals = [];
    const recommendations = [];

    // 1. Registration fees demanded before selection
    const regFeeRegex = /(registration\s*fee|reg\.?\s*fee|application\s*fee|enrollment\s*fee|form\s*fee|processing\s*fee|verification\s*fee|onboarding\s*fee)/i;
    const feeAmountRegex = /(pay|fee|charge|deposit|rs\.?|₹|\$|inr)\s*\d{2,5}/i;
    if (regFeeRegex.test(allLower) && !/no\s*(registration|application|training)?\s*fee|free\s*of\s*cost|zero\s*fee/i.test(allLower)) {
      indicators.push({
        id: 'int_registration_fee',
        title: 'Registration or application fee mentioned',
        severity: 'high',
        explanation: 'Why it matters: Legitimate employers do not charge students a registration or application fee just to apply or be evaluated for an internship.'
      });
    } else if (feeLower && !/none|no|zero|free|nil|n\/a/i.test(feeLower) && feeAmountRegex.test(feeLower)) {
      indicators.push({
        id: 'int_registration_fee',
        title: 'Upfront fee specified in fee details',
        severity: 'high',
        explanation: 'Why it matters: Any mandatory upfront fee before starting work is one of the strongest warning signs of an internship scam.'
      });
    }

    // 2. Training fees presented as compulsory
    const trainingFeeRegex = /(compulsory|mandatory|required|paid)?\s*(training|certification|workshop|boot\s*camp|course)\s*(fee|charge|cost|payment|amount)/i;
    const payForTrainingRegex = /(pay|fee|charges?)\s*(for|towards)?\s*(mandatory|compulsory)?\s*(training|certificate|kit)/i;
    if ((trainingFeeRegex.test(allLower) || payForTrainingRegex.test(allLower)) && !/no\s*training\s*fee|free\s*training/i.test(allLower)) {
      indicators.push({
        id: 'int_training_fee',
        title: 'Compulsory paid training or certification fee',
        severity: 'high',
        explanation: 'Why it matters: Paid courses disguised as "guaranteed internships" often collect fees from hundreds of students without offering real work.'
      });
    }

    // 14. Requests for payment to secure an internship
    const securePaymentRegex = /(security\s*deposit|refundable\s*deposit|laptop\s*(deposit|fee|charge)|id\s*card\s*fee|offer\s*letter\s*fee|pay\s*to\s*(confirm|secure|lock|book)\s*(your\s*)?(seat|slot|internship|offer)|upi\s*(id|number)\s*to\s*pay|send\s*money|qr\s*code\s*for\s*payment)/i;
    if (securePaymentRegex.test(allLower)) {
      indicators.push({
        id: 'int_payment_to_secure',
        title: 'Payment or deposit requested to secure the internship',
        severity: 'high',
        explanation: 'Why it matters: Requests for "refundable" security deposits, laptop deposits, or seat-booking payments are classic advance-fee scam tactics.'
      });
    }

    // 3. Unrealistic stipend promises
    let unrealisticStipend = false;
    const isUsd = /\$|usd/i.test(data.stipend || '');
    const isWeekly = /week|daily|day/i.test(stipendLower) || /per\s*(week|day)/i.test(descLower);
    const numbers = extractNumbersWithContext((data.stipend ? data.stipend + ' ' : '') + (data.description.match(/.{0,35}stipend.{0,45}/gi) || []).join(' '));
    for (const item of numbers) {
      if ((isUsd && item.value >= 3000) || (isWeekly && item.value >= 25000) || (!isUsd && item.value >= 80000)) {
        unrealisticStipend = true;
        break;
      }
    }
    if (/(earn\s*(upto|up\s*to)?\s*(₹|rs\.?|inr)?\s*[5-9]\d{4,}|unlimited\s*earning|easy\s*money|part[- ]time\s*earn\s*\d{4,}\s*daily)/i.test(allLower)) {
      unrealisticStipend = true;
    }
    if (unrealisticStipend) {
      indicators.push({
        id: 'int_unrealistic_stipend',
        title: 'Unusually high or unrealistic stipend promise',
        severity: 'medium',
        explanation: 'Why it matters: Inflated pay promises for minimal skills or short daily hours are commonly used to lure students into paying fees or sharing personal data.'
      });
    }

    // 4. Guaranteed selection without interviews
    if (/(guaranteed\s*(selection|internship|offer|job|placement)|no\s*interview|without\s*interview|direct\s*(selection|joining|offer)|100%\s*(selection|job|placement)\s*guarantee|everyone\s*(is\s*)?selected)/i.test(allLower)) {
      indicators.push({
        id: 'int_guaranteed_selection',
        title: 'Guaranteed selection without an interview',
        severity: 'medium',
        explanation: 'Why it matters: Genuine employers evaluate skills and fit through interviews or assessments before issuing offers.'
      });
    }

    // 5. Pressure to apply or pay immediately
    if (/(apply\s*(immediately|now|today|within\s*\d+\s*(hours?|mins?|minutes?))|last\s*(few\s*)?(hours?|slots?|seats?)|limited\s*seats?\s*(only|left)|offer\s*expires\s*today|pay\s*within\s*\d+|act\s*fast|urgent\s*hiring\s*today)/i.test(allLower)) {
      indicators.push({
        id: 'int_urgency_pressure',
        title: 'High-pressure urgency to apply or pay quickly',
        severity: 'medium',
        explanation: 'Why it matters: Artificial deadlines discourage students from checking company credentials or consulting mentors.'
      });
    }

    // 6 & 7. Recruiter email domain analysis
    if (data.recruiterEmail) {
      const emailDomain = data.recruiterEmail.split('@')[1].toLowerCase();
      const companyToken = data.companyName.toLowerCase().replace(/[^a-z0-9]/g, '');
      const domainBase = emailDomain.split('.')[0].replace(/[^a-z0-9]/g, '');

      if (DISPOSABLE_OR_SUSPICIOUS_EMAIL_DOMAINS.has(emailDomain)) {
        indicators.push({
          id: 'int_suspicious_email_domain',
          title: `Disposable recruiter email domain (${emailDomain})`,
          severity: 'high',
          explanation: 'Why it matters: Temporary or disposable email services are not used for official corporate recruitment.'
        });
      } else if (FREE_EMAIL_DOMAINS.has(emailDomain)) {
        indicators.push({
          id: 'int_free_email_official',
          title: `Free webmail account used (${emailDomain})`,
          severity: 'low',
          explanation: 'Why it matters: Established companies usually email candidates from their own domain (e.g., @company.com) rather than personal Gmail or Yahoo accounts.'
        });
      } else {
        // Check if email domain matches website domain or company name
        const webDomain = extractDomainFromUrl(data.website);
        if (webDomain && emailDomain !== webDomain && !emailDomain.endsWith('.' + webDomain) && !webDomain.endsWith('.' + emailDomain)) {
          indicators.push({
            id: 'int_suspicious_email_domain',
            title: `Recruiter email (${emailDomain}) does not match website (${webDomain})`,
            severity: 'medium',
            explanation: 'Why it matters: A mismatch between the recruiter email domain and the official website domain can signal impersonation.'
          });
        } else if (companyToken.length >= 4 && !domainBase.includes(companyToken.slice(0, 4)) && !companyToken.includes(domainBase)) {
          indicators.push({
            id: 'int_suspicious_email_domain',
            title: `Recruiter email domain (${emailDomain}) differs from company name`,
            severity: 'low',
            explanation: 'Why it matters: Verify whether the email domain belongs to an authorized recruiting partner or is a lookalike domain.'
          });
        } else {
          positiveSignals.push({
            title: `Custom domain email used (${emailDomain})`,
            explanation: 'Using a custom domain aligns with standard corporate recruiting, though domain ownership still requires verification.'
          });
        }
      }
    }

    // 8. Missing company information
    const missingItems = [];
    if (!data.companyName) missingItems.push('company name');
    if (!data.website) missingItems.push('official website');
    if (!data.recruiterEmail && !data.contactInfo) missingItems.push('recruiter contact');
    if (missingItems.length >= 2) {
      indicators.push({
        id: 'int_missing_company_info',
        title: `Missing verifiable company information (${missingItems.join(', ')})`,
        severity: 'low',
        explanation: 'Why it matters: Vague or anonymous listings make it hard to confirm whether a real organization exists behind the offer.'
      });
    }

    // 9. Vague internship descriptions
    const wordCount = data.description.split(/\s+/).filter(Boolean).length;
    const hasRoleKeywords = /(responsibilit|skill|tech|develop|design|analy|market|research|report|mentor|project|week|month|task)/i.test(descLower);
    if (wordCount < 25 || (!hasRoleKeywords && wordCount < 45)) {
      indicators.push({
        id: 'int_vague_description',
        title: 'Vague or overly brief internship description',
        severity: 'low',
        explanation: 'Why it matters: Real internships usually explain day-to-day responsibilities, required skills, and expected duration.'
      });
    } else if (wordCount >= 25 && hasRoleKeywords) {
      positiveSignals.push({
        title: 'Specific role responsibilities or skills described',
        explanation: 'The description includes concrete tasks, skills, or structure rather than only generic promises.'
      });
    }

    // 10. Requests for unnecessary sensitive personal information
    if (/(aadhaar|aadhar|pan\s*card|passport\s*(number|copy)|bank\s*(pin|password|otp|cvv)|debit\s*card|credit\s*card|ssn|social\s*security|share\s*otp|upi\s*pin)/i.test(allLower)) {
      indicators.push({
        id: 'int_sensitive_data',
        title: 'Requests sensitive identity or banking credentials',
        severity: 'high',
        explanation: 'Why it matters: Employers do not ask for OTPs, bank PINs, card CVVs, or full government ID scans before an official verified offer.'
      });
    }

    // 11. Suspicious application URLs
    if (data.website && QRAnalyser) {
      const urlCheck = QRAnalyser.analyzeQRContent(data.website);
      if (!urlCheck.error) {
        const urlFlags = urlCheck.detectedIssues || [];
        const hasSevereUrlFlag = urlFlags.some((f) => f.severity === 'high' || f.id === 'qr_url_shortener');
        if (hasSevereUrlFlag) {
          indicators.push({
            id: 'int_suspicious_url',
            title: 'Application website triggered URL risk indicators',
            severity: 'medium',
            explanation: `Why it matters: The application link showed suspicious traits (${urlFlags.map((f) => f.title).slice(0, 2).join('; ')}).`
          });
        }
      }
    }
    if (/(t\.me\/|telegram|wa\.me\/|chat\.whatsapp\.com|bit\.ly|tinyurl\.com)/i.test(allLower)) {
      const alreadyAdded = indicators.some((i) => i.id === 'int_suspicious_url');
      if (!alreadyAdded) {
        indicators.push({
          id: 'int_suspicious_url',
          title: 'Application redirects to messaging app or shortened link',
          severity: 'medium',
          explanation: 'Why it matters: Legitimate organizations rarely conduct formal hiring exclusively through shortened URLs or anonymous Telegram/WhatsApp groups.'
        });
      }
    }

    // 12. Poorly structured or copied/spam job descriptions
    const exclamations = (data.description.match(/!/g) || []).length;
    const upperWords = (data.description.match(/\b[A-Z]{4,}\b/g) || []).length;
    const hasSpamFormatting = exclamations >= 4 || upperWords >= 5 || /(kindly\s*reply\s*yes|dm\s*me\s*fast|work\s*from\s*home\s*anybody\s*can\s*do|congratulations\s*you\s*are\s*shortlisted\s*for\s*work\s*from\s*home)/i.test(descLower);
    if (hasSpamFormatting) {
      indicators.push({
        id: 'int_poor_template_spam',
        title: 'Template-spam phrasing or excessive urgency formatting',
        severity: 'low',
        explanation: 'Why it matters: Mass-forwarded messages with excessive capitalization, exclamation marks, or "DM fast" prompts are common in recruitment scams.'
      });
    }

    // 13. Unclear company contact details
    if (data.contactInfo) {
      const onlyMessaging = /(whatsapp\s*only|telegram\s*only|dm\s*only)/i.test(contactLower);
      const hasAddressOrPhone = /(@|\+?\d{7,}|linkedin\.com|careers)/i.test(contactLower);
      if (onlyMessaging || !hasAddressOrPhone) {
        indicators.push({
          id: 'int_unclear_contact',
          title: 'Unclear or messaging-only company contact details',
          severity: 'low',
          explanation: 'Why it matters: Relying solely on informal chat handles without a verifiable corporate phone, office, or official careers page reduces accountability.'
        });
      }
    } else if (!data.recruiterEmail && !data.website) {
      indicators.push({
        id: 'int_unclear_contact',
        title: 'No official contact details supplied',
        severity: 'low',
        explanation: 'Why it matters: Without an official email or careers page, it is difficult to confirm the recruiter actually represents the company.'
      });
    }

    // Recommendations
    if (indicators.some((i) => ['int_registration_fee', 'int_training_fee', 'int_payment_to_secure'].includes(i.id))) {
      recommendations.push('Do not pay any registration, training, or deposit fee before receiving a verified employment contract.');
    }
    if (indicators.some((i) => i.id === 'int_sensitive_data')) {
      recommendations.push('Do not share Aadhaar/PAN scans, bank details, or OTPs over email, forms, or messaging apps.');
    }
    recommendations.push('Look up the company independently via search, LinkedIn, and its official careers page rather than relying on links inside the message.');
    if (data.recruiterEmail) {
      recommendations.push('Confirm the recruiter\'s identity by contacting the company\'s official HR email listed on their verified website.');
    }

    const claims = [];
    if (data.companyName) claims.push(`Claimed company: ${data.companyName}`);
    if (data.stipend) claims.push(`Claimed stipend: ${data.stipend}`);
    if (data.recruiterEmail) claims.push(`Provided recruiter email: ${data.recruiterEmail}`);
    if (data.website) claims.push(`Provided application URL: ${data.website}`);

    return RiskEngine.buildAssessmentResult({
      moduleType: 'internship',
      summaryTarget: data.companyName
        ? `${data.companyName} — ${data.description.slice(0, 80)}${data.description.length > 80 ? '...' : ''}`
        : data.description.slice(0, 100),
      indicators,
      positiveSignals,
      recommendations,
      scoringConfig: options.scoringConfig,
      evidence: {
        verifiedInformation: [
          'Input format checks completed locally (email syntax and URL structure).'
        ],
        userProvidedClaims: claims.length ? claims : ['Only raw internship text was provided without structured company metadata.'],
        unverifiedInformation: [
          'Whether the named company is legally registered or actively hiring for this role.',
          'Whether the recruiter is genuinely employed by the claimed organization.'
        ]
      },
      technicalDetails: {
        wordCount,
        companyNameProvided: Boolean(data.companyName),
        recruiterEmailProvided: Boolean(data.recruiterEmail),
        websiteProvided: Boolean(data.website),
        feeDetailsProvided: Boolean(data.feeDetails),
        indicatorIds: indicators.map((i) => i.id)
      }
    });
  }

  return {
    FREE_EMAIL_DOMAINS,
    DISPOSABLE_OR_SUSPICIOUS_EMAIL_DOMAINS,
    isValidEmailFormat,
    analyzeInternship
  };
}));
