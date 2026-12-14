/**
 * VeriSafe QR URL & Content Analyser
 * Safely parses QR payloads without executing or opening destinations.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./risk-engine.js'));
  } else {
    root.VeriSafeQRAnalyser = factory(root.VeriSafeRiskEngine);
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function (RiskEngine) {
  'use strict';

  const URL_SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
    'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc', 'rebrand.ly', 'soo.gd',
    'v.gd', 'lnkd.in', 'short.io', 'clck.ru', 's.id', 'qr.ae'
  ]);

  const SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'verify', 'update', 'secure', 'account', 'banking',
    'kyc', 'wallet', 'bonus', 'reward', 'claim', 'prize', 'urgent', 'suspend',
    'unlock', 'confirm', 'password', 'otp', 'refund', 'cashback', 'free-gift',
    'paytm-kyc', 'upi-reward', 'scholarship-claim'
  ];

  const REDIRECT_PARAM_NAMES = [
    'url', 'redirect', 'redirect_uri', 'redirect_url', 'next', 'goto', 'target',
    'dest', 'destination', 'continue', 'return', 'return_to', 'r', 'u', 'link'
  ];

  const SUSPICIOUS_TLDS = new Set([
    'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click', 'link', 'zip', 'mov',
    'work', 'rest', 'cam', 'icu', 'buzz', 'cfd', 'sbs'
  ]);

  const PROTECTED_BRANDS = [
    { name: 'Google', domains: ['google.com', 'accounts.google.com', 'pay.google.com'], tokens: ['google', 'gpay', 'goog1e', 'g00gle'] },
    { name: 'PayPal', domains: ['paypal.com'], tokens: ['paypal', 'paypa1', 'paypai', 'paypaI'] },
    { name: 'Microsoft', domains: ['microsoft.com', 'login.microsoftonline.com', 'live.com'], tokens: ['microsoft', 'micr0soft', 'mircosoft', 'office365'] },
    { name: 'Amazon', domains: ['amazon.com', 'amazon.in'], tokens: ['amazon', 'amaz0n', 'arnazon'] },
    { name: 'Apple', domains: ['apple.com', 'icloud.com'], tokens: ['apple', 'app1e', 'icloud'] },
    { name: 'PhonePe', domains: ['phonepe.com'], tokens: ['phonepe', 'ph0nepe', 'phonepay'] },
    { name: 'Paytm', domains: ['paytm.com'], tokens: ['paytm', 'paytmm', 'paytmk'] },
    { name: 'LinkedIn', domains: ['linkedin.com'], tokens: ['linkedin', 'linked1n', 'linkedln'] },
    { name: 'Internshala', domains: ['internshala.com'], tokens: ['internshala', 'lnternshala', 'internsha1a'] },
    { name: 'SBI / HDFC Bank', domains: ['sbi.co.in', 'onlinesbi.sbi', 'hdfcbank.com'], tokens: ['sbi', 'onlinesbi', 'hdfc', 'hdfcbank'] }
  ];

  function isIpHost(hostname) {
    if (!hostname) return false;
    const cleaned = hostname.replace(/^\[|\]$/g, '');
    // IPv4 check
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(cleaned)) {
      return cleaned.split('.').every((octet) => Number(octet) >= 0 && Number(octet) <= 255);
    }
    // IPv6 check (contains colon after stripping brackets)
    if (cleaned.includes(':')) {
      return /^[0-9a-fA-F:]+$/.test(cleaned);
    }
    return false;
  }

  function normalizeLookalike(str) {
    return str
      .toLowerCase()
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
      .replace(/3/g, 'e')
      .replace(/4/g, 'a')
      .replace(/5/g, 's')
      .replace(/7/g, 't')
      .replace(/rn/g, 'm')
      .replace(/vv/g, 'w');
  }

  function detectContentKind(rawText) {
    const trimmed = RiskEngine.sanitizeText(rawText);
    if (!trimmed) {
      return { kind: 'empty', parsedUrl: null, normalizedText: '' };
    }

    // Explicitly detect dangerous script/data URI schemes before URL parsing
    if (/^(javascript|data|vbscript|file):/i.test(trimmed)) {
      return { kind: 'dangerous_uri', parsedUrl: null, normalizedText: trimmed };
    }

    // UPI payment URI check (common in QR codes)
    if (/^upi:\/\/pay/i.test(trimmed)) {
      return { kind: 'upi', parsedUrl: null, normalizedText: trimmed };
    }

    // Standard URL with protocol
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
      try {
        const parsed = new URL(trimmed);
        return { kind: 'url', parsedUrl: parsed, normalizedText: trimmed };
      } catch (err) {
        return { kind: 'malformed_url', parsedUrl: null, normalizedText: trimmed };
      }
    }

    // Bare domain like "example.com/login" without scheme
    if (/^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+([:/?#].*)?$/.test(trimmed) && !/\s/.test(trimmed)) {
      try {
        const parsed = new URL('https://' + trimmed);
        return {
          kind: 'url_inferred_scheme',
          parsedUrl: parsed,
          normalizedText: trimmed
        };
      } catch (err) {
        return { kind: 'plain_text', parsedUrl: null, normalizedText: trimmed };
      }
    }

    return { kind: 'plain_text', parsedUrl: null, normalizedText: trimmed };
  }

  function checkBrandImpersonation(hostname, fullUrlLower) {
    const hostLower = hostname.toLowerCase();
    const normalizedHost = normalizeLookalike(hostLower);

    for (const brand of PROTECTED_BRANDS) {
      const isOfficial = brand.domains.some(
        (official) => hostLower === official || hostLower.endsWith('.' + official)
      );
      if (isOfficial) continue;

      const matchedToken = brand.tokens.find((token) => {
        const normToken = normalizeLookalike(token);
        return hostLower.includes(token) || normalizedHost.includes(normToken);
      });

      if (matchedToken) {
        return {
          brandName: brand.name,
          officialDomains: brand.domains,
          matchedToken
        };
      }

      // Check if brand name appears in path/query of an unrelated domain alongside login/verify keywords
      const brandWord = brand.name.toLowerCase().split(' ')[0];
      if (brandWord.length >= 4 && fullUrlLower.includes(brandWord) && /(login|verify|pay|signin|kyc)/.test(fullUrlLower)) {
        return {
          brandName: brand.name,
          officialDomains: brand.domains,
          matchedToken: brandWord + ' (in URL path/query)'
        };
      }
    }
    return null;
  }

  function countEncodingAnomalies(rawUrl) {
    const percentMatches = rawUrl.match(/%[0-9a-fA-F]{2}/g) || [];
    const doubleEncoded = /%25[0-9a-fA-F]{2}/i.test(rawUrl);
    const hasEmbeddedUrlInQuery = /https?%3A%2F%2F/i.test(rawUrl);
    return {
      percentCount: percentMatches.length,
      doubleEncoded,
      hasEmbeddedUrlInQuery
    };
  }

  function compareTrustedReference(parsedUrl, rawContent, trustedReference) {
    if (!trustedReference || !trustedReference.destination) return null;

    const refRaw = RiskEngine.sanitizeText(trustedReference.destination);
    let refUrl = null;
    try {
      refUrl = new URL(/^[a-zA-Z]+:\/\//.test(refRaw) ? refRaw : 'https://' + refRaw);
    } catch (e) {
      refUrl = null;
    }

    if (parsedUrl && refUrl) {
      const sameOrigin = parsedUrl.hostname.toLowerCase() === refUrl.hostname.toLowerCase() &&
        parsedUrl.protocol === refUrl.protocol;
      const samePath = parsedUrl.pathname === refUrl.pathname;
      return {
        matched: sameOrigin && samePath,
        sameHost: parsedUrl.hostname.toLowerCase() === refUrl.hostname.toLowerCase(),
        referenceLabel: trustedReference.label || refRaw,
        referenceDestination: refRaw,
        scannedDestination: parsedUrl.href
      };
    }

    return {
      matched: rawContent === refRaw,
      sameHost: false,
      referenceLabel: trustedReference.label || refRaw,
      referenceDestination: refRaw,
      scannedDestination: rawContent
    };
  }

  /**
   * Main QR analysis entry point.
   * @param {string} rawContent
   * @param {object} [options] - { trustedReference?: { label, destination }, scoringConfig?: object }
   */
  function analyzeQRContent(rawContent, options = {}) {
    const cleaned = RiskEngine.sanitizeText(rawContent);
    if (!cleaned) {
      return {
        error: 'No QR content was provided to analyse.'
      };
    }

    const detected = detectContentKind(cleaned);
    const indicators = [];
    const positiveSignals = [];
    const recommendations = [];

    // Handle dangerous non-HTTP schemes
    if (detected.kind === 'dangerous_uri') {
      indicators.push({
        id: 'qr_unsafe_scheme',
        title: 'Executable or unsafe URI scheme detected',
        severity: 'high',
        explanation: 'This QR code contains a non-web URI scheme (such as javascript: or data:) that can execute code or display spoofed content if opened in an unsafe viewer.'
      });

      recommendations.push('Do not open or copy this payload into a browser address bar.');
      recommendations.push('Discard the QR code and inform the organizer or venue if it was displayed publicly.');

      return RiskEngine.buildAssessmentResult({
        moduleType: 'qr',
        summaryTarget: cleaned.slice(0, 140),
        indicators,
        positiveSignals,
        recommendations,
        scoringConfig: options.scoringConfig,
        evidence: {
          verifiedInformation: ['Payload uses a non-standard executable or data URI scheme.'],
          userProvidedClaims: [],
          unverifiedInformation: ['Source and intent of the QR generator cannot be verified locally.']
        },
        technicalDetails: {
          contentType: 'Unsafe URI',
          rawContent: cleaned,
          protocol: cleaned.split(':')[0] + ':',
          domain: 'None (non-network URI)'
        }
      });
    }

    // Handle plain text QR
    if (detected.kind === 'plain_text') {
      const referenceCheck = compareTrustedReference(null, cleaned, options.trustedReference);
      if (referenceCheck && !referenceCheck.matched) {
        indicators.push({
          id: 'qr_trusted_mismatch',
          title: 'Differs from saved Trusted QR Reference',
          severity: 'high',
          explanation: 'The scanned QR destination differs from your saved trusted reference. Verify the change before proceeding.'
        });
      }

      positiveSignals.push({
        title: 'Plain text content (not a clickable web link)',
        explanation: 'VeriSafe displays plain text safely without executing commands or opening external pages.'
      });

      recommendations.push('Review the displayed text carefully before manually acting on any phone numbers, instructions, or codes.');

      return RiskEngine.buildAssessmentResult({
        moduleType: 'qr',
        summaryTarget: cleaned.slice(0, 140),
        indicators,
        positiveSignals,
        recommendations,
        scoringConfig: options.scoringConfig,
        evidence: {
          verifiedInformation: [
            'Content is plain text rather than an HTTP/HTTPS web URL.',
            ...(referenceCheck && referenceCheck.matched ? [`Matches saved Trusted Reference "${referenceCheck.referenceLabel}".`] : [])
          ],
          userProvidedClaims: [],
          unverifiedInformation: ['VeriSafe cannot verify the authenticity of offline instructions or text notes.']
        },
        technicalDetails: {
          contentType: 'Plain Text',
          rawContent: cleaned,
          protocol: 'None',
          domain: 'N/A (Plain Text)',
          trustedReferenceComparison: referenceCheck
        }
      });
    }

    // Handle UPI payment QR safely
    if (detected.kind === 'upi') {
      let payeeAddress = 'Unknown';
      let payeeName = 'Unknown';
      const queryPart = cleaned.split('?')[1] || '';
      const params = new URLSearchParams(queryPart);
      payeeAddress = params.get('pa') || 'Not specified';
      payeeName = params.get('pn') || 'Not specified';
      const amount = params.get('am');

      const referenceCheck = compareTrustedReference(null, cleaned, options.trustedReference);
      if (referenceCheck && !referenceCheck.matched) {
        indicators.push({
          id: 'qr_trusted_mismatch',
          title: 'Payment QR differs from saved Trusted Reference',
          severity: 'high',
          explanation: 'The scanned QR destination differs from your saved trusted reference. Verify the change before proceeding.'
        });
      }

      recommendations.push(`Confirm that the payee name ("${payeeName}") and UPI ID ("${payeeAddress}") match the recipient before approving payment in your UPI app.`);
      if (amount) {
        recommendations.push(`Note that this QR pre-fills a payment amount of ${amount}. Verify the amount before entering your PIN.`);
      }

      return RiskEngine.buildAssessmentResult({
        moduleType: 'qr',
        summaryTarget: `UPI Payee: ${payeeAddress}`,
        indicators,
        positiveSignals: [{
          title: 'Recognized UPI payment URI format',
          explanation: 'Extracted payee metadata safely without launching any payment app.'
        }],
        recommendations,
        scoringConfig: options.scoringConfig,
        evidence: {
          verifiedInformation: ['Parsed UPI payment parameters locally without initiating a transaction.'],
          userProvidedClaims: [],
          unverifiedInformation: ['VeriSafe cannot verify whether the payee UPI ID belongs to the claimed merchant or person.']
        },
        technicalDetails: {
          contentType: 'UPI Payment URI',
          rawContent: cleaned,
          protocol: 'upi:',
          domain: payeeAddress,
          payeeName,
          payeeAddress,
          amount: amount || 'User-entered',
          trustedReferenceComparison: referenceCheck
        }
      });
    }

    if (detected.kind === 'malformed_url') {
      indicators.push({
        id: 'qr_encoded_obfuscation',
        title: 'Malformed or obfuscated URL structure',
        severity: 'medium',
        explanation: 'The QR code starts with a URL-like prefix but failed standard URL parsing, which can indicate obfuscation or corrupted data.'
      });
      recommendations.push('Do not manually repair or visit this link unless verified from a trusted source.');

      return RiskEngine.buildAssessmentResult({
        moduleType: 'qr',
        summaryTarget: cleaned.slice(0, 140),
        indicators,
        positiveSignals,
        recommendations,
        scoringConfig: options.scoringConfig,
        evidence: {
          verifiedInformation: ['Standard URL parser rejected the syntax of this payload.'],
          userProvidedClaims: [],
          unverifiedInformation: ['Destination server could not be determined.']
        },
        technicalDetails: {
          contentType: 'Malformed URL',
          rawContent: cleaned,
          protocol: 'Invalid',
          domain: 'Unparseable'
        }
      });
    }

    // Standard URL analysis
    const parsedUrl = detected.parsedUrl;
    const protocol = parsedUrl.protocol.toLowerCase();
    const hostname = parsedUrl.hostname;
    const hostLower = hostname.toLowerCase();
    const fullLower = parsedUrl.href.toLowerCase();
    const inferredScheme = detected.kind === 'url_inferred_scheme';

    // 1. Protocol check (HTTP vs HTTPS vs unexpected)
    if (protocol !== 'https:' && protocol !== 'http:') {
      indicators.push({
        id: 'qr_unsafe_scheme',
        title: `Unusual protocol scheme (${protocol})`,
        severity: 'high',
        explanation: `Web links normally use https://. The "${protocol}" scheme can trigger local applications or unexpected handlers.`
      });
    } else if (protocol === 'http:') {
      indicators.push({
        id: 'qr_insecure_http',
        title: 'Unencrypted HTTP connection',
        severity: 'low',
        explanation: 'This URL uses plain HTTP instead of HTTPS. Data sent on HTTP pages can be intercepted or modified in transit.'
      });
    } else if (!inferredScheme) {
      positiveSignals.push({
        title: 'Uses encrypted HTTPS protocol',
        explanation: 'HTTPS protects data in transit, though phishing sites can also obtain HTTPS certificates.'
      });
    }

    // 2. Userinfo @ trick (e.g. https://trusted.com@evil.com)
    if (parsedUrl.username || parsedUrl.password || /\/\/[^/]*@/.test(cleaned)) {
      indicators.push({
        id: 'qr_userinfo_trick',
        title: 'Embedded "@" credential/redirect syntax in URL',
        severity: 'high',
        explanation: 'Attackers place a familiar domain before "@" so browsers actually navigate to the domain after "@".'
      });
    }

    // 3. IP-based destination
    const ipHost = isIpHost(hostname);
    if (ipHost) {
      indicators.push({
        id: 'qr_ip_address',
        title: 'Direct IP address used instead of domain name',
        severity: 'high',
        explanation: 'Legitimate student portals, payment pages, and companies almost always use registered domain names rather than raw IP addresses.'
      });
    }

    // 4. URL Shortener detection
    const isShortener = URL_SHORTENERS.has(hostLower) || Array.from(URL_SHORTENERS).some((s) => hostLower.endsWith('.' + s));
    if (isShortener) {
      indicators.push({
        id: 'qr_url_shortener',
        title: `URL shortener detected (${hostname})`,
        severity: 'medium',
        explanation: 'Shortened links hide the true destination domain until you open them, making them common in QR phishing.'
      });
    }

    // 5. Excessive subdomains
    const hostLabels = ipHost ? [] : hostname.split('.').filter(Boolean);
    if (!ipHost && hostLabels.length >= 4) {
      indicators.push({
        id: 'qr_excessive_subdomains',
        title: `Excessive subdomains (${hostLabels.length} domain levels)`,
        severity: 'low',
        explanation: 'Phishing links often stack misleading subdomains (like verify.brand.account.example.com) to push the real domain out of view on mobile screens.'
      });
    }

    // 6. Unicode / Punycode indicators
    const hasPunycode = hostLower.includes('xn--');
    const hasNonAscii = /[^\x00-\x7F]/.test(cleaned);
    if (hasPunycode || hasNonAscii) {
      indicators.push({
        id: 'qr_punycode_homograph',
        title: hasPunycode ? 'Punycode (xn--) internationalized domain detected' : 'Non-ASCII Unicode characters in URL',
        severity: 'high',
        explanation: 'Internationalized or non-ASCII characters can visually imitate familiar letters (homograph attack) to disguise a lookalike domain.'
      });
    }

    // 7. Brand impersonation check
    const brandMatch = checkBrandImpersonation(hostname, fullLower);
    if (brandMatch) {
      indicators.push({
        id: 'qr_brand_impersonation',
        title: `Possible ${brandMatch.brandName} brand impersonation`,
        severity: 'high',
        explanation: `The URL references "${brandMatch.matchedToken}" while resolving to "${hostname}", which is not an official ${brandMatch.brandName} domain (${brandMatch.officialDomains.join(', ')}).`
      });
    }

    // 8. Suspicious URL keywords
    const pathAndQuery = (parsedUrl.pathname + parsedUrl.search + parsedUrl.hash).toLowerCase();
    const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) =>
      hostLower.includes(kw) || pathAndQuery.includes(kw)
    );
    if (matchedKeywords.length >= 2 || (matchedKeywords.length === 1 && (ipHost || isShortener || brandMatch || protocol === 'http:'))) {
      indicators.push({
        id: 'qr_suspicious_keywords',
        title: `Sensitive action keywords in URL (${matchedKeywords.slice(0, 4).join(', ')})`,
        severity: matchedKeywords.length >= 2 ? 'medium' : 'low',
        explanation: 'Phishing URLs often combine urgent or credential-related terms (such as login, verify, kyc, claim) to pressure quick interaction.'
      });
    }

    // 9. Suspicious encoding & redirect parameters
    const redirectParamsFound = [];
    for (const [key, val] of parsedUrl.searchParams.entries()) {
      const kLower = key.toLowerCase();
      if (REDIRECT_PARAM_NAMES.includes(kLower) || /^https?:\/\//i.test(val) || /%2f/i.test(val)) {
        redirectParamsFound.push(`${key}=${val.slice(0, 40)}`);
      }
    }
    const encodingStats = countEncodingAnomalies(cleaned);
    if (redirectParamsFound.length > 0) {
      indicators.push({
        id: 'qr_redirect_param',
        title: 'Redirect query parameter detected',
        severity: 'medium',
        explanation: `This URL contains a redirect parameter (${redirectParamsFound[0]}), which can bounce visitors from a seemingly harmless site to an external phishing page.`
      });
    }
    if (encodingStats.doubleEncoded || encodingStats.hasEmbeddedUrlInQuery || encodingStats.percentCount >= 6) {
      indicators.push({
        id: 'qr_encoded_obfuscation',
        title: 'Heavy URL percent-encoding or obfuscation',
        severity: 'medium',
        explanation: 'Excessive or double-encoded characters can hide embedded destinations or bypass casual visual inspection.'
      });
    }

    // 10. Non-standard port or suspicious TLD
    if (parsedUrl.port && parsedUrl.port !== '80' && parsedUrl.port !== '443') {
      indicators.push({
        id: 'qr_nonstandard_port',
        title: `Non-standard port (${parsedUrl.port})`,
        severity: 'low',
        explanation: 'Public websites rarely require non-standard port numbers; this often indicates a temporary or unofficial server.'
      });
    }

    const tld = !ipHost && hostLabels.length > 1 ? hostLabels[hostLabels.length - 1].toLowerCase() : '';
    if (tld && SUSPICIOUS_TLDS.has(tld)) {
      indicators.push({
        id: 'qr_suspicious_tld',
        title: `High-abuse top-level domain (.${tld})`,
        severity: 'low',
        explanation: `The .${tld} extension is frequently used in low-cost disposable phishing campaigns, so inspect the full domain carefully.`
      });
    }

    // 11. Trusted QR Reference Comparison
    const referenceCheck = compareTrustedReference(parsedUrl, cleaned, options.trustedReference);
    if (referenceCheck) {
      if (!referenceCheck.matched) {
        indicators.push({
          id: 'qr_trusted_mismatch',
          title: 'Destination differs from saved Trusted QR Reference',
          severity: 'high',
          explanation: 'The scanned QR destination differs from your saved trusted reference. Verify the change before proceeding.'
        });
      } else {
        positiveSignals.push({
          title: `Matches saved Trusted Reference ("${referenceCheck.referenceLabel}")`,
          explanation: 'This destination matches the host and path of the trusted reference you saved earlier.'
        });
      }
    }

    // Positive signals for clean standard domains
    if (indicators.length === 0 && !ipHost && !isShortener) {
      positiveSignals.push({
        title: 'Readable standard domain structure',
        explanation: `The destination resolves cleanly to "${hostname}" with no deceptive subdomain stacking or homograph characters.`
      });
    }

    // Recommendations
    if (indicators.some((i) => i.id === 'qr_trusted_mismatch')) {
      recommendations.push('Do not proceed until you confirm with the official venue or organizer why the QR destination changed.');
    }
    if (isShortener) {
      recommendations.push('Use a URL expander or ask the sender for the full destination URL before clicking.');
    }
    if (indicators.some((i) => i.severity === 'high')) {
      recommendations.push('Do not enter passwords, OTPs, bank details, or personal IDs on this destination.');
      recommendations.push('Navigate manually by typing the official website address into your browser instead of using the QR link.');
    } else {
      recommendations.push('Check the exact domain name in your browser address bar before entering any login or payment details.');
      recommendations.push('Save verified institutional or campus QR destinations in Trusted QR References to spot future changes.');
    }

    return RiskEngine.buildAssessmentResult({
      moduleType: 'qr',
      summaryTarget: parsedUrl.href,
      indicators,
      positiveSignals,
      recommendations,
      scoringConfig: options.scoringConfig,
      evidence: {
        verifiedInformation: [
          `Parsed URL structure safely without opening or fetching "${hostname}".`,
          `Detected protocol "${protocol}" and ${hostLabels.length || 1} domain segment(s).`,
          ...(referenceCheck && referenceCheck.matched ? [`Matched user-saved Trusted QR Reference "${referenceCheck.referenceLabel}".`] : [])
        ],
        userProvidedClaims: inferredScheme ? ['Input omitted a protocol; analysed assuming https://.'] : [],
        unverifiedInformation: [
          'Live server reputation and webpage content were not fetched automatically.',
          'Physical QR sticker tampering cannot be detected without a previously saved Trusted QR Reference.'
        ]
      },
      technicalDetails: {
        contentType: inferredScheme ? 'URL (scheme inferred)' : 'URL',
        rawContent: cleaned,
        normalizedUrl: parsedUrl.href,
        protocol,
        domain: hostname,
        subdomainCount: Math.max(0, hostLabels.length - 2),
        path: parsedUrl.pathname || '/',
        queryParameters: Array.from(parsedUrl.searchParams.keys()),
        isIpDestination: ipHost,
        isUrlShortener: isShortener,
        hasPunycodeOrUnicode: hasPunycode || hasNonAscii,
        trustedReferenceComparison: referenceCheck
      }
    });
  }

  return {
    URL_SHORTENERS,
    SUSPICIOUS_KEYWORDS,
    PROTECTED_BRANDS,
    detectContentKind,
    analyzeQRContent
  };
}));
