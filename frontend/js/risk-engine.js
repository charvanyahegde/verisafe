/**
 * VeriSafe Common Security Analysis Engine - Risk Scoring, Warning & Explanation Engine
 * Works identically in browser (window.VeriSafeRiskEngine) and Node.js (module.exports).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.VeriSafeRiskEngine = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const DEFAULT_CONFIG = {
    thresholds: {
      lowMax: 29,
      mediumMax: 59
    },
    /**
     * Configurable weights per indicator ID.
     * Callers can override any weight via options.weights without rewriting rules.
     */
    weights: {
      // QR URL / Content Indicators
      qr_unsafe_scheme: 55,
      qr_trusted_mismatch: 45,
      qr_ip_address: 34,
      qr_brand_impersonation: 36,
      qr_punycode_homograph: 32,
      qr_userinfo_trick: 35,
      qr_redirect_param: 24,
      qr_suspicious_keywords: 20,
      qr_url_shortener: 18,
      qr_excessive_subdomains: 16,
      qr_encoded_obfuscation: 18,
      qr_insecure_http: 14,
      qr_nonstandard_port: 15,
      qr_suspicious_tld: 16,

      // Internship Indicators
      int_registration_fee: 42,
      int_training_fee: 38,
      int_payment_to_secure: 44,
      int_sensitive_data: 36,
      int_guaranteed_selection: 26,
      int_unrealistic_stipend: 24,
      int_urgency_pressure: 18,
      int_suspicious_email_domain: 26,
      int_free_email_official: 16,
      int_missing_company_info: 14,
      int_vague_description: 14,
      int_suspicious_url: 24,
      int_poor_template_spam: 16,
      int_unclear_contact: 15
    },
    caps: {
      // Prevent any single weak indicator from inflating risk into Medium/High alone.
      singleWeakIndicatorMax: 24,
      // Prevent a single isolated heuristic indicator from producing High Risk (60+) without corroboration.
      singleIndicatorMax: 52
    }
  };

  /**
   * Sanitizes plain text for safe display without HTML interpretation.
   */
  function sanitizeText(value) {
    if (value === null || value === undefined) return '';
    return String(value)
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
      .trim();
  }

  function clampScore(num) {
    if (!Number.isFinite(num)) return 0;
    return Math.max(0, Math.min(100, Math.round(num)));
  }

  function classifyRisk(score, thresholds = DEFAULT_CONFIG.thresholds) {
    if (score <= thresholds.lowMax) {
      return {
        level: 'low',
        label: 'Low Risk',
        tone: 'risk-low'
      };
    }
    if (score <= thresholds.mediumMax) {
      return {
        level: 'medium',
        label: 'Medium Risk',
        tone: 'risk-medium'
      };
    }
    return {
      level: 'high',
      label: 'High Risk',
      tone: 'risk-high'
    };
  }

  /**
   * Resolves indicator weights and computes a bounded risk score.
   * Avoids assigning High Risk from a single weak or isolated indicator.
   */
  function computeRiskScore(indicators, customConfig) {
    const config = {
      thresholds: Object.assign({}, DEFAULT_CONFIG.thresholds, customConfig && customConfig.thresholds),
      weights: Object.assign({}, DEFAULT_CONFIG.weights, customConfig && customConfig.weights),
      caps: Object.assign({}, DEFAULT_CONFIG.caps, customConfig && customConfig.caps)
    };

    const warningIndicators = (indicators || []).filter((item) => item && item.severity !== 'positive');

    if (warningIndicators.length === 0) {
      return {
        score: 0,
        classification: classifyRisk(0, config.thresholds),
        appliedWeights: [],
        singleIndicatorCapped: false
      };
    }

    let rawTotal = 0;
    const appliedWeights = [];

    for (const indicator of warningIndicators) {
      const configuredWeight = Object.prototype.hasOwnProperty.call(config.weights, indicator.id)
        ? config.weights[indicator.id]
        : (typeof indicator.weight === 'number' ? indicator.weight : 15);

      rawTotal += configuredWeight;
      appliedWeights.push({
        id: indicator.id,
        title: indicator.title,
        severity: indicator.severity,
        weight: configuredWeight
      });
    }

    // Small compounding adjustment when multiple distinct high/medium signals align
    const highCount = warningIndicators.filter((i) => i.severity === 'high').length;
    if (highCount >= 2) {
      rawTotal += (highCount - 1) * 6;
    }

    let finalScore = clampScore(rawTotal);
    let singleIndicatorCapped = false;

    if (warningIndicators.length === 1) {
      const only = warningIndicators[0];
      if (only.severity === 'low' && finalScore > config.caps.singleWeakIndicatorMax) {
        finalScore = config.caps.singleWeakIndicatorMax;
        singleIndicatorCapped = true;
      } else if (finalScore > config.caps.singleIndicatorMax) {
        finalScore = config.caps.singleIndicatorMax;
        singleIndicatorCapped = true;
      }
    }

    return {
      score: finalScore,
      classification: classifyRisk(finalScore, config.thresholds),
      appliedWeights,
      singleIndicatorCapped
    };
  }

  /**
   * Generates standardized warning objects and human-readable explanations.
   */
  function buildAssessmentResult(params) {
    const {
      moduleType,
      summaryTarget,
      indicators = [],
      positiveSignals = [],
      evidence = {},
      technicalDetails = {},
      recommendations = [],
      scoringConfig = null
    } = params;

    const scoreResult = computeRiskScore(indicators, scoringConfig);
    const { score, classification, appliedWeights, singleIndicatorCapped } = scoreResult;

    const warningCount = indicators.length;
    let explanation = '';

    if (warningCount === 0) {
      explanation = moduleType === 'qr'
        ? 'No common phishing or structural warning signs were detected in this QR content. Continue to verify the destination domain before entering credentials or making payments.'
        : 'No common internship scam warning signs were detected from the details provided. Because local analysis cannot verify company registration or recruiter identity, perform independent verification before sharing personal documents.';
    } else if (classification.level === 'low') {
      explanation = `This ${moduleType === 'qr' ? 'QR destination' : 'internship listing'} triggered ${warningCount} minor or isolated caution sign${warningCount > 1 ? 's' : ''}. It does not show strong signs of fraud, though basic verification is still recommended.`;
    } else if (classification.level === 'medium') {
      explanation = `This ${moduleType === 'qr' ? 'QR destination' : 'internship listing'} shows ${warningCount} risk indicator${warningCount > 1 ? 's' : ''} that warrant caution. ${singleIndicatorCapped ? 'Because only one warning signal was detected, VeriSafe keeps this as a cautionary assessment rather than high risk. ' : ''}Verify the source through an official channel before proceeding.`;
    } else {
      explanation = `Multiple risk indicators (${warningCount}) were detected together, suggesting elevated risk. Do not send money, share sensitive documents, or enter account passwords until independently verified.`;
    }

    const defaultDisclaimer = 'Automated risk assessment only — not a guarantee of safety or proof of fraud. VeriSafe evaluates observable patterns and user-provided details.';

    return {
      moduleType,
      summaryTarget: sanitizeText(summaryTarget),
      riskScore: score,
      riskCategory: classification.label,
      riskLevel: classification.level,
      riskTone: classification.tone,
      detectedIssues: indicators,
      positiveSignals,
      explanation,
      recommendedNextSteps: recommendations,
      evidence: {
        verifiedInformation: evidence.verifiedInformation || [],
        userProvidedClaims: evidence.userProvidedClaims || [],
        heuristicWarningSigns: indicators.map((i) => i.title),
        unverifiedInformation: evidence.unverifiedInformation || []
      },
      technicalDetails: Object.assign({}, technicalDetails, {
        appliedWeights,
        singleIndicatorCapped,
        scoringThresholds: (scoringConfig && scoringConfig.thresholds) || DEFAULT_CONFIG.thresholds
      }),
      disclaimer: defaultDisclaimer,
      analyzedAt: new Date().toISOString()
    };
  }

  return {
    DEFAULT_CONFIG,
    sanitizeText,
    classifyRisk,
    computeRiskScore,
    buildAssessmentResult
  };
}));
