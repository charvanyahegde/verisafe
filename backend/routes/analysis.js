const express = require('express');
const router = express.Router();

const RiskEngine = require('../../frontend/js/risk-engine.js');
const QRAnalyser = require('../../frontend/js/qr-analyser.js');
const InternshipAnalyser = require('../../frontend/js/internship-analyser.js');
const { createRateLimiter } = require('../middleware/rateLimiter');
const CompanyVerificationService = require('../services/companyVerificationService');
const BrandVerificationService = require('../services/brandVerificationService');

const companyVerifyLimiter = createRateLimiter({ windowMs: 60 * 1000, maxRequests: 30 });
const brandVerifyLimiter = createRateLimiter({ windowMs: 60 * 1000, maxRequests: 30 });

/**
 * Optional external reputation lookup through a secure backend proxy.
 * Runs ONLY when the user gives explicit consent and backend API env vars are configured.
 */
async function checkExternalReputation(targetUrl) {
  const apiUrl = process.env.REPUTATION_API_URL;
  const apiKey = process.env.REPUTATION_API_KEY;

  if (!apiUrl || !apiKey) {
    return {
      checked: false,
      reason: 'Optional external reputation API is not configured on this server. Using local rule-based analysis.'
    };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 4500);

  try {
    const response = await fetch(apiUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`
      },
      body: JSON.stringify({ url: targetUrl }),
      signal: controller.signal
    });

    if (!response.ok) {
      return {
        checked: false,
        reason: `External reputation service returned status ${response.status}. Local analysis remains active.`
      };
    }

    const payload = await response.json();
    return {
      checked: true,
      flagged: Boolean(payload.flagged),
      providerNote: RiskEngine.sanitizeText(payload.note || 'External reputation check completed.')
    };
  } catch (err) {
    return {
      checked: false,
      reason: 'External reputation service unreachable. Completed with local analysis.'
    };
  } finally {
    clearTimeout(timeout);
  }
}

router.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'VeriSafe Analysis API',
    externalReputationConfigured: Boolean(process.env.REPUTATION_API_URL && process.env.REPUTATION_API_KEY),
    timestamp: new Date().toISOString()
  });
});

router.post('/analyze/qr', async (req, res) => {
  const body = req.body || {};
  const content = typeof body.content === 'string' ? body.content : '';

  if (!content.trim()) {
    return res.status(400).json({ error: 'QR content is required.' });
  }
  if (content.length > 4096) {
    return res.status(400).json({ error: 'QR content exceeds safe length limit (4096 characters).' });
  }

  const trustedReference = body.trustedReference && typeof body.trustedReference === 'object'
    ? {
        label: RiskEngine.sanitizeText(body.trustedReference.label),
        destination: RiskEngine.sanitizeText(body.trustedReference.destination)
      }
    : null;

  const result = QRAnalyser.analyzeQRContent(content, { trustedReference });
  if (result.error) {
    return res.status(400).json(result);
  }

  if (body.allowExternalCheck === true && result.technicalDetails && result.technicalDetails.normalizedUrl) {
    result.externalReputation = await checkExternalReputation(result.technicalDetails.normalizedUrl);
  } else {
    result.externalReputation = {
      checked: false,
      reason: 'Local-only analysis selected (no data sent to external services).'
    };
  }

  return res.json(result);
});

router.post('/analyze/internship', (req, res) => {
  const body = req.body || {};
  if (typeof body.description !== 'string' || !body.description.trim()) {
    return res.status(400).json({ error: 'Internship description is required.' });
  }
  if (body.description.length > 20000) {
    return res.status(400).json({ error: 'Internship description exceeds safe length limit.' });
  }

  const result = InternshipAnalyser.analyzeInternship({
    description: body.description,
    companyName: body.companyName,
    recruiterEmail: body.recruiterEmail,
    website: body.website,
    stipend: body.stipend,
    feeDetails: body.feeDetails,
    contactInfo: body.contactInfo
  });

  if (result.error) {
    return res.status(400).json(result);
  }

  return res.json(result);
});

router.get('/company/search', companyVerifyLimiter, async (req, res) => {
  const query = typeof req.query.q === 'string' ? req.query.q : '';
  if (!query.trim()) {
    return res.status(400).json({ error: 'Query parameter "q" (company name) is required.' });
  }
  if (query.length > 200) {
    return res.status(400).json({ error: 'Company query exceeds maximum safe length.' });
  }

  try {
    const result = await CompanyVerificationService.searchCompanies(query);
    if (result.error) {
      return res.status(400).json(result);
    }
    return res.json(result);
  } catch (err) {
    return res.status(500).json({ error: 'Failed to query external company registries.' });
  }
});

router.post('/verify/internship', companyVerifyLimiter, async (req, res) => {
  const body = req.body || {};
  const hasAnyInput = [body.companyName, body.companyWebsite, body.jobApplicationUrl, body.website, body.description]
    .some((v) => typeof v === 'string' && v.trim().length > 0);

  if (!hasAnyInput) {
    return res.status(400).json({
      error: 'Please enter a company name, website, application URL, or internship description to verify.'
    });
  }

  try {
    const report = await CompanyVerificationService.verifyInternshipOffer(body);
    if (report.error) {
      return res.status(400).json(report);
    }
    return res.json(report);
  } catch (err) {
    return res.status(500).json({ error: 'Verification engine encountered an unexpected error.' });
  }
});

router.get('/brand/search', brandVerifyLimiter, async (req, res) => {
  const query = typeof req.query.q === 'string' ? req.query.q : '';
  if (!query.trim()) {
    return res.status(400).json({ error: 'Query parameter "q" (brand name) is required.' });
  }
  if (query.length > 200) {
    return res.status(400).json({ error: 'Brand query exceeds maximum safe length.' });
  }

  try {
    const result = await BrandVerificationService.searchBrands(query);
    if (result.error) {
      return res.status(400).json(result);
    }
    return res.json(result);
  } catch (err) {
    return res.status(500).json({ error: 'Failed to query brand registries.' });
  }
});

router.post('/verify/brand', brandVerifyLimiter, async (req, res) => {
  const body = req.body || {};
  const hasAny = [body.brandName, body.barcodeOrQr, body.sellerUrl]
    .some((v) => typeof v === 'string' && v.trim().length > 0);

  if (!hasAny) {
    return res.status(400).json({
      error: 'Please enter a brand name, barcode/QR code, or seller website to verify.'
    });
  }

  try {
    const report = await BrandVerificationService.verifyBrandAndProduct(body);
    if (report.error) {
      return res.status(400).json(report);
    }
    return res.json(report);
  } catch (err) {
    return res.status(500).json({ error: 'Brand verification service encountered an unexpected error.' });
  }
});

module.exports = router;
