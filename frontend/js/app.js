/**
 * VeriSafe Main Application Controller
 * Coordinates QR checks, Internship Scam checks, Unified Result Views, History, and Trusted References.
 */
(function (root) {
  'use strict';

  const INTERNSHIP_SAMPLES = {
    genuine: {
      description: 'We are seeking a Frontend Engineering Intern for a 12-week summer program. You will work with our product engineering team to build accessible React and TypeScript UI components, write unit tests, and participate in code reviews. Required skills: HTML, CSS, JavaScript, and basic Git workflow. Selection includes an online technical assignment followed by two interviews.',
      companyName: 'Northstar Civic Labs',
      recruiterEmail: 'talent@northstarciviclabs.example',
      website: 'https://northstarciviclabs.example/careers/frontend-intern',
      stipend: '₹18,000/month',
      feeDetails: 'None (no registration or training fees)',
      contactInfo: 'careers@northstarciviclabs.example | Official Careers Page'
    },
    regfee: {
      description: 'CONGRATULATIONS!! You are shortlisted for Work From Home Internship!! Guaranteed selection without interview! Pay ₹999 registration fee and mandatory training kit fee today to confirm your seat. Offer expires in 2 hours! Apply immediately!',
      companyName: 'Apex Global Solutions',
      recruiterEmail: 'hr.apexglobal99@gmail.com',
      website: 'https://bit.ly/apex-intern-seat',
      stipend: '₹45,000/month',
      feeDetails: '₹999 registration fee + ₹1,500 training fee',
      contactInfo: 'WhatsApp only'
    },
    stipend: {
      description: 'Part-time data entry and marketing internship! Earn ₹95,000 per month working 1 hour daily from your phone. Direct selection, no experience needed. Limited slots left!',
      companyName: 'BrightFuture Ventures',
      recruiterEmail: 'recruiter@brightfuture-offer.xyz',
      website: 'https://brightfuture-offer.xyz/join',
      stipend: '₹95,000/month',
      feeDetails: 'Security deposit ₹2,000 refundable after first payout',
      contactInfo: 'Telegram @brightfuture_hr'
    },
    sensitive: {
      description: 'Urgent hiring today! Complete your onboarding immediately by sending your Aadhaar card copy, PAN card, and bank OTP for salary account verification. Guaranteed internship offer letter once processing fee is paid.',
      companyName: '',
      recruiterEmail: 'verify@mailinator.com',
      website: 'http://198.51.100.18/onboard',
      stipend: '₹35,000/month',
      feeDetails: '₹500 verification fee',
      contactInfo: 'DM fast'
    }
  };

  let lastScannedRawQR = '';

  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = text;
    return el;
  }

  function showAlert(el, message) {
    if (!el) return;
    if (!message) {
      el.hidden = true;
      el.textContent = '';
    } else {
      el.textContent = message;
      el.hidden = false;
    }
  }

  function formatDate(isoString) {
    try {
      return new Date(isoString).toLocaleString(undefined, {
        dateStyle: 'medium',
        timeStyle: 'short'
      });
    } catch (e) {
      return isoString || '';
    }
  }

  function formatRiskLabel(assessment) {
    if (!assessment) return '';
    if (assessment.riskLevel === 'low') return `SAFE · ${assessment.riskCategory}`;
    if (assessment.riskLevel === 'medium') return `SUSPICIOUS · ${assessment.riskCategory}`;
    if (assessment.riskLevel === 'high') return `DANGEROUS · ${assessment.riskCategory}`;
    return assessment.riskCategory || '';
  }

  function createMascotEmptyState(mascotPath, titleText, bodyText) {
    const empty = createEl('div', 'empty-state');
    const img = document.createElement('img');
    img.src = mascotPath;
    img.alt = '';
    img.className = 'empty-mascot mascot-float';
    empty.appendChild(img);
    if (titleText) empty.appendChild(createEl('h3', '', titleText));
    empty.appendChild(createEl('p', '', bodyText));
    return empty;
  }

  /**
   * Renders a unified, plain-text-safe risk assessment panel for both QR and Internship modules.
   */
  function renderAssessmentResult(container, assessment) {
    container.innerHTML = '';
    if (!assessment) return;

    const panel = createEl('div', 'result-panel');

    // Top Score & Classification Banner
    const banner = createEl('div', `result-banner ${assessment.riskTone}`);
    const left = createEl('div');
    const scoreWrap = createEl('div', 'score-display');
    scoreWrap.appendChild(createEl('span', 'score-number', String(assessment.riskScore)));
    scoreWrap.appendChild(createEl('span', 'score-scale', '/ 100 Risk Score'));
    left.appendChild(scoreWrap);
    left.appendChild(
      createEl('div', 'field-hint', 'Risk score reflects detected heuristic indicators, not a probability of fraud.')
    );

    const badge = createEl('span', `risk-badge ${assessment.riskTone}`, formatRiskLabel(assessment));
    banner.appendChild(left);
    banner.appendChild(badge);
    panel.appendChild(banner);

    // Short Plain-Language Explanation
    const expSection = createEl('div', '');
    expSection.appendChild(createEl('h3', '', 'Assessment Summary'));
    expSection.appendChild(createEl('p', '', assessment.explanation));
    panel.appendChild(expSection);

    // External Reputation Note (if applicable)
    if (assessment.externalReputation && assessment.externalReputation.reason) {
      const extAlert = createEl(
        'div',
        assessment.externalReputation.flagged ? 'alert alert-danger' : 'alert alert-info',
        `Optional Reputation Check: ${assessment.externalReputation.flagged ? 'Flagged by external provider — ' : ''}${assessment.externalReputation.reason}`
      );
      panel.appendChild(extAlert);
    }

    // Detected Warning Indicators
    const issuesHeader = createEl(
      'h3',
      '',
      `Detected Warning Indicators (${(assessment.detectedIssues || []).length})`
    );
    issuesHeader.style.marginTop = '18px';
    panel.appendChild(issuesHeader);

    const indicatorList = createEl('div', 'indicator-list');
    if (!assessment.detectedIssues || assessment.detectedIssues.length === 0) {
      const noneCard = createEl('div', 'indicator-item severity-positive');
      noneCard.appendChild(createEl('div', 'indicator-title', 'No warning indicators triggered'));
      noneCard.appendChild(
        createEl('p', 'indicator-body', 'None of VeriSafe\'s rule-based warning signals matched this input.')
      );
      indicatorList.appendChild(noneCard);
    } else {
      for (const issue of assessment.detectedIssues) {
        const item = createEl('div', `indicator-item severity-${issue.severity || 'medium'}`);
        const head = createEl('div', 'indicator-head');
        head.appendChild(createEl('span', 'indicator-title', issue.title));
        head.appendChild(createEl('span', 'indicator-tag', (issue.severity || 'medium').toUpperCase()));
        item.appendChild(head);
        item.appendChild(createEl('p', 'indicator-body', issue.explanation));
        indicatorList.appendChild(item);
      }
    }
    panel.appendChild(indicatorList);

    // Positive Signals (if any)
    if (assessment.positiveSignals && assessment.positiveSignals.length > 0) {
      const posTitle = createEl('h3', '', `Positive Signals (${assessment.positiveSignals.length})`);
      posTitle.style.marginTop = '18px';
      panel.appendChild(posTitle);

      const posList = createEl('div', 'indicator-list');
      for (const sig of assessment.positiveSignals) {
        const item = createEl('div', 'indicator-item severity-positive');
        item.appendChild(createEl('div', 'indicator-title', sig.title));
        item.appendChild(createEl('p', 'indicator-body', sig.explanation));
        posList.appendChild(item);
      }
      panel.appendChild(posList);
    }

    // Recommended Next Steps
    if (assessment.recommendedNextSteps && assessment.recommendedNextSteps.length > 0) {
      const recBox = createEl('div', 'evidence-box');
      recBox.style.marginTop = '16px';
      recBox.appendChild(createEl('h4', '', 'Recommended Next Steps'));
      const ul = createEl('ul');
      for (const step of assessment.recommendedNextSteps) {
        ul.appendChild(createEl('li', '', step));
      }
      recBox.appendChild(ul);
      panel.appendChild(recBox);
    }

    // Transparency: Verified vs Claims vs Unverified
    if (assessment.evidence) {
      const evWrap = createEl('div', 'evidence-grid');
      const sections = [
        { key: 'verifiedInformation', label: 'Locally Verified Facts' },
        { key: 'userProvidedClaims', label: 'User-Provided Claims (Not Independently Verified)' },
        { key: 'unverifiedInformation', label: 'What VeriSafe Could Not Verify' }
      ];
      for (const sec of sections) {
        const items = assessment.evidence[sec.key];
        if (items && items.length > 0) {
          const box = createEl('div', 'evidence-box');
          box.appendChild(createEl('h4', '', sec.label));
          const ul = createEl('ul');
          for (const entry of items) {
            ul.appendChild(createEl('li', '', entry));
          }
          box.appendChild(ul);
          evWrap.appendChild(box);
        }
      }
      panel.appendChild(evWrap);
    }

    // Expandable Technical Details
    if (assessment.technicalDetails) {
      const details = createEl('details', 'tech-details');
      details.appendChild(createEl('summary', '', 'Technical Breakdown & Scoring Weights'));
      const body = createEl('div', 'tech-details-body');
      const pre = createEl('pre');
      pre.style.margin = '0';
      pre.style.whiteSpace = 'pre-wrap';
      pre.style.wordBreak = 'break-word';
      pre.style.fontFamily = 'var(--font-mono)';
      pre.style.fontSize = '0.8rem';
      pre.textContent = JSON.stringify(assessment.technicalDetails, null, 2);
      body.appendChild(pre);
      details.appendChild(body);
      panel.appendChild(details);
    }

    // Mandatory Non-Guarantee Disclaimer
    panel.appendChild(
      createEl(
        'div',
        'disclaimer-note',
        assessment.disclaimer ||
          'No automated check can guarantee complete safety. Treat this result as a structured risk assessment and verify important links or job offers through official channels.'
      )
    );

    container.appendChild(panel);
  }

  document.addEventListener('DOMContentLoaded', () => {
    const storageWarning = document.getElementById('storage-warning');
    if (!root.VeriSafeHistory.isStorageAvailable()) {
      storageWarning.hidden = false;
    }

    const nav = root.VeriSafeNavigation.createNavigation((page) => {
      if (page === 'home') refreshHomeDashboard();
      if (page === 'history') renderHistoryList();
      if (page === 'references') renderTrustedRefsList();
      if (page === 'qr') refreshTrustedDropdown();
      if (page !== 'qr' && qrScanner.isScanning()) {
        qrScanner.stopCamera();
      }
    });
    nav.init();

    // ------------------------------------------------------------------------
    // HOME DASHBOARD
    // ------------------------------------------------------------------------
    function refreshHomeDashboard() {
      const stats = root.VeriSafeHistory.getStats();
      const refs = root.VeriSafeTrustedRefs.loadReferences();

      document.getElementById('stat-total-checks').textContent = String(stats.total);
      document.getElementById('stat-suspicious-checks').textContent = String(stats.suspicious);
      document.getElementById('stat-trusted-refs').textContent = String(refs.length);

      const recentContainer = document.getElementById('home-recent-list');
      recentContainer.innerHTML = '';

      if (stats.recent.length === 0) {
        recentContainer.appendChild(
          createMascotEmptyState(
            '/assets/mascots/deepfake-detective.svg',
            'No checks yet',
            'Start by scanning a QR code or checking an internship offer to see your recent activity here.'
          )
        );
        return;
      }

      for (const item of stats.recent) {
        const row = createEl('div', 'history-item');
        const main = createEl('div', 'history-main');
        main.appendChild(createEl('div', 'history-title', item.summaryTarget || 'Untitled check'));
        const meta = createEl('div', 'history-meta');
        meta.appendChild(
          createEl(
            'span',
            '',
            item.moduleType === 'qr' ? 'QR Check' : item.moduleType === 'brand' ? 'Brand Check' : 'Internship Check'
          )
        );
        meta.appendChild(createEl('span', '', formatDate(item.analyzedAt)));
        main.appendChild(meta);

        const actions = createEl('div', 'history-actions');
        actions.appendChild(createEl('span', `risk-badge ${item.riskTone}`, `${formatRiskLabel(item)} (${item.riskScore})`));
        row.appendChild(main);
        row.appendChild(actions);
        recentContainer.appendChild(row);
      }
    }

    // ------------------------------------------------------------------------
    // MODULE 1: QR CODE SAFETY CHECK
    // ------------------------------------------------------------------------
    const cameraSelect = document.getElementById('camera-select');
    const btnStartCamera = document.getElementById('btn-start-camera');
    const btnStopCamera = document.getElementById('btn-stop-camera');
    const btnRefreshCameras = document.getElementById('btn-refresh-cameras');
    const cameraPlaceholder = document.getElementById('camera-placeholder');
    const qrCameraError = document.getElementById('qr-camera-error');
    const qrUploadError = document.getElementById('qr-upload-error');
    const qrManualError = document.getElementById('qr-manual-error');
    const qrDropzone = document.getElementById('qr-dropzone');
    const qrFileInput = document.getElementById('qr-file-input');
    const qrManualForm = document.getElementById('qr-manual-form');
    const qrManualInput = document.getElementById('qr-manual-input');
    const qrTrustedSelect = document.getElementById('qr-trusted-select');
    const qrExternalConsent = document.getElementById('qr-external-consent');

    const qrEmptyResult = document.getElementById('qr-empty-result');
    const qrExtractedCard = document.getElementById('qr-extracted-card');
    const qrRawContent = document.getElementById('qr-raw-content');
    const qrMetaType = document.getElementById('qr-meta-type');
    const qrMetaProtocol = document.getElementById('qr-meta-protocol');
    const qrMetaDomain = document.getElementById('qr-meta-domain');
    const qrMetaReference = document.getElementById('qr-meta-reference');
    const qrTrustedMismatchAlert = document.getElementById('qr-trusted-mismatch-alert');
    const qrResultContainer = document.getElementById('qr-result-container');
    const btnSaveTrustedFromQR = document.getElementById('btn-save-trusted-ref');

    function refreshTrustedDropdown() {
      const previous = qrTrustedSelect.value;
      const refs = root.VeriSafeTrustedRefs.loadReferences();
      qrTrustedSelect.innerHTML = '';
      qrTrustedSelect.appendChild(createEl('option', '', 'None — do not compare against a saved reference'));
      qrTrustedSelect.firstChild.value = '';

      for (const ref of refs) {
        const opt = createEl('option', '', `${ref.label} (${ref.destination.slice(0, 45)})`);
        opt.value = ref.id;
        qrTrustedSelect.appendChild(opt);
      }

      if (previous && refs.some((r) => r.id === previous)) {
        qrTrustedSelect.value = previous;
      }
    }

    async function runQRAnalysis(rawPayload, sourceMethod) {
      showAlert(qrCameraError, '');
      showAlert(qrUploadError, '');
      showAlert(qrManualError, '');

      const cleaned = root.VeriSafeRiskEngine.sanitizeText(rawPayload);
      if (!cleaned) {
        const msg = 'Please enter a valid URL or QR content to analyse.';
        if (sourceMethod === 'manual') showAlert(qrManualError, msg);
        return;
      }

      lastScannedRawQR = cleaned;
      const selectedRefId = qrTrustedSelect.value;
      const trustedReference = selectedRefId
        ? root.VeriSafeTrustedRefs.getReferenceById(selectedRefId)
        : null;

      let result = null;

      if (qrExternalConsent.checked) {
        try {
          const resp = await fetch('/api/analyze/qr', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              content: cleaned,
              trustedReference,
              allowExternalCheck: true
            })
          });
          if (resp.ok) {
            result = await resp.json();
          }
        } catch (err) {
          // Network unreachable: silently fall back to local analysis with clear note
          result = root.VeriSafeQRAnalyser.analyzeQRContent(cleaned, { trustedReference });
          result.externalReputation = {
            checked: false,
            reason: 'Backend network request failed; completed safely using offline local analysis.'
          };
        }
      }

      if (!result) {
        result = root.VeriSafeQRAnalyser.analyzeQRContent(cleaned, { trustedReference });
      }

      if (result.error) {
        showAlert(qrManualError, result.error);
        return;
      }

      // Safely display extracted payload without executing or auto-opening
      qrEmptyResult.hidden = true;
      qrExtractedCard.hidden = false;
      qrRawContent.textContent = result.technicalDetails.rawContent || cleaned;
      qrMetaType.textContent = result.technicalDetails.contentType || 'Unknown';
      qrMetaProtocol.textContent = result.technicalDetails.protocol || 'None';
      qrMetaDomain.textContent = result.technicalDetails.domain || 'N/A';

      const refComp = result.technicalDetails.trustedReferenceComparison;
      if (!refComp) {
        qrMetaReference.textContent = 'Not selected';
        showAlert(qrTrustedMismatchAlert, '');
      } else if (refComp.matched) {
        qrMetaReference.textContent = `Matches "${refComp.referenceLabel}"`;
        showAlert(qrTrustedMismatchAlert, '');
      } else {
        qrMetaReference.textContent = `Mismatch vs "${refComp.referenceLabel}"`;
        showAlert(
          qrTrustedMismatchAlert,
          'The scanned QR destination differs from your saved trusted reference. Verify the change before proceeding.'
        );
      }

      renderAssessmentResult(qrResultContainer, result);
      root.VeriSafeHistory.addHistoryRecord(result);
      refreshHomeDashboard();
    }

    const qrScanner = root.VeriSafeQRScanner.createQRScanner({
      onDecoded: async (decodedText, source) => {
        if (source === 'camera') {
          await qrScanner.stopCamera();
        }
        runQRAnalysis(decodedText, source);
      },
      onError: (message) => {
        const activeTab = document.querySelector('[data-qr-tab].is-active');
        const tabName = activeTab ? activeTab.getAttribute('data-qr-tab') : 'camera';
        if (tabName === 'upload') {
          showAlert(qrUploadError, message);
        } else {
          showAlert(qrCameraError, message);
        }
      },
      onStatus: (scanning) => {
        btnStartCamera.disabled = scanning;
        btnStopCamera.disabled = !scanning;
        cameraPlaceholder.hidden = scanning;
      }
    });

    async function loadCameras() {
      showAlert(qrCameraError, '');
      const { cameras, error } = await qrScanner.listCameras();
      cameraSelect.innerHTML = '';

      if (error) {
        const opt = createEl('option', '', 'Camera unavailable');
        opt.value = '';
        cameraSelect.appendChild(opt);
        showAlert(qrCameraError, error);
        return;
      }

      if (!cameras || cameras.length === 0) {
        const opt = createEl('option', '', 'No cameras detected');
        opt.value = '';
        cameraSelect.appendChild(opt);
        return;
      }

      cameras.forEach((cam, index) => {
        const opt = createEl('option', '', cam.label || `Camera ${index + 1}`);
        opt.value = cam.id;
        cameraSelect.appendChild(opt);
      });
    }

    btnStartCamera.addEventListener('click', () => {
      showAlert(qrCameraError, '');
      qrScanner.startCamera(cameraSelect.value || null);
    });

    btnStopCamera.addEventListener('click', () => {
      qrScanner.stopCamera();
    });

    btnRefreshCameras.addEventListener('click', loadCameras);

    // QR Input Tabs
    document.querySelectorAll('[data-qr-tab]').forEach((tabBtn) => {
      tabBtn.addEventListener('click', () => {
        const target = tabBtn.getAttribute('data-qr-tab');
        document.querySelectorAll('[data-qr-tab]').forEach((b) => {
          const active = b === tabBtn;
          b.classList.toggle('is-active', active);
          b.setAttribute('aria-selected', String(active));
        });
        document.querySelectorAll('[id^="qr-tab-"]').forEach((panel) => {
          panel.classList.toggle('is-active', panel.id === `qr-tab-${target}`);
        });
        if (target === 'camera' && cameraSelect.options.length <= 1) {
          loadCameras();
        }
        if (target !== 'camera' && qrScanner.isScanning()) {
          qrScanner.stopCamera();
        }
      });
    });

    // Image Upload & Drag/Drop
    qrFileInput.addEventListener('change', (e) => {
      showAlert(qrUploadError, '');
      const file = e.target.files && e.target.files[0];
      if (file) {
        qrScanner.scanImageFile(file);
      }
      qrFileInput.value = '';
    });

    qrDropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
      qrDropzone.classList.add('is-dragover');
    });

    qrDropzone.addEventListener('dragleave', () => {
      qrDropzone.classList.remove('is-dragover');
    });

    qrDropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      qrDropzone.classList.remove('is-dragover');
      showAlert(qrUploadError, '');
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (file) {
        qrScanner.scanImageFile(file);
      }
    });

    // Manual QR Form & Samples
    document.querySelectorAll('[data-qr-sample]').forEach((btn) => {
      btn.addEventListener('click', () => {
        qrManualInput.value = btn.getAttribute('data-qr-sample') || '';
        runQRAnalysis(qrManualInput.value, 'manual');
      });
    });

    qrManualForm.addEventListener('submit', (e) => {
      e.preventDefault();
      runQRAnalysis(qrManualInput.value, 'manual');
    });

    // Save current QR destination as Trusted Reference
    btnSaveTrustedFromQR.addEventListener('click', () => {
      if (!lastScannedRawQR) return;
      document.getElementById('ref-destination').value = lastScannedRawQR;
      document.getElementById('ref-label').value = '';
      document.getElementById('ref-notes').value = 'Saved from QR Check';
      nav.navigateTo('references');
      document.getElementById('ref-label').focus();
    });

    // ------------------------------------------------------------------------
    // MODULE 2: INTERNSHIP & REAL COMPANY VERIFICATION ENGINE
    // ------------------------------------------------------------------------
    const internshipForm = document.getElementById('internship-form');
    const intDesc = document.getElementById('int-description');
    const intCompany = document.getElementById('int-company');
    const intCompanyWebsite = document.getElementById('int-company-website');
    const intRole = document.getElementById('int-role');
    const intEmail = document.getElementById('int-email');
    const intWebsite = document.getElementById('int-website');
    const intStipend = document.getElementById('int-stipend');
    const intFees = document.getElementById('int-fees');
    const intContact = document.getElementById('int-contact');
    const btnSearchCompany = document.getElementById('btn-search-company');
    const btnVerifyInternship = document.getElementById('btn-verify-internship');
    const companyCandidatesCard = document.getElementById('company-candidates-card');
    const candidateCountBadge = document.getElementById('candidate-count-badge');
    const companyCandidatesList = document.getElementById('company-candidates-list');
    const internshipFormError = document.getElementById('internship-form-error');
    const internshipLoading = document.getElementById('internship-loading');
    const internshipEmptyResult = document.getElementById('internship-empty-result');
    const internshipResultContainer = document.getElementById('internship-result-container');

    let selectedCompanyEntityId = '';

    function createSafeLink(href, text) {
      const a = document.createElement('a');
      try {
        const parsed = new URL(href);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
          a.href = parsed.href;
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
        }
      } catch (e) {}
      a.textContent = text;
      return a;
    }

    function renderCandidatePicker(candidates, activeEntityId, triggerReverify) {
      companyCandidatesList.innerHTML = '';
      if (!candidates || candidates.length === 0) {
        companyCandidatesCard.hidden = true;
        return;
      }

      companyCandidatesCard.hidden = false;
      candidateCountBadge.textContent = `${candidates.length} match${candidates.length > 1 ? 'es' : ''}`;

      candidates.slice(0, 8).forEach((cand) => {
        const row = createEl('div', `candidate-item${cand.entityId === activeEntityId ? ' is-selected' : ''}`);
        const info = createEl('div', 'history-main');
        info.appendChild(createEl('div', 'history-title', cand.registeredName));
        const meta = createEl('div', 'history-meta');
        meta.appendChild(createEl('span', '', cand.provider));
        if (cand.registrationNumber) meta.appendChild(createEl('span', '', `Reg: ${cand.registrationNumber}`));
        if (cand.jurisdiction) meta.appendChild(createEl('span', '', cand.jurisdiction));
        if (cand.status) meta.appendChild(createEl('span', '', cand.status));
        info.appendChild(meta);

        const btn = createEl(
          'button',
          `btn btn-sm ${cand.entityId === activeEntityId ? 'btn-primary' : 'btn-secondary'}`,
          cand.entityId === activeEntityId ? 'Selected' : 'Select'
        );
        btn.type = 'button';
        btn.addEventListener('click', () => {
          selectedCompanyEntityId = cand.entityId;
          if (cand.officialWebsite && !intCompanyWebsite.value.trim()) {
            intCompanyWebsite.value = cand.officialWebsite;
          }
          renderCandidatePicker(candidates, selectedCompanyEntityId, triggerReverify);
          if (triggerReverify) {
            runCompanyAndInternshipVerification();
          }
        });

        row.appendChild(info);
        row.appendChild(btn);
        companyCandidatesList.appendChild(row);
      });
    }

    function addMetaCell(grid, label, value, linkHref) {
      const cell = createEl('div', 'meta-item');
      cell.appendChild(createEl('div', 'meta-label', label));
      const valEl = createEl('div', 'meta-value');
      if (linkHref) {
        valEl.appendChild(createSafeLink(linkHref, value || linkHref));
      } else {
        valEl.textContent = value || 'Not available';
      }
      cell.appendChild(valEl);
      grid.appendChild(cell);
    }

    function renderVerificationDashboard(report) {
      internshipResultContainer.innerHTML = '';
      if (!report) return;

      const wrap = createEl('div', 'report-sections-grid');
      const outcome = report.overallOutcome || { code: 'YELLOW', label: 'Partially Verified', tone: 'risk-medium', summary: '' };

      // Top Outcome Banner
      const bannerCard = createEl('div', 'result-panel');
      const banner = createEl('div', `result-banner ${outcome.tone}`);
      const left = createEl('div');
      left.appendChild(createEl('span', `outcome-pill ${outcome.code}`, `${outcome.code} · ${outcome.label}`));
      const timeNote = createEl(
        'div',
        'field-hint',
        `Verified at ${formatDate(report.verifiedAt)}${report.cached ? ' (cached result)' : ''}`
      );
      timeNote.style.marginTop = '8px';
      left.appendChild(timeNote);
      banner.appendChild(left);
      bannerCard.appendChild(banner);
      bannerCard.appendChild(createEl('p', '', outcome.summary));
      wrap.appendChild(bannerCard);

      // A. Company Identity Section (Lavender Bento)
      const ci = report.companyIdentity || {};
      const web = ci.officialWebsiteVerification || {};
      const sel = ci.selectedEntity;
      const secA = createEl('section', 'report-section-card surface-lavender');
      secA.appendChild(createEl('span', 'pill-tag is-cream', 'A. Company Identity'));
      secA.appendChild(createEl('h3', '', ci.statusLabel || 'Identity check completed')).style.marginTop = '10px';

      const gridA = createEl('div', 'meta-grid');
      addMetaCell(gridA, 'Registered Name', sel ? sel.registeredName : 'Not found in queried registries');
      addMetaCell(gridA, 'CIN / Reg. Number', sel ? (sel.registrationNumber || 'Not listed') : 'N/A');
      addMetaCell(gridA, 'Company Status', sel ? (sel.status || 'Unknown') : 'N/A');
      addMetaCell(gridA, 'Jurisdiction', sel ? (sel.jurisdiction || 'Unknown') : 'N/A');
      addMetaCell(
        gridA,
        'Official Website',
        (sel && sel.officialWebsite) || web.checkedUrl || 'Not confirmed',
        (sel && sel.officialWebsite) || (web.accessible ? web.checkedUrl : null)
      );
      addMetaCell(
        gridA,
        'Website Accessibility & HTTPS',
        web.checkedUrl
          ? `${web.accessible ? `Reachable (HTTP ${web.httpStatus})` : 'Unreachable'} · ${web.httpsAvailable ? 'HTTPS active' : 'No HTTPS'}`
          : 'No website checked'
      );
      secA.appendChild(gridA);

      if (sel && sel.sourceUrl) {
        const srcP = createEl('p', 'field-hint');
        srcP.style.marginTop = '10px';
        srcP.textContent = `Registry source (${sel.provider}): `;
        srcP.appendChild(createSafeLink(sel.sourceUrl, sel.sourceUrl));
        secA.appendChild(srcP);
      }

      if (web.notes && web.notes.length > 0) {
        const ul = createEl('ul', 'edu-list');
        web.notes.forEach((n) => ul.appendChild(createEl('li', '', n)));
        secA.appendChild(ul);
      }
      secA.appendChild(createEl('p', 'field-hint', web.httpsNote || '')).style.marginTop = '8px';

      // Provider attribution chips
      if (ci.providerStatuses && ci.providerStatuses.length > 0) {
        const provTitle = createEl('div', 'field-hint');
        provTitle.style.marginTop = '12px';
        provTitle.style.fontWeight = '700';
        provTitle.textContent = 'External Data Sources Checked:';
        secA.appendChild(provTitle);

        const chips = createEl('div', 'provider-chips');
        ci.providerStatuses.forEach((p) => {
          const pillClass = p.status === 'ok'
            ? 'pill-tag is-mint'
            : p.status === 'unavailable'
              ? 'pill-tag is-yellow'
              : 'pill-tag is-cream';
          const chip = createEl('span', pillClass, `${p.provider}: ${p.status === 'ok' ? `${p.matchCount} match(es)` : p.status}`);
          chip.title = p.reason || '';
          chips.appendChild(chip);
        });
        secA.appendChild(chips);
      }
      wrap.appendChild(secA);

      // B. Internship Authenticity Section (Cream Card)
      const ia = report.internshipAuthenticity || {};
      const secB = createEl('section', 'report-section-card surface-cream');
      secB.appendChild(createEl('span', 'pill-tag is-peach', 'B. Internship Authenticity'));
      secB.appendChild(createEl('h3', '', ia.statusLabel || 'Listing not independently confirmed')).style.marginTop = '10px';

      const gridB = createEl('div', 'meta-grid');
      addMetaCell(gridB, 'Internship Title', ia.internshipTitle || 'Not specified');
      addMetaCell(gridB, 'Company Name', ia.companyName || 'Not specified');
      addMetaCell(
        gridB,
        'Official Job Listing URL',
        ia.officialJobListingUrl || 'Not independently confirmed',
        ia.officialJobListingUrl || null
      );
      addMetaCell(gridB, 'Listing Availability', ia.availability || 'Unconfirmed');
      addMetaCell(gridB, 'Last Checked', formatDate(ia.lastCheckedAt || report.verifiedAt));
      if (web.applicationUrlAnalysis) {
        const appA = web.applicationUrlAnalysis;
        addMetaCell(
          gridB,
          'Application URL Domain',
          `${appA.finalDomain || 'Unknown'}${appA.redirectsToUnrelatedDomain ? ' (Unrelated redirect!)' : ''}`
        );
      }
      secB.appendChild(gridB);

      if (ia.sourceNotes && ia.sourceNotes.length > 0) {
        const ul = createEl('ul', 'edu-list');
        ia.sourceNotes.forEach((n) => ul.appendChild(createEl('li', '', n)));
        secB.appendChild(ul);
      }
      wrap.appendChild(secB);

      // C. Recruiter Authenticity Section
      const ra = report.recruiterAuthenticity || {};
      const recSurface = ra.status === 'matching_evidence'
        ? 'surface-mint'
        : (ra.status === 'disposable_email_risk' || ra.status === 'domain_mismatch')
          ? 'surface-pink'
          : 'surface-yellow';
      const secC = createEl('section', `report-section-card ${recSurface}`);
      secC.appendChild(createEl('span', 'pill-tag is-cream', 'C. Recruiter Authenticity'));
      secC.appendChild(createEl('h3', '', ra.statusLabel || 'Recruiter check')).style.marginTop = '10px';

      const gridC = createEl('div', 'meta-grid');
      addMetaCell(gridC, 'Recruiter Email', ra.recruiterEmail || 'Not provided');
      addMetaCell(gridC, 'Official Domain Compared', ra.officialDomainCompared || 'None available');
      secC.appendChild(gridC);

      if (ra.evidence && ra.evidence.length > 0) {
        const ul = createEl('ul', 'edu-list');
        ra.evidence.forEach((ev) => ul.appendChild(createEl('li', '', ev)));
        secC.appendChild(ul);
      }
      if (ra.cautionNote) {
        secC.appendChild(createEl('p', 'field-hint', ra.cautionNote)).style.marginTop = '8px';
      }
      wrap.appendChild(secC);

      // D. Risk Assessment Section
      const risk = report.riskAssessment || {};
      const secD = createEl('section', 'report-section-card surface-cream');
      secD.appendChild(createEl('span', 'pill-tag is-lavender', 'D. Risk Assessment'));
      secD.appendChild(createEl('h3', '', `${outcome.code}: ${outcome.label}`)).style.marginTop = '10px';

      const warnings = risk.evidenceWarnings || [];
      secD.appendChild(createEl('h4', '', `Evidence-Supported Warnings (${warnings.length})`)).style.marginTop = '12px';
      const warnList = createEl('div', 'indicator-list');
      if (warnings.length === 0) {
        const okCard = createEl('div', 'indicator-item severity-positive');
        okCard.appendChild(createEl('div', 'indicator-title', 'No warning indicators triggered'));
        okCard.appendChild(createEl('p', 'indicator-body', 'No red-flag discrepancies were detected in the checked inputs.'));
        warnList.appendChild(okCard);
      } else {
        warnings.forEach((w) => {
          const item = createEl('div', `indicator-item severity-${w.severity || 'medium'}`);
          const head = createEl('div', 'indicator-head');
          head.appendChild(createEl('span', 'indicator-title', w.title));
          head.appendChild(createEl('span', 'indicator-tag', (w.severity || 'medium').toUpperCase()));
          item.appendChild(head);
          item.appendChild(createEl('p', 'indicator-body', w.explanation));
          warnList.appendChild(item);
        });
      }
      secD.appendChild(warnList);

      if (risk.positiveEvidence && risk.positiveEvidence.length > 0) {
        const box = createEl('div', 'evidence-box');
        box.style.marginTop = '12px';
        box.appendChild(createEl('h4', '', 'Supporting Evidence Found'));
        const ul = createEl('ul');
        risk.positiveEvidence.forEach((p) => ul.appendChild(createEl('li', '', p)));
        box.appendChild(ul);
        secD.appendChild(box);
      }

      if (risk.missingVerification && risk.missingVerification.length > 0) {
        const box = createEl('div', 'evidence-box');
        box.style.marginTop = '12px';
        box.appendChild(createEl('h4', '', 'Missing or Unverified Information'));
        const ul = createEl('ul');
        risk.missingVerification.forEach((m) => ul.appendChild(createEl('li', '', m)));
        box.appendChild(ul);
        secD.appendChild(box);
      }

      if (risk.recommendedNextSteps && risk.recommendedNextSteps.length > 0) {
        const box = createEl('div', 'evidence-box');
        box.style.marginTop = '12px';
        box.appendChild(createEl('h4', '', 'Recommended Next Steps'));
        const ul = createEl('ul');
        risk.recommendedNextSteps.forEach((s) => ul.appendChild(createEl('li', '', s)));
        box.appendChild(ul);
        secD.appendChild(box);
      }

      secD.appendChild(createEl('div', 'disclaimer-note', report.disclaimer));
      wrap.appendChild(secD);

      internshipResultContainer.appendChild(wrap);
    }

    function reportToHistoryRecord(report, inputPayload) {
      const outcome = report.overallOutcome || { code: 'YELLOW', label: 'Partially Verified', tone: 'risk-medium' };
      const riskLevel = outcome.code === 'GREEN' ? 'low' : outcome.code === 'RED' ? 'high' : 'medium';
      const heuristicScore = report.riskAssessment && report.riskAssessment.heuristicAnalysis
        ? report.riskAssessment.heuristicAnalysis.riskScore
        : (outcome.code === 'GREEN' ? 10 : outcome.code === 'RED' ? 75 : 42);

      return {
        moduleType: 'internship',
        summaryTarget: `${inputPayload.companyName || 'Company Check'}${inputPayload.internshipRole ? ` · ${inputPayload.internshipRole}` : ''}`,
        riskScore: heuristicScore,
        riskCategory: `${outcome.code} · ${outcome.label}`,
        riskLevel,
        riskTone: outcome.tone,
        explanation: outcome.summary,
        detectedIssues: (report.riskAssessment && report.riskAssessment.evidenceWarnings) || [],
        positiveSignals: (report.riskAssessment && report.riskAssessment.positiveEvidence || []).map((t) => ({ title: t, explanation: '' })),
        recommendedNextSteps: (report.riskAssessment && report.riskAssessment.recommendedNextSteps) || [],
        analyzedAt: report.verifiedAt
      };
    }

    btnSearchCompany.addEventListener('click', async () => {
      showAlert(internshipFormError, '');
      const companyName = intCompany.value.trim();
      if (!companyName) {
        showAlert(internshipFormError, 'Enter a company name first to search matching corporate records.');
        return;
      }

      btnSearchCompany.disabled = true;
      btnSearchCompany.textContent = 'Searching...';
      try {
        const resp = await fetch(`/api/company/search?q=${encodeURIComponent(companyName)}`);
        const data = await resp.json();
        if (!resp.ok) {
          showAlert(internshipFormError, data.error || 'Company search failed.');
          return;
        }
        if (!data.candidates || data.candidates.length === 0) {
          companyCandidatesCard.hidden = true;
          showAlert(
            internshipFormError,
            data.anyProviderReachable
              ? `No matching corporate entity was found for "${companyName}" in available registries.`
              : 'External corporate registry providers are currently unavailable or rate-limited.'
          );
          return;
        }
        selectedCompanyEntityId = data.candidates[0].entityId;
        renderCandidatePicker(data.candidates, selectedCompanyEntityId, true);
      } catch (err) {
        showAlert(internshipFormError, 'Could not reach the VeriSafe backend API for external company search.');
      } finally {
        btnSearchCompany.disabled = false;
        btnSearchCompany.textContent = 'Find Entities';
      }
    });

    async function runCompanyAndInternshipVerification() {
      showAlert(internshipFormError, '');
      const payload = {
        companyName: intCompany.value,
        companyWebsite: intCompanyWebsite.value,
        internshipRole: intRole.value,
        recruiterEmail: intEmail.value,
        jobApplicationUrl: intWebsite.value,
        description: intDesc.value,
        stipend: intStipend.value,
        feeDetails: intFees.value,
        contactInfo: intContact.value,
        selectedEntityId: selectedCompanyEntityId
      };

      const hasInput = [payload.companyName, payload.companyWebsite, payload.jobApplicationUrl, payload.description]
        .some((v) => v && v.trim().length > 0);
      if (!hasInput) {
        showAlert(internshipFormError, 'Please enter a company name (or offer URL / description) before running verification.');
        return;
      }

      internshipEmptyResult.hidden = true;
      internshipLoading.hidden = false;
      btnVerifyInternship.disabled = true;

      try {
        const resp = await fetch('/api/verify/internship', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const data = await resp.json();
        if (!resp.ok) {
          showAlert(internshipFormError, data.error || 'Verification request failed.');
          return;
        }

        if (data.companyIdentity && data.companyIdentity.candidateEntities) {
          const activeId = data.companyIdentity.selectedEntity
            ? data.companyIdentity.selectedEntity.entityId
            : selectedCompanyEntityId;
          renderCandidatePicker(data.companyIdentity.candidateEntities, activeId, true);
        }

        renderVerificationDashboard(data);
        root.VeriSafeHistory.addHistoryRecord(reportToHistoryRecord(data, payload));
        refreshHomeDashboard();
      } catch (err) {
        // Offline / backend unreachable fallback: run local heuristic analysis if description exists
        if (payload.description && payload.description.trim()) {
          const localRes = root.VeriSafeInternshipAnalyser.analyzeInternship({
            description: payload.description,
            companyName: payload.companyName,
            recruiterEmail: payload.recruiterEmail,
            website: payload.jobApplicationUrl || payload.companyWebsite,
            stipend: payload.stipend,
            feeDetails: payload.feeDetails,
            contactInfo: payload.contactInfo
          });
          if (!localRes.error) {
            showAlert(
              internshipFormError,
              'Backend verification server is unreachable; showing local text heuristics only (external registry lookup skipped).'
            );
            renderAssessmentResult(internshipResultContainer, localRes);
            root.VeriSafeHistory.addHistoryRecord(localRes);
            refreshHomeDashboard();
            return;
          }
        }
        showAlert(internshipFormError, 'Unable to reach backend verification service. Ensure the VeriSafe server is running.');
      } finally {
        internshipLoading.hidden = true;
        btnVerifyInternship.disabled = false;
      }
    }

    document.querySelectorAll('[data-int-sample]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.getAttribute('data-int-sample');
        const sample = INTERNSHIP_SAMPLES[key];
        if (!sample) return;
        selectedCompanyEntityId = '';
        intDesc.value = sample.description;
        intCompany.value = sample.companyName;
        intCompanyWebsite.value = sample.website.startsWith('https://northstarciviclabs') ? 'https://northstarciviclabs.example' : '';
        intRole.value = 'Frontend Engineering Intern';
        intEmail.value = sample.recruiterEmail;
        intWebsite.value = sample.website;
        intStipend.value = sample.stipend;
        intFees.value = sample.feeDetails;
        intContact.value = sample.contactInfo;
      });
    });

    intCompany.addEventListener('input', () => {
      selectedCompanyEntityId = '';
    });

    internshipForm.addEventListener('submit', (e) => {
      e.preventDefault();
      runCompanyAndInternshipVerification();
    });

    document.getElementById('btn-reset-internship').addEventListener('click', () => {
      internshipForm.reset();
      selectedCompanyEntityId = '';
      companyCandidatesCard.hidden = true;
      companyCandidatesList.innerHTML = '';
      showAlert(internshipFormError, '');
      internshipLoading.hidden = true;
      internshipResultContainer.innerHTML = '';
      internshipEmptyResult.hidden = false;
    });

    // ------------------------------------------------------------------------
    // MODULE 3: BRAND & PRODUCT AUTHENTICITY VERIFICATION
    // ------------------------------------------------------------------------
    const brandForm = document.getElementById('brand-form');
    const brandNameInput = document.getElementById('brand-name');
    const btnSearchBrand = document.getElementById('btn-search-brand');
    const brandCandidatesCard = document.getElementById('brand-candidates-card');
    const brandCandidateCount = document.getElementById('brand-candidate-count');
    const brandCandidatesList = document.getElementById('brand-candidates-list');
    const brandProductName = document.getElementById('brand-product-name');
    const brandProductCategory = document.getElementById('brand-product-category');
    const brandBarcodeQr = document.getElementById('brand-barcode-qr');
    const brandSerial = document.getElementById('brand-serial');
    const brandSellerUrl = document.getElementById('brand-seller-url');
    const brandImageInput = document.getElementById('brand-image-input');
    const brandImagePreviewWrap = document.getElementById('brand-image-preview-wrap');
    const brandImageThumb = document.getElementById('brand-image-thumb');
    const brandImageName = document.getElementById('brand-image-name');
    const brandImageSize = document.getElementById('brand-image-size');
    const btnClearBrandImage = document.getElementById('btn-clear-brand-image');
    const brandFormError = document.getElementById('brand-form-error');
    const btnVerifyBrand = document.getElementById('btn-verify-brand');
    const brandLoading = document.getElementById('brand-loading');
    const brandEmptyResult = document.getElementById('brand-empty-result');
    const brandResultContainer = document.getElementById('brand-result-container');

    let selectedBrandId = '';
    let uploadedBrandImage = null;

    function renderBrandCandidates(candidates, activeId) {
      brandCandidatesList.innerHTML = '';
      if (!candidates || candidates.length === 0) {
        brandCandidatesCard.hidden = true;
        return;
      }

      brandCandidatesCard.hidden = false;
      brandCandidateCount.textContent = `${candidates.length} match${candidates.length > 1 ? 'es' : ''}`;

      candidates.slice(0, 8).forEach((cand) => {
        const row = createEl('div', `candidate-item${cand.entityId === activeId ? ' is-selected' : ''}`);
        const info = createEl('div', 'history-main');
        info.appendChild(createEl('div', 'history-title', cand.registeredName));
        const meta = createEl('div', 'history-meta');
        meta.appendChild(createEl('span', '', cand.provider));
        if (cand.officialWebsite) meta.appendChild(createEl('span', '', cand.officialWebsite));
        if (cand.registrationNumber) meta.appendChild(createEl('span', '', `ID: ${cand.registrationNumber}`));
        info.appendChild(meta);

        const btn = createEl(
          'button',
          `btn btn-sm ${cand.entityId === activeId ? 'btn-primary' : 'btn-secondary'}`,
          cand.entityId === activeId ? 'Selected' : 'Select'
        );
        btn.type = 'button';
        btn.addEventListener('click', () => {
          selectedBrandId = cand.entityId;
          renderBrandCandidates(candidates, selectedBrandId);
          runBrandVerification();
        });

        row.appendChild(info);
        row.appendChild(btn);
        brandCandidatesList.appendChild(row);
      });
    }

    function clearBrandImage() {
      uploadedBrandImage = null;
      brandImageInput.value = '';
      brandImagePreviewWrap.hidden = true;
      brandImageThumb.src = '';
    }

    brandImageInput.addEventListener('change', () => {
      showAlert(brandFormError, '');
      const file = brandImageInput.files && brandImageInput.files[0];
      if (!file) return;

      const allowedTypes = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'];
      if (!allowedTypes.includes(file.type)) {
        showAlert(brandFormError, 'Unsupported image type. Please upload PNG, JPEG, WebP, or GIF.');
        clearBrandImage();
        return;
      }
      if (file.size > 3 * 1024 * 1024) {
        showAlert(brandFormError, 'Product image must be 3 MB or smaller.');
        clearBrandImage();
        return;
      }

      const reader = new FileReader();
      reader.onload = () => {
        uploadedBrandImage = {
          name: file.name,
          dataUrl: String(reader.result || '')
        };
        brandImageThumb.src = uploadedBrandImage.dataUrl;
        brandImageName.textContent = file.name;
        brandImageSize.textContent = `${Math.round(file.size / 1024)} KB`;
        brandImagePreviewWrap.hidden = false;
      };
      reader.onerror = () => {
        showAlert(brandFormError, 'Failed to read the selected image file.');
        clearBrandImage();
      };
      reader.readAsDataURL(file);
    });

    btnClearBrandImage.addEventListener('click', clearBrandImage);

    function renderBrandVerificationReport(report) {
      brandResultContainer.innerHTML = '';
      if (!report) return;

      const wrap = createEl('div', 'report-sections-grid');
      const outcome = report.overallOutcome || { code: 'YELLOW', label: 'Incomplete Evidence', tone: 'risk-medium', summary: '' };

      // 1. Overall Outcome + 5 Separate Status Tiles
      const summaryCard = createEl('div', 'glass-panel');
      const banner = createEl('div', `result-banner ${outcome.tone}`);
      const left = createEl('div');
      left.appendChild(createEl('span', `outcome-pill ${outcome.code}`, `${outcome.code} · ${outcome.label}`));
      const timeLine = createEl(
        'div',
        'field-hint',
        `Last checked: ${formatDate(report.lastCheckedAt)}${report.cached ? ' (cached)' : ''}`
      );
      timeLine.style.marginTop = '8px';
      left.appendChild(timeLine);
      banner.appendChild(left);
      summaryCard.appendChild(banner);
      summaryCard.appendChild(createEl('p', '', outcome.summary));

      const s = report.statuses || {};
      const statusEntries = [
        { title: 'Brand Identity', obj: s.brandIdentity },
        { title: 'Trademark', obj: s.trademark },
        { title: 'Product Auth', obj: s.productAuthenticity },
        { title: 'Seller Auth', obj: s.sellerAuthenticity },
        { title: 'QR / Serial', obj: s.qrSerialVerification }
      ];

      const tiles = createEl('div', 'status-tiles-grid');
      statusEntries.forEach(({ title, obj }) => {
        const code = (obj && obj.code) || 'YELLOW';
        const tile = createEl('div', `status-tile tone-${code.toLowerCase()}`);
        tile.appendChild(createEl('div', 'meta-label', title));
        tile.appendChild(createEl('span', `outcome-pill ${code}`, code)).style.padding = '3px 9px';
        tile.appendChild(createEl('div', 'field-hint', (obj && obj.label) || 'Unable to independently verify'));
        tiles.appendChild(tile);
      });
      summaryCard.appendChild(tiles);
      wrap.appendChild(summaryCard);

      // 2. Brand & Trademark Details Card
      const bi = s.brandIdentity || {};
      const tm = s.trademark || {};
      const brandCard = createEl('section', 'report-section-card surface-lavender');
      brandCard.appendChild(createEl('span', 'pill-tag is-cream', 'Brand & Trademark Details'));
      brandCard.appendChild(createEl('h3', '', bi.label || 'Brand check completed')).style.marginTop = '10px';

      const grid1 = createEl('div', 'meta-grid');
      const selB = bi.selectedBrand;
      addMetaCell(grid1, 'Matched Entity', selB ? selB.registeredName : 'Not independently found');
      addMetaCell(grid1, 'Official Website', bi.officialWebsite || 'Not confirmed', bi.officialWebsite || null);
      addMetaCell(grid1, 'Trademark Status', tm.statusLabel || 'Unable to independently verify');
      addMetaCell(grid1, 'Trademark Reason', tm.reason || 'Official registry check required');
      brandCard.appendChild(grid1);
      wrap.appendChild(brandCard);

      // 3. Product, Seller & QR/Serial Details Card
      const pa = s.productAuthenticity || {};
      const sa = s.sellerAuthenticity || {};
      const qa = s.qrSerialVerification || {};
      const detailsCard = createEl('section', 'report-section-card surface-cream');
      detailsCard.appendChild(createEl('span', 'pill-tag is-pink', 'Product, Seller & Identifier Check'));
      detailsCard.appendChild(createEl('h3', '', 'Verification Breakdown')).style.marginTop = '10px';

      const grid2 = createEl('div', 'meta-grid');
      addMetaCell(grid2, 'Product Authenticity', pa.label || 'Unable to independently verify');
      addMetaCell(grid2, 'GS1 Barcode Format', pa.barcodeDetails ? `${pa.barcodeDetails.format} (${pa.barcodeDetails.validCheckDigit ? 'Check digit valid' : 'Invalid check digit'})` : 'Not provided');
      addMetaCell(grid2, 'Seller Status', sa.label || 'Not provided');
      addMetaCell(
        grid2,
        'Seller Domain Age (RDAP)',
        sa.domainAge && sa.domainAge.available
          ? `${sa.domainAge.ageDays} days (${sa.domainAge.registrationDate.slice(0, 10)})`
          : (sa.domainAge && sa.domainAge.reason ? sa.domainAge.reason : 'Not checked')
      );
      addMetaCell(grid2, 'QR / Serial Check', qa.label || 'Not provided');
      addMetaCell(
        grid2,
        'Product Image Check',
        pa.imageInspection && pa.imageInspection.provided
          ? `${pa.imageInspection.format} (${pa.imageInspection.width || '?'}×${pa.imageInspection.height || '?'})`
          : 'No image uploaded'
      );
      detailsCard.appendChild(grid2);
      wrap.appendChild(detailsCard);

      // 4. Evidence, Findings, Source Links, Limitations & Next Action
      const evCard = createEl('section', 'report-section-card surface-peach');
      evCard.appendChild(createEl('span', 'pill-tag is-cream', 'Evidence, Sources & Next Steps'));
      evCard.appendChild(createEl('h3', '', `Findings (${(report.findings || []).length})`)).style.marginTop = '10px';

      const fList = createEl('div', 'indicator-list');
      if (!report.findings || report.findings.length === 0) {
        const okItem = createEl('div', 'indicator-item severity-positive');
        okItem.appendChild(createEl('div', 'indicator-title', 'No high-risk counterfeit or impersonation signals flagged'));
        okItem.appendChild(createEl('p', 'indicator-body', 'Continue checking limitations and official seller authorization below.'));
        fList.appendChild(okItem);
      } else {
        report.findings.forEach((f) => {
          const item = createEl('div', `indicator-item severity-${f.severity || 'medium'}`);
          const head = createEl('div', 'indicator-head');
          head.appendChild(createEl('span', 'indicator-title', f.title));
          head.appendChild(createEl('span', 'indicator-tag', (f.severity || 'medium').toUpperCase()));
          item.appendChild(head);
          item.appendChild(createEl('p', 'indicator-body', f.explanation));
          fList.appendChild(item);
        });
      }
      evCard.appendChild(fList);

      if (report.evidence && report.evidence.length > 0) {
        const box = createEl('div', 'evidence-box');
        box.appendChild(createEl('h4', '', 'Collected Evidence'));
        const ul = createEl('ul');
        report.evidence.forEach((e) => ul.appendChild(createEl('li', '', e)));
        box.appendChild(ul);
        evCard.appendChild(box);
      }

      if (report.sourceLinks && report.sourceLinks.length > 0) {
        const box = createEl('div', 'evidence-box');
        box.style.marginTop = '10px';
        box.appendChild(createEl('h4', '', 'Verification Sources & Official Portals'));
        const ul = createEl('ul');
        report.sourceLinks.forEach((src) => {
          const li = createEl('li');
          li.appendChild(createSafeLink(src.url, `${src.label} (${src.url})`));
          ul.appendChild(li);
        });
        box.appendChild(ul);
        evCard.appendChild(box);
      }

      if (report.limitations && report.limitations.length > 0) {
        const box = createEl('div', 'evidence-box');
        box.style.marginTop = '10px';
        box.appendChild(createEl('h4', '', 'Limitations of Automated Verification'));
        const ul = createEl('ul');
        report.limitations.forEach((lim) => ul.appendChild(createEl('li', '', lim)));
        box.appendChild(ul);
        evCard.appendChild(box);
      }

      if (report.recommendedNextAction && report.recommendedNextAction.length > 0) {
        const box = createEl('div', 'evidence-box');
        box.style.marginTop = '10px';
        box.appendChild(createEl('h4', '', 'Recommended Next Actions'));
        const ul = createEl('ul');
        report.recommendedNextAction.forEach((act) => ul.appendChild(createEl('li', '', act)));
        box.appendChild(ul);
        evCard.appendChild(box);
      }

      wrap.appendChild(evCard);
      brandResultContainer.appendChild(wrap);
    }

    function brandReportToHistory(report, payload) {
      const outcome = report.overallOutcome || { code: 'YELLOW', label: 'Incomplete Evidence', tone: 'risk-medium' };
      const riskLevel = outcome.code === 'GREEN' ? 'low' : outcome.code === 'RED' ? 'high' : 'medium';
      const score = outcome.code === 'GREEN' ? 12 : outcome.code === 'RED' ? 78 : 44;

      return {
        moduleType: 'brand',
        summaryTarget: `${payload.brandName || 'Brand Check'}${payload.productName ? ` · ${payload.productName}` : ''}`,
        riskScore: score,
        riskCategory: `${outcome.code} · ${outcome.label}`,
        riskLevel,
        riskTone: outcome.tone,
        explanation: outcome.summary,
        detectedIssues: report.findings || [],
        positiveSignals: (report.evidence || []).map((e) => ({ title: e, explanation: '' })),
        recommendedNextSteps: report.recommendedNextAction || [],
        analyzedAt: report.lastCheckedAt
      };
    }

    btnSearchBrand.addEventListener('click', async () => {
      showAlert(brandFormError, '');
      const query = brandNameInput.value.trim();
      if (!query) {
        showAlert(brandFormError, 'Enter a brand name first to search matching brand entities.');
        return;
      }

      btnSearchBrand.disabled = true;
      btnSearchBrand.textContent = 'Searching...';
      try {
        const resp = await fetch(`/api/brand/search?q=${encodeURIComponent(query)}`);
        const data = await resp.json();
        if (!resp.ok) {
          showAlert(brandFormError, data.error || 'Brand search failed.');
          return;
        }
        if (!data.candidates || data.candidates.length === 0) {
          brandCandidatesCard.hidden = true;
          showAlert(
            brandFormError,
            data.anyProviderReachable
              ? `No matching brand record found for "${query}" in available public sources.`
              : 'Brand lookup providers are currently unavailable.'
          );
          return;
        }
        selectedBrandId = data.candidates[0].entityId;
        renderBrandCandidates(data.candidates, selectedBrandId);
      } catch (err) {
        showAlert(brandFormError, 'Unable to reach VeriSafe backend for brand lookup.');
      } finally {
        btnSearchBrand.disabled = false;
        btnSearchBrand.textContent = 'Find Brand';
      }
    });

    async function runBrandVerification() {
      showAlert(brandFormError, '');
      const payload = {
        brandName: brandNameInput.value,
        selectedBrandId,
        productName: brandProductName.value,
        productCategory: brandProductCategory.value,
        barcodeOrQr: brandBarcodeQr.value,
        serialNumber: brandSerial.value,
        sellerUrl: brandSellerUrl.value,
        productImage: uploadedBrandImage
      };

      const hasAny = [payload.brandName, payload.barcodeOrQr, payload.sellerUrl]
        .some((v) => v && v.trim().length > 0);
      if (!hasAny) {
        showAlert(brandFormError, 'Enter at least a brand name, barcode/QR code, or seller website to verify.');
        return;
      }

      brandEmptyResult.hidden = true;
      brandLoading.hidden = false;
      btnVerifyBrand.disabled = true;

      try {
        const resp = await fetch('/api/verify/brand', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const data = await resp.json();
        if (!resp.ok) {
          showAlert(brandFormError, data.error || 'Brand verification request failed.');
          return;
        }

        if (data.statuses && data.statuses.brandIdentity && data.statuses.brandIdentity.candidateBrands) {
          const active = data.statuses.brandIdentity.selectedBrand
            ? data.statuses.brandIdentity.selectedBrand.entityId
            : selectedBrandId;
          renderBrandCandidates(data.statuses.brandIdentity.candidateBrands, active);
        }

        renderBrandVerificationReport(data);
        root.VeriSafeHistory.addHistoryRecord(brandReportToHistory(data, payload));
        refreshHomeDashboard();
      } catch (err) {
        showAlert(brandFormError, 'Unable to reach VeriSafe backend verification service. Ensure the server is running.');
      } finally {
        brandLoading.hidden = true;
        btnVerifyBrand.disabled = false;
      }
    }

    brandNameInput.addEventListener('input', () => {
      selectedBrandId = '';
    });

    brandForm.addEventListener('submit', (e) => {
      e.preventDefault();
      runBrandVerification();
    });

    document.getElementById('btn-reset-brand').addEventListener('click', () => {
      brandForm.reset();
      selectedBrandId = '';
      clearBrandImage();
      brandCandidatesCard.hidden = true;
      brandCandidatesList.innerHTML = '';
      showAlert(brandFormError, '');
      brandLoading.hidden = true;
      brandResultContainer.innerHTML = '';
      brandEmptyResult.hidden = false;
    });

    // ------------------------------------------------------------------------
    // TRUSTED QR REFERENCES PAGE
    // ------------------------------------------------------------------------
    const refForm = document.getElementById('trusted-ref-form');
    const refEditId = document.getElementById('ref-edit-id');
    const refLabel = document.getElementById('ref-label');
    const refDestination = document.getElementById('ref-destination');
    const refNotes = document.getElementById('ref-notes');
    const refFormTitle = document.getElementById('ref-form-title');
    const btnCancelRefEdit = document.getElementById('btn-cancel-ref-edit');
    const refFormError = document.getElementById('ref-form-error');
    const refSearch = document.getElementById('ref-search');
    const refFilterType = document.getElementById('ref-filter-type');
    const trustedRefList = document.getElementById('trusted-ref-list');

    function resetRefForm() {
      refEditId.value = '';
      refForm.reset();
      refFormTitle.textContent = 'Add Trusted QR Reference';
      document.getElementById('btn-save-ref').textContent = 'Save Reference';
      btnCancelRefEdit.hidden = true;
      showAlert(refFormError, '');
    }

    function isWebUrlReference(destination) {
      return /^https?:\/\//i.test(String(destination || '').trim());
    }

    function renderTrustedRefsList() {
      const refs = root.VeriSafeTrustedRefs.loadReferences();
      const query = refSearch ? refSearch.value.trim().toLowerCase() : '';
      const typeFilter = refFilterType ? refFilterType.value : 'all';

      const filtered = refs.filter((ref) => {
        const isUrl = isWebUrlReference(ref.destination);
        if (typeFilter === 'url' && !isUrl) return false;
        if (typeFilter === 'other' && isUrl) return false;
        if (query) {
          const hay = [ref.label, ref.destination, ref.notes].join(' ').toLowerCase();
          if (!hay.includes(query)) return false;
        }
        return true;
      });

      trustedRefList.innerHTML = '';

      if (filtered.length === 0) {
        const empty = createMascotEmptyState(
          '/assets/mascots/privacy-protector.svg',
          refs.length === 0 ? 'Your Trusted QR Vault is empty' : 'No matching references',
          refs.length === 0
            ? 'Save verified campus, Wi-Fi, or club QR destinations on the left so VeriSafe can warn you if a scanned QR ever changes.'
            : 'Try clearing your search or filter to view all saved QR cards.'
        );
        empty.style.gridColumn = '1 / -1';
        trustedRefList.appendChild(empty);
        return;
      }

      for (const ref of filtered) {
        const card = createEl('article', 'trusted-qr-card');
        const top = createEl('div');

        const badgeRow = createEl('div', '');
        badgeRow.style.marginBottom = '8px';
        badgeRow.appendChild(
          createEl(
            'span',
            isWebUrlReference(ref.destination) ? 'pill-tag is-lavender' : 'pill-tag is-yellow',
            isWebUrlReference(ref.destination) ? 'Web URL' : 'Text / UPI'
          )
        );
        top.appendChild(badgeRow);
        top.appendChild(createEl('div', 'history-title', ref.label));

        const dest = createEl('div', 'field-hint', ref.destination);
        dest.style.wordBreak = 'break-all';
        dest.style.marginTop = '4px';
        top.appendChild(dest);

        const meta = createEl('div', 'history-meta');
        meta.style.marginTop = '8px';
        if (ref.notes) meta.appendChild(createEl('span', '', ref.notes));
        meta.appendChild(createEl('span', '', `Updated ${formatDate(ref.updatedAt)}`));
        top.appendChild(meta);

        const actions = createEl('div', 'history-actions');
        actions.style.flexWrap = 'wrap';

        const btnUse = createEl('button', 'btn btn-sm btn-primary', 'Compare');
        btnUse.type = 'button';
        btnUse.addEventListener('click', () => {
          refreshTrustedDropdown();
          qrTrustedSelect.value = ref.id;
          nav.navigateTo('qr');
        });

        const btnEdit = createEl('button', 'btn btn-sm btn-secondary', 'Edit');
        btnEdit.type = 'button';
        btnEdit.addEventListener('click', () => {
          refEditId.value = ref.id;
          refLabel.value = ref.label;
          refDestination.value = ref.destination;
          refNotes.value = ref.notes || '';
          refFormTitle.textContent = 'Update Trusted QR Reference';
          document.getElementById('btn-save-ref').textContent = 'Update Reference';
          btnCancelRefEdit.hidden = false;
          refLabel.focus();
        });

        const btnDel = createEl('button', 'btn btn-sm btn-danger-outline', 'Remove');
        btnDel.type = 'button';
        btnDel.addEventListener('click', () => {
          root.VeriSafeTrustedRefs.deleteReference(ref.id);
          renderTrustedRefsList();
          refreshTrustedDropdown();
          refreshHomeDashboard();
        });

        actions.appendChild(btnUse);
        actions.appendChild(btnEdit);
        actions.appendChild(btnDel);

        card.appendChild(top);
        card.appendChild(actions);
        trustedRefList.appendChild(card);
      }
    }

    if (refSearch) refSearch.addEventListener('input', renderTrustedRefsList);
    if (refFilterType) refFilterType.addEventListener('change', renderTrustedRefsList);

    refForm.addEventListener('submit', (e) => {
      e.preventDefault();
      showAlert(refFormError, '');
      const payload = {
        label: refLabel.value,
        destination: refDestination.value,
        notes: refNotes.value
      };

      const res = refEditId.value
        ? root.VeriSafeTrustedRefs.updateReference(refEditId.value, payload)
        : root.VeriSafeTrustedRefs.addReference(payload);

      if (res.error) {
        showAlert(refFormError, res.error);
        return;
      }

      resetRefForm();
      renderTrustedRefsList();
      refreshTrustedDropdown();
      refreshHomeDashboard();
    });

    btnCancelRefEdit.addEventListener('click', resetRefForm);

    // ------------------------------------------------------------------------
    // UNIFIED HISTORY & MODAL VIEWER
    // ------------------------------------------------------------------------
    const historySearch = document.getElementById('history-search');
    const historyFilterType = document.getElementById('history-filter-type');
    const historyFilterRisk = document.getElementById('history-filter-risk');
    const historyList = document.getElementById('history-list');
    const historyModal = document.getElementById('history-modal');
    const modalSubtitle = document.getElementById('modal-subtitle');
    const modalBody = document.getElementById('modal-body');

    function openRecordModal(record) {
      modalSubtitle.textContent = `${record.moduleType === 'qr' ? 'QR Code Safety Check' : 'Internship Scam Check'} · ${formatDate(record.analyzedAt)}`;
      renderAssessmentResult(modalBody, record);
      historyModal.classList.add('is-open');
    }

    function closeRecordModal() {
      historyModal.classList.remove('is-open');
      modalBody.innerHTML = '';
    }

    document.getElementById('btn-close-modal').addEventListener('click', closeRecordModal);
    historyModal.addEventListener('click', (e) => {
      if (e.target === historyModal) closeRecordModal();
    });

    function renderHistoryList() {
      const items = root.VeriSafeHistory.loadHistory();
      const query = historySearch.value.trim().toLowerCase();
      const typeFilter = historyFilterType.value;
      const riskFilter = historyFilterRisk.value;

      const filtered = items.filter((item) => {
        if (typeFilter !== 'all' && item.moduleType !== typeFilter) return false;
        if (riskFilter !== 'all' && item.riskLevel !== riskFilter) return false;
        if (query) {
          const hay = [
            item.summaryTarget,
            item.riskCategory,
            ...(item.detectedIssues || []).map((i) => i.title)
          ]
            .join(' ')
            .toLowerCase();
          if (!hay.includes(query)) return false;
        }
        return true;
      });

      historyList.innerHTML = '';

      if (filtered.length === 0) {
        historyList.appendChild(
          createMascotEmptyState(
            '/assets/mascots/deepfake-detective.svg',
            items.length === 0 ? 'No activity recorded yet' : 'No matching checks found',
            items.length === 0
              ? 'Run a QR Code Safety Check or Internship Scam audit and your assessments will appear here.'
              : 'Try adjusting your search query or filters.'
          )
        );
        return;
      }

      for (const item of filtered) {
        const row = createEl('div', 'history-item');
        const main = createEl('div', 'history-main');
        main.appendChild(createEl('div', 'history-title', item.summaryTarget || 'Untitled check'));

        const meta = createEl('div', 'history-meta');
        meta.appendChild(
          createEl(
            'span',
            '',
            item.moduleType === 'qr' ? 'QR Check' : item.moduleType === 'brand' ? 'Brand Check' : 'Internship Check'
          )
        );
        meta.appendChild(createEl('span', '', formatDate(item.analyzedAt)));
        meta.appendChild(createEl('span', '', `${(item.detectedIssues || []).length} warning(s)`));
        main.appendChild(meta);

        const actions = createEl('div', 'history-actions');
        actions.appendChild(createEl('span', `risk-badge ${item.riskTone}`, `${formatRiskLabel(item)} (${item.riskScore})`));

        const viewBtn = createEl('button', 'btn btn-sm btn-secondary', 'View');
        viewBtn.type = 'button';
        viewBtn.addEventListener('click', () => openRecordModal(item));
        actions.appendChild(viewBtn);

        row.appendChild(main);
        row.appendChild(actions);
        historyList.appendChild(row);
      }
    }

    historySearch.addEventListener('input', renderHistoryList);
    historyFilterType.addEventListener('change', renderHistoryList);
    historyFilterRisk.addEventListener('change', renderHistoryList);

    document.getElementById('btn-clear-history').addEventListener('click', () => {
      if (root.VeriSafeHistory.loadHistory().length === 0) return;
      if (window.confirm('Clear all saved scan and internship check history from this browser?')) {
        root.VeriSafeHistory.clearHistory();
        renderHistoryList();
        refreshHomeDashboard();
      }
    });

    // ------------------------------------------------------------------------
    // SAFETY GUIDE "LEARN MORE" CARDS
    // ------------------------------------------------------------------------
    document.querySelectorAll('.btn-learn-more').forEach((btn) => {
      btn.addEventListener('click', () => {
        const card = btn.closest('.course-card');
        if (!card) return;
        const box = card.querySelector('.learn-more-box');
        if (!box) return;
        const willShow = box.hidden;
        box.hidden = !willShow;
        btn.textContent = willShow ? 'Show less' : 'Learn more';
      });
    });

    // Initial hydration
    refreshHomeDashboard();
    refreshTrustedDropdown();
    renderTrustedRefsList();
    renderHistoryList();
    loadCameras();
  });
}(typeof globalThis !== 'undefined' ? globalThis : this));
