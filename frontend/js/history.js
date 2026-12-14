/**
 * VeriSafe Local Storage & Scan/Check History Manager
 * Stores non-sensitive check summaries locally with graceful fallback when storage is disabled.
 */
(function (root) {
  'use strict';

  const HISTORY_KEY = 'verisafe_history_v1';
  const MAX_ITEMS = 100;
  let memoryFallback = [];
  let storageAvailable = true;

  function detectStorage() {
    try {
      const testKey = '__verisafe_test__';
      root.localStorage.setItem(testKey, '1');
      root.localStorage.removeItem(testKey);
      storageAvailable = true;
    } catch (err) {
      storageAvailable = false;
    }
    return storageAvailable;
  }

  function loadHistory() {
    if (!detectStorage()) {
      return memoryFallback.slice();
    }
    try {
      const raw = root.localStorage.getItem(HISTORY_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch (err) {
      storageAvailable = false;
      return memoryFallback.slice();
    }
  }

  function saveHistory(items) {
    const trimmed = items.slice(0, MAX_ITEMS);
    memoryFallback = trimmed;
    if (!storageAvailable) return false;
    try {
      root.localStorage.setItem(HISTORY_KEY, JSON.stringify(trimmed));
      return true;
    } catch (err) {
      storageAvailable = false;
      return false;
    }
  }

  function addHistoryRecord(assessment) {
    if (!assessment || assessment.error) return null;

    // Avoid saving unnecessary raw personal details; save concise sanitized summary
    const record = {
      id: 'chk_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
      moduleType: assessment.moduleType,
      summaryTarget: (assessment.summaryTarget || '').slice(0, 140),
      riskScore: assessment.riskScore,
      riskCategory: assessment.riskCategory,
      riskLevel: assessment.riskLevel,
      riskTone: assessment.riskTone,
      explanation: assessment.explanation,
      detectedIssues: (assessment.detectedIssues || []).map((i) => ({
        id: i.id,
        title: i.title,
        severity: i.severity,
        explanation: i.explanation
      })),
      positiveSignals: assessment.positiveSignals || [],
      recommendedNextSteps: assessment.recommendedNextSteps || [],
      evidence: assessment.evidence || {},
      analyzedAt: assessment.analyzedAt || new Date().toISOString()
    };

    const current = loadHistory();
    current.unshift(record);
    saveHistory(current);
    return record;
  }

  function clearHistory() {
    memoryFallback = [];
    if (storageAvailable) {
      try {
        root.localStorage.removeItem(HISTORY_KEY);
      } catch (err) {
        storageAvailable = false;
      }
    }
  }

  function getStats() {
    const items = loadHistory();
    return {
      total: items.length,
      suspicious: items.filter((item) => item.riskLevel === 'medium' || item.riskLevel === 'high').length,
      recent: items.slice(0, 4)
    };
  }

  root.VeriSafeHistory = {
    isStorageAvailable: detectStorage,
    loadHistory,
    addHistoryRecord,
    clearHistory,
    getStats
  };
}(typeof globalThis !== 'undefined' ? globalThis : this));
