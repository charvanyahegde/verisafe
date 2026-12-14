/**
 * VeriSafe Trusted QR References Manager
 * Stores user-verified QR destinations in localStorage for future comparison.
 */
(function (root) {
  'use strict';

  const REFS_KEY = 'verisafe_trusted_refs_v1';
  let memoryFallback = [];
  let storageAvailable = true;

  function detectStorage() {
    try {
      const k = '__verisafe_ref_test__';
      root.localStorage.setItem(k, '1');
      root.localStorage.removeItem(k);
      storageAvailable = true;
    } catch (err) {
      storageAvailable = false;
    }
    return storageAvailable;
  }

  function loadReferences() {
    if (!detectStorage()) return memoryFallback.slice();
    try {
      const raw = root.localStorage.getItem(REFS_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch (err) {
      storageAvailable = false;
      return memoryFallback.slice();
    }
  }

  function saveReferences(list) {
    memoryFallback = list.slice();
    if (!storageAvailable) return false;
    try {
      root.localStorage.setItem(REFS_KEY, JSON.stringify(list));
      return true;
    } catch (err) {
      storageAvailable = false;
      return false;
    }
  }

  function addReference({ label, destination, notes }) {
    const cleanLabel = String(label || '').trim();
    const cleanDest = String(destination || '').trim();
    const cleanNotes = String(notes || '').trim();

    if (!cleanLabel || !cleanDest) {
      return { error: 'Both a reference name and a verified destination are required.' };
    }

    const list = loadReferences();
    const item = {
      id: 'ref_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6),
      label: cleanLabel,
      destination: cleanDest,
      notes: cleanNotes,
      updatedAt: new Date().toISOString()
    };
    list.unshift(item);
    saveReferences(list);
    return { item };
  }

  function updateReference(id, { label, destination, notes }) {
    const cleanLabel = String(label || '').trim();
    const cleanDest = String(destination || '').trim();
    const cleanNotes = String(notes || '').trim();

    if (!cleanLabel || !cleanDest) {
      return { error: 'Both a reference name and a verified destination are required.' };
    }

    const list = loadReferences();
    const idx = list.findIndex((r) => r.id === id);
    if (idx === -1) return { error: 'Trusted reference not found.' };

    list[idx] = Object.assign({}, list[idx], {
      label: cleanLabel,
      destination: cleanDest,
      notes: cleanNotes,
      updatedAt: new Date().toISOString()
    });
    saveReferences(list);
    return { item: list[idx] };
  }

  function deleteReference(id) {
    const list = loadReferences().filter((r) => r.id !== id);
    saveReferences(list);
    return list;
  }

  function getReferenceById(id) {
    if (!id) return null;
    return loadReferences().find((r) => r.id === id) || null;
  }

  root.VeriSafeTrustedRefs = {
    loadReferences,
    addReference,
    updateReference,
    deleteReference,
    getReferenceById
  };
}(typeof globalThis !== 'undefined' ? globalThis : this));
