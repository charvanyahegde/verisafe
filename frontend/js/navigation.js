/**
 * VeriSafe Navigation Controller
 * Handles SPA view switching, mobile menu state, and active link highlighting.
 */
(function (root) {
  'use strict';

  const VALID_PAGES = new Set(['home', 'qr', 'internship', 'brand', 'references', 'history', 'education']);

  function createNavigation(onPageChange) {
    let currentPage = 'home';
    const navToggle = document.getElementById('nav-toggle');
    const mainNav = document.getElementById('main-nav');

    function closeMobileMenu() {
      if (mainNav) mainNav.classList.remove('is-open');
      if (navToggle) navToggle.setAttribute('aria-expanded', 'false');
    }

    function navigateTo(pageName) {
      const target = VALID_PAGES.has(pageName) ? pageName : 'home';
      currentPage = target;

      document.querySelectorAll('.page-view').forEach((section) => {
        section.classList.toggle('is-active', section.id === `page-${target}`);
      });

      document.querySelectorAll('.nav-link').forEach((btn) => {
        btn.classList.toggle('is-active', btn.getAttribute('data-nav') === target);
      });

      closeMobileMenu();
      window.scrollTo({ top: 0, behavior: 'smooth' });

      if (typeof onPageChange === 'function') {
        onPageChange(target);
      }
    }

    function init() {
      document.querySelectorAll('[data-nav]').forEach((el) => {
        el.addEventListener('click', () => {
          navigateTo(el.getAttribute('data-nav'));
        });
      });

      if (navToggle && mainNav) {
        navToggle.addEventListener('click', () => {
          const isOpen = mainNav.classList.toggle('is-open');
          navToggle.setAttribute('aria-expanded', String(isOpen));
        });
      }

      const initialHash = window.location.hash.replace('#', '');
      if (VALID_PAGES.has(initialHash)) {
        navigateTo(initialHash);
      }
    }

    return {
      init,
      navigateTo,
      getCurrentPage: () => currentPage
    };
  }

  root.VeriSafeNavigation = { createNavigation };
}(typeof globalThis !== 'undefined' ? globalThis : this));
