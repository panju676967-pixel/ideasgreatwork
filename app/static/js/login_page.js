/**
 * Login Page Logic (login.html)
 */
import { api } from './api.js';
import { initNav, demoLogin } from './auth.js';
import { showErrorSummary, clearErrorSummary, announce, normalizeDisplayName } from './ui.js';

document.addEventListener('DOMContentLoaded', () => {
  initNav();

  const loginForm = document.getElementById('login-form');
  const errorContainer = document.getElementById('login-error-summary');
  const passwordInput = document.getElementById('password');
  const toggleBtn = document.getElementById('toggle-login-password');

  if (toggleBtn && passwordInput) {
    toggleBtn.addEventListener('click', () => {
      const showing = passwordInput.type === 'text';
      passwordInput.type = showing ? 'password' : 'text';
      toggleBtn.textContent = showing ? 'Show' : 'Hide';
      toggleBtn.setAttribute('aria-pressed', String(!showing));
      toggleBtn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
    });
  }

  // Check URL params for expired session notification
  const urlParams = new URLSearchParams(window.location.search);
  if (urlParams.get('expired') === '1') {
    showErrorSummary(errorContainer, ['Your session has expired or is invalid. Please sign in again.'], false);
    announce('Session expired. Please sign in again.');
  }

  // Demo buttons
  const demoButtons = document.querySelectorAll('[data-demo-role]');
  demoButtons.forEach(btn => {
    btn.addEventListener('click', (e) => {
      const role = e.currentTarget.getAttribute('data-demo-role');
      if (role) {
        demoLogin(role);
      }
    });
  });

  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearErrorSummary(errorContainer);

    const emailInput = document.getElementById('email');
    const email = emailInput.value.trim();
    const password = passwordInput.value;

    const clientErrors = [];
    if (!email) {
      clientErrors.push('Email address is required.');
      emailInput.setAttribute('aria-invalid', 'true');
    } else {
      emailInput.removeAttribute('aria-invalid');
    }

    if (!password) {
      clientErrors.push('Password is required.');
      passwordInput.setAttribute('aria-invalid', 'true');
    } else {
      passwordInput.removeAttribute('aria-invalid');
    }

    if (clientErrors.length > 0) {
      showErrorSummary(errorContainer, clientErrors);
      return;
    }

    const submitBtn = document.getElementById('login-submit-btn');
    submitBtn.disabled = true;
    submitBtn.textContent = 'Signing in...';
    announce('Signing in...');

    try {
      const user = await api.post('/api/auth/login', { email, password });
      const displayName = normalizeDisplayName(user.full_name, user.email);
      announce(`Signed in successfully as ${displayName}.`);

      if (user.role === 'candidate') {
        window.location.href = '/candidate.html';
      } else if (user.role === 'hr' || user.role === 'company_admin') {
        window.location.href = '/hr.html';
      } else if (user.role === 'admin') {
        window.location.href = '/admin.html';
      } else {
        window.location.href = '/index.html';
      }
    } catch (err) {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Sign In';
      showErrorSummary(errorContainer, [err.message]);
      announce(`Sign in error: ${err.message}`);
    }
  });
});
