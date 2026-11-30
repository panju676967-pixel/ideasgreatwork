/**
 * Registration Page Logic (register.html)
 */
import { api } from './api.js';
import { initNav } from './auth.js';
import { showErrorSummary, clearErrorSummary, announce } from './ui.js';

document.addEventListener('DOMContentLoaded', () => {
  initNav();

  const registerForm = document.getElementById('register-form');
  const errorContainer = document.getElementById('register-error-summary');
  const roleSelect = document.getElementById('role');
  const companyFields = document.getElementById('company-fields');
  const companyNameInput = document.getElementById('company_name');
  const companyDomainInput = document.getElementById('company_domain');
  const passwordInput = document.getElementById('password');
  const toggleBtn = document.getElementById('toggle-register-password');

  if (toggleBtn && passwordInput) {
    toggleBtn.addEventListener('click', () => {
      const showing = passwordInput.type === 'text';
      passwordInput.type = showing ? 'password' : 'text';
      toggleBtn.textContent = showing ? 'Show' : 'Hide';
      toggleBtn.setAttribute('aria-pressed', String(!showing));
      toggleBtn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
    });
  }

  function updateCompanyVisibility() {
    const role = roleSelect.value;
    if (role === 'hr' || role === 'company_admin') {
      companyFields.style.display = 'block';
      companyNameInput.setAttribute('required', '');
      companyDomainInput.setAttribute('required', '');
    } else {
      companyFields.style.display = 'none';
      companyNameInput.removeAttribute('required');
      companyDomainInput.removeAttribute('required');
    }
  }

  roleSelect.addEventListener('change', updateCompanyVisibility);
  updateCompanyVisibility();

  registerForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearErrorSummary(errorContainer);

    const emailInput = document.getElementById('email');
    const fullNameInput = document.getElementById('full_name');

    const role = roleSelect.value;
    const email = emailInput.value.trim();
    const fullName = fullNameInput.value.trim();
    const password = passwordInput.value;
    const companyName = companyNameInput.value.trim();
    const companyDomain = companyDomainInput.value.trim().toLowerCase();

    const clientErrors = [];

    if (!fullName) clientErrors.push('Full name is required.');
    if (!email) clientErrors.push('Email address is required.');

    if (!password || password.length < 10) {
      clientErrors.push('Password must be at least 10 characters long.');
    } else if (!/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) {
      clientErrors.push('Password must contain at least one letter and at least one digit.');
    }

    if (role === 'hr' || role === 'company_admin') {
      if (!companyName) clientErrors.push('Company name is required for HR/Enterprise registration.');
      if (!companyDomain) clientErrors.push('Company registered domain is required.');
      if (email && companyDomain) {
        const emailDomain = email.split('@')[1]?.toLowerCase();
        if (emailDomain !== companyDomain) {
          clientErrors.push(`Email domain (@${emailDomain}) must match registered company domain (@${companyDomain}).`);
        }
      }
    }

    if (clientErrors.length > 0) {
      showErrorSummary(errorContainer, clientErrors);
      announce('Registration errors detected. Please check form inputs.');
      return;
    }

    const submitBtn = document.getElementById('register-submit-btn');
    submitBtn.disabled = true;
    submitBtn.textContent = 'Creating account...';
    announce('Creating account...');

    const payload = {
      email,
      full_name: fullName,
      password,
      role,
      company_name: (role === 'hr' || role === 'company_admin') ? companyName : null,
      company_domain: (role === 'hr' || role === 'company_admin') ? companyDomain : null,
    };

    try {
      const user = await api.post('/api/auth/register', payload);
      announce(`Account created successfully for ${user.email}. Signing in...`);
      window.location.href = `/login.html?registered=1`;
    } catch (err) {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Create Account';
      showErrorSummary(errorContainer, [err.message]);
      announce(`Registration failed: ${err.message}`);
    }
  });
});
