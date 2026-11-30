/**
 * Landing Page Logic (index.html)
 */
import { initNav, demoLogin } from './auth.js';

document.addEventListener('DOMContentLoaded', () => {
  initNav();

  // Attach demo login buttons
  const demoButtons = document.querySelectorAll('[data-demo-role]');
  demoButtons.forEach(btn => {
    btn.addEventListener('click', (e) => {
      const role = e.currentTarget.getAttribute('data-demo-role');
      if (role) {
        demoLogin(role);
      }
    });
  });
});
