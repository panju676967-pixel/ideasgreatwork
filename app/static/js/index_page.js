/**
 * Landing Page Logic (index.html)
 */
import { api } from './api.js';
import { initNav, demoLogin } from './auth.js';
import { renderDonutChart, renderHorizontalBreakdown } from './charts.js';

document.addEventListener('DOMContentLoaded', () => {
  initNav();
  renderOverviewCharts();

  // Attach demo login buttons
  const demoButtons = document.querySelectorAll('[data-demo-role]');
  demoButtons.forEach(btn => {
    btn.addEventListener('click', (e) => {
      const btnEl = e.currentTarget;
      const role = btnEl.getAttribute('data-demo-role');
      if (role) {
        btnEl.disabled = true;
        demoLogin(role);
      }
    });
  });
});

async function renderOverviewCharts() {
  const signalsEl = document.getElementById('index-signals-chart');
  const registryEl = document.getElementById('index-registry-chart');

  if (signalsEl) {
    renderHorizontalBreakdown(signalsEl, [
      { label: 'Corporate Domain & Email Spoof Check', value: 25, max: 30, color: '#1f36b0', suffix: 'pts' },
      { label: 'Advance-Fee / Payment Demand NLP', value: 25, max: 30, color: '#be123c', suffix: 'pts' },
      { label: '64-Bit SimHash Template Forensics', value: 20, max: 30, color: '#4c38c2', suffix: 'pts' },
      { label: 'Compensation Band Anomaly Check', value: 15, max: 30, color: '#b45309', suffix: 'pts' },
      { label: 'SHA-256 Duplicate & Registry Match', value: 15, max: 30, color: '#14532d', suffix: 'pts' },
    ]);
  }

  if (registryEl) {
    try {
      const res = await api.get('/api/blacklist?page=1&page_size=50');
      const items = res.items || [];
      const counts = { organization: 0, domain: 0, email: 0, recruiter: 0, phone: 0 };
      items.forEach(item => {
        const t = (item.entity_type || 'organization').toLowerCase();
        counts[t] = (counts[t] || 0) + 1;
      });

      renderDonutChart(registryEl, {
        centerValue: res.total ?? items.length,
        centerLabel: 'Entries',
        segments: [
          { label: 'Organizations', value: counts.organization, color: '#1f36b0' },
          { label: 'Domains', value: counts.domain, color: '#be123c' },
          { label: 'Emails', value: counts.email, color: '#b45309' },
          { label: 'Recruiters / Phone', value: counts.recruiter + counts.phone, color: '#4c38c2' },
        ],
      });
    } catch {
      renderDonutChart(registryEl, {
        centerValue: '100%',
        centerLabel: 'Verified',
        segments: [
          { label: 'Documentary Evidence', value: 1, color: '#14532d' },
        ],
      });
    }
  }
}
