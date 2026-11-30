/**
 * HR Verification Queue Logic (hr.html)
 */
import { api } from './api.js';
import { initNav, requireAuth } from './auth.js';
import {
  el,
  replaceChildrenAtomic,
  announce,
  showErrorSummary,
  clearErrorSummary,
  formatVerdictBadge,
  formatTrustScore,
  renderSignalsList,
  openDetailPanel,
  closeDetailPanel,
} from './ui.js';
import { renderDonutChart, renderHorizontalBreakdown } from './charts.js';

let currentUser = null;
let currentQueue = [];
let activeFilter = 'all';
let activeReviewOffer = null;

document.addEventListener('DOMContentLoaded', async () => {
  initNav();
  currentUser = await requireAuth(['hr', 'company_admin']);
  if (!currentUser) return;

  setupReviewPanel();
  setupFilters();
  loadHrQueue();
});

function setupFilters() {
  const searchInput = document.getElementById('hr-search');
  if (searchInput) searchInput.addEventListener('input', renderHrQueue);

  const tabs = document.querySelectorAll('[data-hr-filter]');
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      activeFilter = tab.getAttribute('data-hr-filter') || 'all';
      tabs.forEach(t => {
        const active = t === tab;
        t.classList.toggle('active', active);
        t.setAttribute('aria-pressed', String(active));
      });
      renderHrQueue();
    });
  });
}

function updateKpisAndCharts(queue) {
  const pendingEl = document.getElementById('hr-kpi-pending');
  const flaggedEl = document.getElementById('hr-kpi-flagged');
  const avgEl = document.getElementById('hr-kpi-avg');

  const total = queue.length;
  const flagged = queue.filter(i => {
    const v = (i.verdict || '').toLowerCase();
    return v.includes('fake') || v.includes('review') || (typeof i.trust_score === 'number' && i.trust_score < 60);
  }).length;
  const avg = total > 0
    ? Math.round(queue.reduce((acc, i) => acc + (typeof i.trust_score === 'number' ? i.trust_score : 0), 0) / total)
    : null;

  if (pendingEl) pendingEl.textContent = String(total);
  if (flaggedEl) flaggedEl.textContent = String(flagged);
  if (avgEl) avgEl.textContent = avg !== null ? `${avg} / 100` : '—';

  const riskChartEl = document.getElementById('hr-risk-chart');
  if (riskChartEl) {
    let genuine = 0;
    let review = 0;
    let fake = 0;
    queue.forEach(item => {
      const v = (item.verdict || '').toLowerCase();
      if (v.includes('genuine')) genuine += 1;
      else if (v.includes('fake') || v.includes('fraud')) fake += 1;
      else review += 1;
    });

    renderDonutChart(riskChartEl, {
      centerValue: total,
      centerLabel: 'Pending',
      segments: [
        { label: 'Likely Genuine', value: genuine, color: '#14532d' },
        { label: 'Needs Review', value: review, color: '#b45309' },
        { label: 'Likely Fake', value: fake, color: '#be123c' },
      ],
    });
  }

  const signalsChartEl = document.getElementById('hr-signals-chart');
  if (signalsChartEl) {
    const signalCounts = {};
    queue.forEach(item => {
      (item.signals || []).forEach(sig => {
        if (sig.triggered) {
          const name = (sig.name || 'anomaly').replace(/_/g, ' ');
          signalCounts[name] = (signalCounts[name] || 0) + 1;
        }
      });
    });

    const rows = Object.entries(signalCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([name, count]) => ({
        label: name.toUpperCase(),
        value: count,
        max: Math.max(1, total),
        color: '#be123c',
        suffix: `hit${count === 1 ? '' : 's'}`,
      }));

    if (rows.length === 0) {
      replaceChildrenAtomic(signalsChartEl, [
        el('p', { className: 'text-muted', style: { fontSize: '0.85rem', margin: 0 } }, [
          total > 0 ? 'No triggered fraud anomalies in the current queue.' : 'Queue telemetry will appear when offers arrive.',
        ]),
      ]);
    } else {
      renderHorizontalBreakdown(signalsChartEl, rows);
    }
  }
}

async function loadHrQueue() {
  const listEl = document.getElementById('hr-queue-list');
  if (!listEl) return;

  try {
    const res = await api.get('/api/hr/queue?page=1&page_size=50');
    currentQueue = res.items || [];
    updateKpisAndCharts(currentQueue);
    renderHrQueue();
  } catch (err) {
    announce(`Failed to load verification queue: ${err.message}`);
  }
}

function getVerdictBorderClass(verdict) {
  const v = (verdict || '').toLowerCase();
  if (v.includes('genuine')) return 'tone-border-genuine';
  if (v.includes('fake') || v.includes('fraud')) return 'tone-border-fake';
  return 'tone-border-review';
}

function renderHrQueue() {
  const listEl = document.getElementById('hr-queue-list');
  const emptyState = document.getElementById('queue-empty-state');
  const query = (document.getElementById('hr-search')?.value || '').trim().toLowerCase();

  if (!listEl) return;

  const filtered = currentQueue.filter(item => {
    const hay = `${item.id} ${item.job_title || ''} ${item.verdict || ''}`.toLowerCase();
    const matchesQuery = !query || hay.includes(query);
    if (!matchesQuery) return false;

    const v = (item.verdict || '').toLowerCase();
    if (activeFilter === 'flagged') {
      return v.includes('fake') || v.includes('review') || (typeof item.trust_score === 'number' && item.trust_score < 60);
    }
    if (activeFilter === 'genuine') {
      return v.includes('genuine');
    }
    return true;
  });

  if (filtered.length === 0) {
    replaceChildrenAtomic(listEl, []);
    if (emptyState) emptyState.style.display = 'block';
    return;
  }

  if (emptyState) emptyState.style.display = 'none';

  const cards = filtered.map(item => {
    const triggeredCount = (item.signals || []).filter(s => s.triggered).length;
    return el('article', {
      className: `record-card ${getVerdictBorderClass(item.verdict)}`,
      role: 'listitem',
    }, [
      el('div', { className: 'record-card-layout' }, [
        el('div', { className: 'record-primary' }, [
          el('span', { className: 'record-icon-badge', 'aria-hidden': 'true' }, ['🛡️']),
          el('div', { className: 'record-title-group' }, [
            el('div', { className: 'record-title' }, [item.job_title || 'Role Unspecified']),
            el('div', { className: 'record-subtitle' }, [
              el('span', { className: 'mono-code tabular-nums' }, [`Offer #${item.id}`]),
              el('span', { 'aria-hidden': 'true' }, ['·']),
              el('span', { className: 'tabular-nums' }, [`Submitted ${new Date(item.created_at).toLocaleDateString()}`]),
            ]),
          ]),
        ]),

        el('div', { className: 'record-meta-cluster' }, [
          formatVerdictBadge(item.verdict),
          triggeredCount > 0
            ? el('span', { className: 'badge badge-blacklisted' }, [`${triggeredCount} anomaly flag${triggeredCount > 1 ? 's' : ''}`])
            : el('span', { className: 'badge' }, ['0 anomalies']),
        ]),

        el('div', { className: 'record-score-slot' }, [
          formatTrustScore(item.trust_score),
        ]),

        el('div', { className: 'record-actions' }, [
          el('button', {
            type: 'button',
            className: 'btn btn-primary btn-sm',
            'aria-label': `Review offer #${item.id}`,
            onClick: (e) => openReviewPanel(item, e.currentTarget),
          }, ['Review & Stamp']),
        ]),
      ]),
    ]);
  });

  replaceChildrenAtomic(listEl, cards);
}

function setupReviewPanel() {
  const panel = document.getElementById('hr-review-panel');
  const closeBtn = document.getElementById('review-panel-close');
  const overlay = document.getElementById('panel-overlay');
  const form = document.getElementById('hr-verify-form');
  const errorContainer = document.getElementById('verify-error-summary');

  if (closeBtn) closeBtn.addEventListener('click', () => closeDetailPanel(panel));
  if (overlay) overlay.addEventListener('click', () => closeDetailPanel(panel));

  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearErrorSummary(errorContainer);

      if (!activeReviewOffer) return;

      const decisionInput = form.querySelector('input[name="decision"]:checked');
      const noteInput = document.getElementById('verify-note');

      if (!decisionInput) {
        showErrorSummary(errorContainer, ['Please select a verification decision (Confirm or Reject).']);
        return;
      }

      const decision = decisionInput.value;
      const note = noteInput.value.trim();

      const submitBtn = document.getElementById('verify-submit-btn');
      submitBtn.disabled = true;
      submitBtn.textContent = 'Submitting decision...';
      announce('Generating HMAC cryptographic verification stamp...');

      try {
        const result = await api.post(`/api/offers/${activeReviewOffer.id}/verify`, {
          decision,
          note: note || null,
        });

        announce(`Decision recorded: Offer #${activeReviewOffer.id} marked as ${decision}.`);
        displayVerificationStamp(result);
        loadHrQueue();
      } catch (err) {
        showErrorSummary(errorContainer, [err.message]);
        announce(`Verification error: ${err.message}`);
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Issue Official Decision';
      }
    });
  }
}

async function openReviewPanel(offerSummary, triggerEl) {
  activeReviewOffer = offerSummary;
  const panel = document.getElementById('hr-review-panel');
  const detailsContainer = document.getElementById('review-offer-details');
  const stampContainer = document.getElementById('verification-stamp-display');
  const form = document.getElementById('hr-verify-form');

  if (stampContainer) stampContainer.style.display = 'none';
  if (form) form.style.display = 'block';

  const headerBlock = el('div', { style: { marginBottom: '1rem' } }, [
    el('h3', {}, [`Offer #${offerSummary.id}: ${offerSummary.job_title || 'Role Unspecified'}`]),
    el('p', { className: 'text-muted', style: { marginBottom: '0.75rem' } }, [`Company: ${currentUser.company_name || 'My Company'}`]),
    el('div', { style: { display: 'flex', gap: '0.75rem', alignItems: 'center', flexWrap: 'wrap' } }, [
      formatVerdictBadge(offerSummary.verdict),
      formatTrustScore(offerSummary.trust_score),
    ]),
  ]);

  const signalsSection = el('div', { style: { marginTop: '1rem' } }, [
    el('h4', { style: { marginBottom: '0.5rem' } }, ['Automated Fraud Analysis Signals']),
    renderSignalsList(offerSummary.signals || []),
  ]);

  replaceChildrenAtomic(detailsContainer, [headerBlock, signalsSection]);

  try {
    const ver = await api.get(`/api/offers/${offerSummary.id}/verification`);
    if (ver) {
      if (form) form.style.display = 'none';
      displayVerificationStamp(ver);
    }
  } catch {
    // Not yet decided
  }

  openDetailPanel(panel, triggerEl);
}

function displayVerificationStamp(ver) {
  const stampBox = document.getElementById('verification-stamp-display');
  const form = document.getElementById('hr-verify-form');
  if (!stampBox) return;

  if (form) form.style.display = 'none';

  const isValid = Boolean(ver.stamp_valid);
  const stampCard = el('div', {
    className: 'card',
    style: {
      backgroundColor: isValid ? 'var(--color-success-bg)' : 'var(--color-danger-bg)',
      border: `2px solid ${isValid ? 'var(--color-success)' : 'var(--color-danger)'}`,
      padding: '1.25rem',
      marginTop: '1rem',
      marginBottom: 0,
    }
  }, [
    el('h4', { style: { color: isValid ? 'var(--color-success)' : 'var(--color-danger)', marginBottom: '0.5rem' } }, [
      isValid ? '✔ Tamper-Evident Verification Stamp Active' : '✖ Tamper Warning: Verification Signature Invalid',
    ]),
    el('p', { style: { fontSize: '0.875rem', marginBottom: '0.5rem' } }, [
      'Official HR Decision: ',
      el('strong', { style: { textTransform: 'uppercase' } }, [ver.decision || ver.status]),
      ` on ${new Date(ver.verified_at || ver.timestamp_iso || Date.now()).toLocaleString()}`,
    ]),
    ver.findings ? el('p', { style: { fontSize: '0.875rem' } }, [`HR Note: ${ver.findings}`]) : null,
    el('div', { style: { marginTop: '0.5rem' } }, [
      el('span', { style: { fontSize: '0.75rem', fontWeight: '700', color: 'var(--color-text-muted)' } }, ['HMAC-SHA256 SIGNATURE:']),
      el('pre', {
        style: {
          fontSize: '0.75rem',
          fontFamily: 'var(--font-family-mono)',
          wordBreak: 'break-all',
          whiteSpace: 'pre-wrap',
          backgroundColor: 'rgba(0,0,0,0.05)',
          padding: '0.5rem',
          borderRadius: '6px',
          marginTop: '0.25rem',
        }
      }, [ver.hmac_stamp || 'Signature verified in database']),
    ]),
  ]);

  replaceChildrenAtomic(stampBox, [stampCard]);
  stampBox.style.display = 'block';
}
