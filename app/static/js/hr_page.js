/**
 * HR Verification Queue Logic (hr.html)
 */
import { api } from './api.js';
import { initNav, requireAuth } from './auth.js';
import {
  el,
  clearChildren,
  announce,
  showErrorSummary,
  clearErrorSummary,
  formatVerdictBadge,
  formatTrustScore,
  renderSignalsList,
  openDetailPanel,
  closeDetailPanel,
} from './ui.js';

let currentUser = null;
let currentQueue = [];
let activeReviewOffer = null;

document.addEventListener('DOMContentLoaded', async () => {
  await initNav();
  currentUser = await requireAuth(['hr', 'company_admin']);
  if (!currentUser) return;

  setupReviewPanel();
  loadHrQueue();
});

async function loadHrQueue() {
  const tableBody = document.getElementById('hr-queue-body');
  const emptyState = document.getElementById('queue-empty-state');
  if (!tableBody) return;

  try {
    const res = await api.get('/api/hr/queue?page=1&page_size=50');
    currentQueue = res.items || [];
    clearChildren(tableBody);

    if (currentQueue.length === 0) {
      if (emptyState) emptyState.style.display = 'block';
      return;
    }

    if (emptyState) emptyState.style.display = 'none';

    currentQueue.forEach(item => {
      const tr = el('tr', {}, [
        el('th', { scope: 'row' }, [`Offer #${item.id}`]),
        el('td', {}, [item.job_title || 'Not specified']),
        el('td', {}, [formatTrustScore(item.trust_score)]),
        el('td', {}, [formatVerdictBadge(item.verdict)]),
        el('td', {}, [new Date(item.created_at).toLocaleDateString()]),
        el('td', {}, [
          el('button', {
            type: 'button',
            className: 'btn btn-primary',
            style: { minHeight: '36px', padding: '0.25rem 0.5rem', fontSize: '0.875rem' },
            'aria-label': `Review offer #${item.id}`,
            onClick: (e) => openReviewPanel(item, e.currentTarget),
          }, ['Review & Verify']),
        ]),
      ]);

      tableBody.appendChild(tr);
    });
  } catch (err) {
    announce(`Failed to load verification queue: ${err.message}`);
  }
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
        submitBtn.textContent = 'Submit Official Decision';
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

  clearChildren(detailsContainer);
  if (stampContainer) stampContainer.style.display = 'none';
  if (form) form.style.display = 'block';

  // Render offer metadata and signals
  const headerBlock = el('div', { style: { marginBottom: '1rem' } }, [
    el('h3', {}, [`Offer #${offerSummary.id}: ${offerSummary.job_title || 'Role Unspecified'}`]),
    el('p', { className: 'text-muted' }, [`Issued under company: ${currentUser.company_name || 'My Company'}`]),
    el('div', { style: { display: 'flex', gap: '0.75rem', alignItems: 'center', marginTop: '0.5rem' } }, [
      formatVerdictBadge(offerSummary.verdict),
      formatTrustScore(offerSummary.trust_score),
    ]),
  ]);

  const signalsSection = el('div', { style: { marginTop: '1rem' } }, [
    el('h4', { style: { marginBottom: '0.5rem' } }, ['Automated Fraud Analysis Signals']),
    renderSignalsList(offerSummary.signals || []),
  ]);

  detailsContainer.appendChild(headerBlock);
  detailsContainer.appendChild(signalsSection);

  // Check if already verified
  try {
    const ver = await api.get(`/api/offers/${offerSummary.id}/verification`);
    if (ver) {
      if (form) form.style.display = 'none';
      displayVerificationStamp(ver);
    }
  } catch {
    // Not yet decided - normal queue state
  }

  openDetailPanel(panel, triggerEl);
}

function displayVerificationStamp(ver) {
  const stampBox = document.getElementById('verification-stamp-display');
  const form = document.getElementById('hr-verify-form');
  if (!stampBox) return;

  if (form) form.style.display = 'none';
  clearChildren(stampBox);

  const isValid = Boolean(ver.stamp_valid);
  const stampCard = el('div', {
    className: 'card',
    style: {
      backgroundColor: isValid ? 'var(--color-success-bg)' : 'var(--color-danger-bg)',
      border: `2px solid ${isValid ? 'var(--color-success)' : 'var(--color-danger)'}`,
      padding: '1.25rem',
      marginTop: '1rem',
    }
  }, [
    el('h4', { style: { color: isValid ? 'var(--color-success)' : 'var(--color-danger)', marginBottom: '0.5rem' } }, [
      isValid ? '✔ Tamper-Evident Verification Stamp Active' : '✖ Tamper Warning: Verification Signature Invalid',
    ]),
    el('p', { style: { fontSize: '0.875rem', marginBottom: '0.5rem' } }, [
      `Official HR Decision: `,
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
          borderRadius: '4px',
          marginTop: '0.25rem',
        }
      }, [ver.hmac_stamp || 'Signature verified in database']),
    ]),
  ]);

  stampBox.appendChild(stampCard);
  stampBox.style.display = 'block';
}
