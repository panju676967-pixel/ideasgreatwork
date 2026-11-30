/**
 * Candidate Dashboard Logic (candidate.html)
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
let currentOffers = [];
let selectedOfferForConsent = null;

document.addEventListener('DOMContentLoaded', async () => {
  await initNav();
  currentUser = await requireAuth(['candidate']);
  if (!currentUser) return;

  setupUploadZone();
  setupDetailPanel();
  setupConsentModal();
  setupFilters();
  loadCandidateOffers();
});

function setupFilters() {
  const searchInput = document.getElementById('offer-search');
  const statusFilter = document.getElementById('offer-status-filter');
  if (searchInput) searchInput.addEventListener('input', renderOffersTable);
  if (statusFilter) statusFilter.addEventListener('change', renderOffersTable);
}

// Setup File Upload (Drag/Drop and Keyboard accessible)
function setupUploadZone() {
  const dropzone = document.getElementById('offer-dropzone');
  const fileInput = document.getElementById('offer-file-input');
  const errorContainer = document.getElementById('upload-error-summary');
  const uploadStatus = document.getElementById('upload-status');

  if (!dropzone || !fileInput) return;

  dropzone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      fileInput.click();
    }
  });

  dropzone.addEventListener('click', () => {
    fileInput.click();
  });

  ['dragenter', 'dragover'].forEach(eventName => {
    dropzone.addEventListener(eventName, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropzone.classList.add('dragover');
    });
  });

  ['dragleave', 'drop'].forEach(eventName => {
    dropzone.addEventListener(eventName, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropzone.classList.remove('dragover');
    });
  });

  dropzone.addEventListener('drop', (e) => {
    const files = e.dataTransfer?.files;
    if (files && files.length > 0) {
      handleFileUpload(files[0]);
    }
  });

  fileInput.addEventListener('change', () => {
    if (fileInput.files && fileInput.files.length > 0) {
      handleFileUpload(fileInput.files[0]);
    }
  });

  async function handleFileUpload(file) {
    clearErrorSummary(errorContainer);
    uploadStatus.textContent = `Analyzing ${file.name} with AI extraction & fraud detection...`;
    uploadStatus.style.display = 'block';
    announce(`Uploading ${file.name}. Please wait.`);

    const formData = new FormData();
    formData.append('file', file);

    try {
      const res = await api.postForm('/api/offers', formData);
      uploadStatus.textContent = 'Upload and fraud analysis complete!';
      announce(`Offer ${file.name} uploaded and analyzed successfully. Trust score: ${Math.round(res.trust_score)}.`);
      fileInput.value = '';
      setTimeout(() => {
        uploadStatus.style.display = 'none';
      }, 3000);
      loadCandidateOffers();
    } catch (err) {
      uploadStatus.style.display = 'none';
      showErrorSummary(errorContainer, [err.message]);
      announce(`Upload error: ${err.message}`);
    }
  }
}

function updateKpis(offers) {
  const totalEl = document.getElementById('kpi-total-offers');
  const verifiedEl = document.getElementById('kpi-verified-offers');
  const avgEl = document.getElementById('kpi-avg-score');
  const flaggedEl = document.getElementById('kpi-flagged-offers');

  const total = offers.length;
  const verified = offers.filter(o => (o.status || '').toLowerCase() === 'verified').length;
  const flagged = offers.filter(o => {
    const st = (o.status || '').toLowerCase();
    const vd = (o.verdict || '').toLowerCase();
    return st === 'flagged' || st === 'rejected' || vd.includes('fake') || vd.includes('review');
  }).length;
  const avg = total > 0
    ? Math.round(offers.reduce((acc, o) => acc + (typeof o.trust_score === 'number' ? o.trust_score : 0), 0) / total)
    : null;

  if (totalEl) totalEl.textContent = String(total);
  if (verifiedEl) verifiedEl.textContent = String(verified);
  if (avgEl) avgEl.textContent = avg !== null ? `${avg}/100` : '—';
  if (flaggedEl) flaggedEl.textContent = String(flagged);
}

// Load Candidate's Uploaded Offers
async function loadCandidateOffers() {
  const tableBody = document.getElementById('offers-table-body');
  if (!tableBody) return;

  try {
    const res = await api.get('/api/offers?page=1&page_size=50');
    currentOffers = res.items || [];
    updateKpis(currentOffers);
    renderOffersTable();
  } catch (err) {
    announce(`Failed to load offers: ${err.message}`);
  }
}

function renderOffersTable() {
  const tableBody = document.getElementById('offers-table-body');
  const emptyState = document.getElementById('offers-empty-state');
  const query = (document.getElementById('offer-search')?.value || '').trim().toLowerCase();
  const statusVal = (document.getElementById('offer-status-filter')?.value || '').toLowerCase();

  if (!tableBody) return;
  clearChildren(tableBody);

  const filtered = currentOffers.filter(offer => {
    const matchesStatus = !statusVal || (offer.status || '').toLowerCase() === statusVal;
    const haystack = `${offer.file_name || ''} ${offer.company_name || ''} ${offer.job_title || ''}`.toLowerCase();
    const matchesQuery = !query || haystack.includes(query);
    return matchesStatus && matchesQuery;
  });

  if (filtered.length === 0) {
    if (emptyState) emptyState.style.display = 'block';
    return;
  }

  if (emptyState) emptyState.style.display = 'none';

  filtered.forEach((offer) => {
    const tr = el('tr', {}, [
      el('th', { scope: 'row' }, [offer.file_name || 'Document']),
      el('td', {}, [offer.company_name || 'Unknown Company']),
      el('td', {}, [offer.job_title || 'Not specified']),
      el('td', {}, [formatTrustScore(offer.trust_score)]),
      el('td', {}, [
        formatVerdictBadge(offer.verdict),
        offer.blacklisted ? el('span', { className: 'badge badge-blacklisted', style: { marginLeft: '0.5rem' } }, ['BLACKLISTED']) : null,
      ]),
      el('td', {}, [
        el('span', { className: 'badge', style: { textTransform: 'uppercase' } }, [offer.status]),
      ]),
      el('td', {}, [
        el('div', { style: { display: 'flex', gap: '0.45rem', flexWrap: 'wrap' } }, [
          el('button', {
            type: 'button',
            className: 'btn btn-outline btn-sm',
            'aria-label': `View details for offer ${offer.file_name}`,
            onClick: (e) => showOfferDetail(offer.id, e.currentTarget),
          }, ['Inspect']),
          el('button', {
            type: 'button',
            className: 'btn btn-primary btn-sm',
            'aria-label': `Manage consent sharing for offer ${offer.file_name}`,
            onClick: (e) => openConsentModalForOffer(offer, e.currentTarget),
          }, ['Share']),
        ]),
      ]),
    ]);

    tableBody.appendChild(tr);
  });
}

// Show Offer Detail Slide-Out Panel
async function showOfferDetail(offerId, triggerEl) {
  const panel = document.getElementById('offer-detail-panel');
  const content = document.getElementById('detail-panel-content');
  if (!panel || !content) return;

  clearChildren(content);
  announce('Loading offer details and signal breakdown...');

  try {
    const offer = await api.get(`/api/offers/${offerId}`);

    const headerBlock = el('div', { style: { marginBottom: '1.5rem' } }, [
      el('h3', {}, [offer.file_name || 'Offer Details']),
      el('p', { className: 'text-muted', style: { marginBottom: '0.75rem' } }, [`Uploaded on ${new Date(offer.created_at).toLocaleDateString()}`]),
      el('div', { style: { display: 'flex', gap: '0.75rem', alignItems: 'center', flexWrap: 'wrap' } }, [
        formatVerdictBadge(offer.verdict),
        formatTrustScore(offer.trust_score),
        offer.blacklisted ? el('span', { className: 'badge badge-blacklisted' }, ['BLACKLISTED ENTITY']) : null,
      ]),
    ]);

    const ext = offer.extracted_data || {};
    const fields = [
      ['Company', ext.company_name || offer.company_name || 'N/A'],
      ['Role / Title', ext.role || offer.job_title || 'N/A'],
      ['Total CTC', ext.ctc || 'N/A'],
      ['Base Salary', ext.base_salary || 'N/A'],
      ['Variable Pay', ext.variable_pay || 'N/A'],
      ['Joining Date', ext.joining_date || 'N/A'],
      ['HR Email', ext.hr_email || 'N/A'],
    ];

    const kvGrid = el('dl', { className: 'kv-grid' },
      fields.map(([label, val]) =>
        el('div', { className: 'kv-item' }, [
          el('dt', {}, [label]),
          el('dd', {}, [val]),
        ])
      )
    );

    const metaCard = el('div', { style: { marginBottom: '1.5rem' } }, [
      el('h4', { style: { marginBottom: '0.75rem' } }, ['Decrypted Offer Metadata']),
      kvGrid,
    ]);

    const signalsBlock = el('div', {}, [
      el('h4', { style: { marginBottom: '0.5rem' } }, ['Explainable Fraud Signals Breakdown']),
      renderSignalsList(offer.analysis ? offer.analysis.signals : []),
    ]);

    content.appendChild(headerBlock);
    content.appendChild(metaCard);
    content.appendChild(signalsBlock);

    openDetailPanel(panel, triggerEl);
    announce(`Loaded details for ${offer.file_name}. Verdict is ${offer.verdict}.`);
  } catch (err) {
    announce(`Error loading offer details: ${err.message}`);
  }
}

// Setup Slide-Out Panel Events
function setupDetailPanel() {
  const detailPanel = document.getElementById('offer-detail-panel');
  const consentPanel = document.getElementById('consent-panel');
  const closeBtn = document.getElementById('detail-panel-close');
  const overlay = document.getElementById('panel-overlay');

  if (closeBtn) closeBtn.addEventListener('click', () => closeDetailPanel(detailPanel));
  if (overlay) {
    overlay.addEventListener('click', () => {
      if (detailPanel && detailPanel.classList.contains('active')) closeDetailPanel(detailPanel);
      if (consentPanel && consentPanel.classList.contains('active')) closeDetailPanel(consentPanel);
    });
  }
}

// Setup Consent Manager Modal & Forms
function setupConsentModal() {
  const panel = document.getElementById('consent-panel');
  const closeBtn = document.getElementById('consent-panel-close');
  const form = document.getElementById('consent-grant-form');
  const errorContainer = document.getElementById('consent-error-summary');

  if (closeBtn) closeBtn.addEventListener('click', () => closeDetailPanel(panel));

  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearErrorSummary(errorContainer);

      if (!selectedOfferForConsent) return;

      const granteeEmail = document.getElementById('grantee-email').value.trim();
      const expiresAt = document.getElementById('grant-expiry').value;

      const fieldCheckboxes = form.querySelectorAll('input[name="allowed_fields"]:checked');
      const allowedFields = Array.from(fieldCheckboxes).map(cb => cb.value);

      const clientErrors = [];
      if (!granteeEmail) clientErrors.push('Grantee email address is required.');
      if (allowedFields.length === 0) clientErrors.push('At least one field must be selected for disclosure.');
      if (!expiresAt) clientErrors.push('Grant expiry date is required (max 90 days).');

      if (clientErrors.length > 0) {
        showErrorSummary(errorContainer, clientErrors);
        return;
      }

      const submitBtn = document.getElementById('grant-submit-btn');
      submitBtn.disabled = true;
      submitBtn.textContent = 'Granting access...';

      try {
        await api.post(`/api/offers/${selectedOfferForConsent.id}/consents`, {
          grantee_email: granteeEmail,
          allowed_fields: allowedFields,
          expires_at: new Date(expiresAt).toISOString(),
        });
        announce(`Consent granted successfully to ${granteeEmail}.`);
        form.reset();
        loadConsentsForOffer(selectedOfferForConsent.id);
      } catch (err) {
        showErrorSummary(errorContainer, [err.message]);
        announce(`Consent error: ${err.message}`);
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Authorize Grant';
      }
    });
  }
}

async function openConsentModalForOffer(offer, triggerEl) {
  selectedOfferForConsent = offer;
  const panel = document.getElementById('consent-panel');
  const title = document.getElementById('consent-offer-title');
  const statusNotice = document.getElementById('consent-status-notice');
  const form = document.getElementById('consent-grant-form');

  if (title) title.textContent = `Sharing: ${offer.file_name}`;

  if (offer.status !== 'verified') {
    if (statusNotice) {
      statusNotice.style.display = 'block';
      statusNotice.textContent = `⚠️ This offer is currently "${offer.status}". Only offers verified by employer HR can be shared with third parties.`;
    }
    if (form) form.style.display = 'none';
  } else {
    if (statusNotice) statusNotice.style.display = 'none';
    if (form) form.style.display = 'block';
  }

  const expiryInput = document.getElementById('grant-expiry');
  if (expiryInput) {
    const defaultExpiry = new Date();
    defaultExpiry.setDate(defaultExpiry.getDate() + 30);
    expiryInput.value = defaultExpiry.toISOString().split('T')[0];
  }

  loadConsentsForOffer(offer.id);
  openDetailPanel(panel, triggerEl);
}

async function loadConsentsForOffer(offerId) {
  const grantsList = document.getElementById('active-grants-list');
  const historyList = document.getElementById('access-history-list');
  if (!grantsList || !historyList) return;

  clearChildren(grantsList);
  clearChildren(historyList);

  try {
    const res = await api.get(`/api/offers/${offerId}/consents`);
    const grants = res.grants || [];
    const history = res.access_history || [];

    if (grants.length === 0) {
      grantsList.appendChild(el('p', { className: 'text-muted' }, ['No active consent authorizations for this offer.']));
    } else {
      const ul = el('ul', { style: { listStyle: 'none', display: 'flex', flexDirection: 'column', gap: '0.75rem' } });
      for (const grant of grants) {
        const isRevoked = Boolean(grant.revoked_at);
        const li = el('li', {
          className: 'card',
          style: { padding: '0.85rem 1rem', margin: 0, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }
        }, [
          el('div', {}, [
            el('strong', {}, [grant.grantee_email]),
            el('div', { className: 'text-muted', style: { fontSize: '0.85rem' } }, [
              `Fields: ${grant.allowed_fields.join(', ')} · Expires: ${new Date(grant.expires_at).toLocaleDateString()}`,
            ]),
            isRevoked ? el('span', { className: 'badge badge-blacklisted', style: { marginTop: '0.25rem' } }, ['REVOKED']) : null,
          ]),
          !isRevoked ? el('button', {
            type: 'button',
            className: 'btn btn-danger btn-sm',
            onClick: () => revokeGrant(grant.id, offerId),
          }, ['Revoke']) : null,
        ]);
        ul.appendChild(li);
      }
      grantsList.appendChild(ul);
    }

    if (history.length === 0) {
      historyList.appendChild(el('p', { className: 'text-muted' }, ['No access logs recorded yet.']));
    } else {
      const ul = el('ul', { style: { listStyle: 'none', display: 'flex', flexDirection: 'column', gap: '0.5rem' } });
      for (const h of history) {
        const li = el('li', { className: 'text-muted', style: { fontSize: '0.85rem' } }, [
          `Accessed by ${h.viewed_by_email} on ${new Date(h.viewed_at).toLocaleString()} (Fields: ${h.fields_accessed.join(', ')})`,
        ]);
        ul.appendChild(li);
      }
      historyList.appendChild(ul);
    }
  } catch (err) {
    announce(`Failed to load consents: ${err.message}`);
  }
}

async function revokeGrant(grantId, offerId) {
  try {
    await api.delete(`/api/consents/${grantId}`);
    announce('Consent grant successfully revoked.');
    loadConsentsForOffer(offerId);
  } catch (err) {
    alert(`Failed to revoke grant: ${err.message}`);
  }
}
