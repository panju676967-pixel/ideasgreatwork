/**
 * Candidate Dashboard Logic (candidate.html)
 */
import { api } from './api.js';
import { initNav, requireAuth } from './auth.js';
import {
  el,
  clearChildren,
  replaceChildrenAtomic,
  announce,
  showErrorSummary,
  clearErrorSummary,
  formatVerdictBadge,
  formatTrustScore,
  formatPersonWithEmail,
  renderSignalsList,
  openDetailPanel,
  closeDetailPanel,
} from './ui.js';
import { renderDonutChart, renderVerticalBarChart } from './charts.js';

let currentUser = null;
let currentOffers = [];
let activeStatusFilter = '';
let selectedOfferForConsent = null;

document.addEventListener('DOMContentLoaded', async () => {
  initNav();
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
  if (searchInput) {
    searchInput.addEventListener('input', renderOffersCards);
  }

  const tabs = document.querySelectorAll('[data-offer-status]');
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      activeStatusFilter = (tab.getAttribute('data-offer-status') || '').toLowerCase();
      tabs.forEach(t => {
        const active = t === tab;
        t.classList.toggle('active', active);
        t.setAttribute('aria-pressed', String(active));
      });
      renderOffersCards();
    });
  });
}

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

function updateKpisAndCharts(offers) {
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
  if (avgEl) avgEl.textContent = avg !== null ? `${avg} / 100` : '—';
  if (flaggedEl) flaggedEl.textContent = String(flagged);

  const verdictChartEl = document.getElementById('candidate-verdict-chart');
  if (verdictChartEl) {
    let genuineCount = 0;
    let reviewCount = 0;
    let fakeCount = 0;
    offers.forEach(o => {
      const v = (o.verdict || '').toLowerCase();
      if (v.includes('genuine')) genuineCount += 1;
      else if (v.includes('fake') || v.includes('fraud')) fakeCount += 1;
      else reviewCount += 1;
    });

    renderDonutChart(verdictChartEl, {
      centerValue: total,
      centerLabel: 'Offers',
      segments: [
        { label: 'Likely Genuine', value: genuineCount, color: '#14532d' },
        { label: 'Needs Review', value: reviewCount, color: '#b45309' },
        { label: 'Likely Fake', value: fakeCount, color: '#be123c' },
      ],
    });
  }

  const scoresChartEl = document.getElementById('candidate-scores-chart');
  if (scoresChartEl) {
    const chartItems = offers.slice(0, 8).map(o => {
      const s = typeof o.trust_score === 'number' ? Math.round(o.trust_score) : 0;
      return {
        label: o.company_name || o.file_name || `#${o.id}`,
        value: s,
        color: s >= 75 ? '#14532d' : s >= 45 ? '#b45309' : '#be123c',
      };
    });
    renderVerticalBarChart(scoresChartEl, chartItems, 100);
  }
}

async function loadCandidateOffers() {
  const listEl = document.getElementById('offers-card-list');
  if (!listEl) return;

  try {
    const res = await api.get('/api/offers?page=1&page_size=50');
    currentOffers = res.items || [];
    updateKpisAndCharts(currentOffers);
    renderOffersCards();
  } catch (err) {
    announce(`Failed to load offers: ${err.message}`);
  }
}

function getVerdictBorderClass(verdict) {
  const v = (verdict || '').toLowerCase();
  if (v.includes('genuine')) return 'tone-border-genuine';
  if (v.includes('fake') || v.includes('fraud')) return 'tone-border-fake';
  return 'tone-border-review';
}

function renderOffersCards() {
  const listEl = document.getElementById('offers-card-list');
  const emptyState = document.getElementById('offers-empty-state');
  const query = (document.getElementById('offer-search')?.value || '').trim().toLowerCase();

  if (!listEl) return;

  const filtered = currentOffers.filter(offer => {
    const matchesStatus = !activeStatusFilter || (offer.status || '').toLowerCase() === activeStatusFilter;
    const haystack = `${offer.file_name || ''} ${offer.company_name || ''} ${offer.job_title || ''}`.toLowerCase();
    const matchesQuery = !query || haystack.includes(query);
    return matchesStatus && matchesQuery;
  });

  if (filtered.length === 0) {
    replaceChildrenAtomic(listEl, []);
    if (emptyState) emptyState.style.display = 'block';
    return;
  }

  if (emptyState) emptyState.style.display = 'none';

  const cards = filtered.map((offer) => {
    const dateStr = offer.created_at ? new Date(offer.created_at).toLocaleDateString() : 'Recent';
    return el('article', {
      className: `record-card ${getVerdictBorderClass(offer.verdict)}`,
      role: 'listitem',
    }, [
      el('div', { className: 'record-card-layout' }, [
        el('div', { className: 'record-primary' }, [
          el('span', { className: 'record-icon-badge', 'aria-hidden': 'true' }, ['📄']),
          el('div', { className: 'record-title-group' }, [
            el('div', { className: 'record-title' }, [offer.file_name || 'Offer Document']),
            el('div', { className: 'record-subtitle' }, [
              el('span', { style: { fontWeight: '700', color: 'var(--color-ink)' } }, [offer.company_name || 'Unknown Company']),
              el('span', { 'aria-hidden': 'true' }, ['·']),
              el('span', {}, [offer.job_title || 'Role unspecified']),
              el('span', { 'aria-hidden': 'true' }, ['·']),
              el('span', { className: 'tabular-nums' }, [dateStr]),
            ]),
          ]),
        ]),

        el('div', { className: 'record-meta-cluster' }, [
          formatVerdictBadge(offer.verdict),
          el('span', { className: 'badge', style: { textTransform: 'uppercase' } }, [offer.status || 'pending']),
          offer.blacklisted ? el('span', { className: 'badge badge-blacklisted' }, ['BLACKLISTED']) : null,
        ]),

        el('div', { className: 'record-score-slot' }, [
          formatTrustScore(offer.trust_score),
        ]),

        el('div', { className: 'record-actions' }, [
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
  });

  replaceChildrenAtomic(listEl, cards);
}

async function showOfferDetail(offerId, triggerEl) {
  const panel = document.getElementById('offer-detail-panel');
  const content = document.getElementById('detail-panel-content');
  if (!panel || !content) return;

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

    replaceChildrenAtomic(content, [headerBlock, metaCard, signalsBlock]);
    openDetailPanel(panel, triggerEl);
    announce(`Loaded details for ${offer.file_name}. Verdict is ${offer.verdict}.`);
  } catch (err) {
    announce(`Error loading offer details: ${err.message}`);
  }
}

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
      const purpose = (document.getElementById('grant-purpose')?.value || '').trim() || 'Compensation & employment verification';
      const oneTime = Boolean(document.getElementById('grant-one-time')?.checked);

      const fieldCheckboxes = form.querySelectorAll('input[name="allowed_fields"]:checked');
      const allowedFields = Array.from(fieldCheckboxes).map(cb => cb.value);

      const clientErrors = [];
      if (!granteeEmail) clientErrors.push('Grantee email address is required.');
      if (allowedFields.length === 0) clientErrors.push('At least one field must be selected for disclosure.');
      if (!expiresAt) clientErrors.push('Grant expiry date is required (max 90 days).');
      if (purpose.length < 3) clientErrors.push('Disclosure purpose must be at least 3 characters.');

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
          purpose,
          one_time: oneTime,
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

  await loadConsentsForOffer(offer.id);
  openDetailPanel(panel, triggerEl);
}

async function loadConsentsForOffer(offerId) {
  const grantsList = document.getElementById('active-grants-list');
  const historyList = document.getElementById('access-history-list');
  if (!grantsList || !historyList) return;

  try {
    const res = await api.get(`/api/offers/${offerId}/consents`);
    const grants = res.grants || [];
    const history = res.access_history || [];

    if (grants.length === 0) {
      replaceChildrenAtomic(grantsList, [
        el('p', { className: 'text-muted' }, ['No active consent authorizations for this offer.']),
      ]);
    } else {
      const ul = el('ul', { style: { listStyle: 'none', display: 'flex', flexDirection: 'column', gap: '0.75rem' } });
      for (const grant of grants) {
        const isRevoked = Boolean(grant.revoked_at);
        const li = el('li', {
          className: 'card',
          style: { padding: '0.85rem 1rem', margin: 0, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }
        }, [
          el('div', {}, [
            el('strong', {}, [formatPersonWithEmail(grant.grantee_email)]),
            el('div', { className: 'text-muted', style: { fontSize: '0.85rem' } }, [
              `Fields: ${grant.allowed_fields.join(', ')} · Expires: ${new Date(grant.expires_at).toLocaleDateString()}`,
            ]),
            grant.purpose ? el('div', { className: 'text-muted', style: { fontSize: '0.8rem' } }, [`Purpose: ${grant.purpose}`]) : null,
            grant.one_time ? el('span', { className: 'badge', style: { marginTop: '0.25rem', marginRight: '0.35rem' } }, ['ONE-TIME']) : null,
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
      replaceChildrenAtomic(grantsList, [ul]);
    }

    if (history.length === 0) {
      replaceChildrenAtomic(historyList, [
        el('p', { className: 'text-muted' }, ['No access logs recorded yet.']),
      ]);
    } else {
      const ul = el('ul', { style: { listStyle: 'none', display: 'flex', flexDirection: 'column', gap: '0.5rem' } });
      for (const h of history) {
        ul.appendChild(
          el('li', { className: 'text-muted', style: { fontSize: '0.85rem' } }, [
            `Accessed by ${formatPersonWithEmail(h.viewed_by_email)} on ${new Date(h.viewed_at).toLocaleString()} (Fields: ${h.fields_accessed.join(', ')})`,
          ])
        );
      }
      replaceChildrenAtomic(historyList, [ul]);
    }
  } catch (err) {
    announce(`Failed to load consents: ${err.message}`);
  }
}

async function revokeGrant(grantId, offerId) {
  const errorContainer = document.getElementById('consent-error-summary');
  clearErrorSummary(errorContainer);
  try {
    await api.delete(`/api/consents/${grantId}`);
    announce('Consent grant successfully revoked.');
    loadConsentsForOffer(offerId);
  } catch (err) {
    showErrorSummary(errorContainer, [`Failed to revoke grant: ${err.message}`]);
    announce(`Failed to revoke grant: ${err.message}`);
  }
}
