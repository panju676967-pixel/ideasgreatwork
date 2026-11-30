/**
 * Redesigned Shared Offers Disclosure Vault Logic (shared.html)
 */
import { api } from './api.js';
import { initNav, requireAuth } from './auth.js';
import { el, replaceChildrenAtomic, announce } from './ui.js';
import { renderDonutChart, renderHorizontalBreakdown } from './charts.js';

const ALL_POSSIBLE_FIELDS = [
  'role',
  'company_name',
  'ctc',
  'base_salary',
  'variable_pay',
  'joining_date',
  'location',
];

let sharedOffers = [];
let activeSharedFilter = 'all';
let selectedOfferId = null;
const decryptedCache = new Map();

document.addEventListener('DOMContentLoaded', async () => {
  initNav();
  const user = await requireAuth();
  if (!user) return;

  setupFilters();
  loadSharedOffers();
});

function setupFilters() {
  const searchInput = document.getElementById('shared-search');
  if (searchInput) searchInput.addEventListener('input', renderSharedGrants);

  const tabs = document.querySelectorAll('[data-shared-filter]');
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      activeSharedFilter = tab.getAttribute('data-shared-filter') || 'all';
      tabs.forEach(t => {
        const active = t === tab;
        t.classList.toggle('active', active);
        t.setAttribute('aria-pressed', String(active));
      });
      renderSharedGrants();
    });
  });
}

function daysUntil(dateIso) {
  const diff = new Date(dateIso).getTime() - Date.now();
  return Math.max(0, Math.ceil(diff / (1000 * 60 * 60 * 24)));
}

function updateKpisAndCharts(items) {
  const countEl = document.getElementById('shared-kpi-count');
  const fieldsEl = document.getElementById('shared-kpi-fields');
  const expiringEl = document.getElementById('shared-kpi-expiring');
  const compEl = document.getElementById('shared-kpi-comp');

  const totalFields = items.reduce((acc, i) => acc + (i.allowed_fields?.length || 0), 0);
  const expiringSoon = items.filter(i => daysUntil(i.expires_at) <= 14).length;
  const withComp = items.filter(i =>
    (i.allowed_fields || []).some(f => f === 'ctc' || f === 'base_salary' || f === 'variable_pay')
  ).length;

  if (countEl) countEl.textContent = String(items.length);
  if (fieldsEl) fieldsEl.textContent = String(totalFields);
  if (expiringEl) expiringEl.textContent = String(expiringSoon);
  if (compEl) compEl.textContent = String(withComp);

  // Validity window donut chart
  const expiryChartEl = document.getElementById('shared-expiry-chart');
  if (expiryChartEl) {
    let urgent = 0;
    let medium = 0;
    let longTerm = 0;
    items.forEach(i => {
      const d = daysUntil(i.expires_at);
      if (d <= 7) urgent += 1;
      else if (d <= 30) medium += 1;
      else longTerm += 1;
    });

    renderDonutChart(expiryChartEl, {
      centerValue: items.length,
      centerLabel: 'Grants',
      segments: [
        { label: '0–7 days left', value: urgent, color: '#be123c' },
        { label: '8–30 days left', value: medium, color: '#b45309' },
        { label: '31–90 days left', value: longTerm, color: '#14532d' },
      ],
    });
  }

  // Authorized field coverage chart
  const fieldsChartEl = document.getElementById('shared-fields-chart');
  if (fieldsChartEl) {
    const fieldFreq = {};
    items.forEach(i => {
      (i.allowed_fields || []).forEach(f => {
        fieldFreq[f] = (fieldFreq[f] || 0) + 1;
      });
    });

    const rows = Object.entries(fieldFreq)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([key, count]) => ({
        label: key.replace(/_/g, ' ').toUpperCase(),
        value: count,
        max: Math.max(1, items.length),
        color: '#1f36b0',
        suffix: `grant${count === 1 ? '' : 's'}`,
      }));

    renderHorizontalBreakdown(fieldsChartEl, rows);
  }
}

async function loadSharedOffers() {
  const listEl = document.getElementById('shared-grants-list');
  if (!listEl) return;

  try {
    const res = await api.get('/api/shared?page=1&page_size=50');
    sharedOffers = res.items || [];
    updateKpisAndCharts(sharedOffers);

    if (sharedOffers.length > 0 && selectedOfferId === null) {
      selectedOfferId = sharedOffers[0].offer_id;
    }

    renderSharedGrants();
    if (selectedOfferId !== null) {
      inspectSharedOffer(selectedOfferId);
    }
    announce(`Loaded ${sharedOffers.length} offers shared with your account.`);
  } catch (err) {
    announce(`Failed to load shared offers: ${err.message}`);
  }
}

function renderSharedGrants() {
  const listEl = document.getElementById('shared-grants-list');
  const emptyState = document.getElementById('shared-empty-state');
  const workspaceGrid = document.getElementById('shared-workspace-grid');
  const query = (document.getElementById('shared-search')?.value || '').trim().toLowerCase();

  if (!listEl) return;

  const filtered = sharedOffers.filter(item => {
    const fields = item.allowed_fields || [];
    const days = daysUntil(item.expires_at);
    const matchesFilter =
      activeSharedFilter === 'all' ||
      (activeSharedFilter === 'expiring' && days <= 14) ||
      (activeSharedFilter === 'compensation' && fields.some(f => f === 'ctc' || f === 'base_salary' || f === 'variable_pay'));

    const hay = `${item.offer_id} ${item.grant_id} ${fields.join(' ')}`.toLowerCase();
    const matchesQuery = !query || hay.includes(query);
    return matchesFilter && matchesQuery;
  });

  if (filtered.length === 0) {
    replaceChildrenAtomic(listEl, []);
    if (emptyState) emptyState.style.display = 'block';
    if (workspaceGrid) workspaceGrid.style.display = sharedOffers.length === 0 ? 'none' : 'grid';
    return;
  }

  if (emptyState) emptyState.style.display = 'none';
  if (workspaceGrid) workspaceGrid.style.display = 'grid';

  const cards = filtered.map(item => {
    const days = daysUntil(item.expires_at);
    const isSelected = item.offer_id === selectedOfferId;
    const isExpiringSoon = days <= 14;
    const allowedSet = new Set(item.allowed_fields || []);

    const fieldPills = ALL_POSSIBLE_FIELDS.map(f => {
      const unlocked = allowedSet.has(f);
      return el('span', {
        className: unlocked ? 'field-pill-unlocked' : 'field-pill-locked',
        title: unlocked ? 'Authorized for viewing' : 'Cryptographically masked',
      }, [
        el('span', { 'aria-hidden': 'true' }, [unlocked ? '🔓' : '🔒']),
        f.replace(/_/g, ' '),
      ]);
    });

    return el('article', {
      className: `grant-card ${isSelected ? 'is-selected' : ''}`,
      role: 'listitem',
    }, [
      el('div', { className: 'grant-card-head' }, [
        el('div', {}, [
          el('div', { style: { display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' } }, [
            el('span', { className: 'record-title' }, [`Verified Offer #${item.offer_id}`]),
            el('span', { className: 'mono-code tabular-nums' }, [`Grant #${item.grant_id}`]),
            item.one_time ? el('span', { className: 'badge' }, ['One-Time']) : null,
          ]),
          el('div', { className: 'record-subtitle', style: { marginTop: '0.25rem' } }, [
            `Expires ${new Date(item.expires_at).toLocaleDateString()}${item.purpose ? ` · ${item.purpose}` : ''}`,
          ]),
        ]),
        el('span', {
          className: `verdict-chip ${isExpiringSoon ? 'verdict-review' : 'verdict-genuine'} tabular-nums`,
        }, [`${days}d left`]),
      ]),

      el('div', { className: 'field-matrix', 'aria-label': 'Field authorization matrix' }, fieldPills),

      el('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', marginTop: '0.25rem' } }, [
        el('span', { className: 'text-muted', style: { fontSize: '0.78rem' } }, [
          `${allowedSet.size} of ${ALL_POSSIBLE_FIELDS.length} fields unlocked`,
        ]),
        el('button', {
          type: 'button',
          className: `btn ${isSelected ? 'btn-secondary' : 'btn-primary'} btn-sm`,
          'aria-label': `Decrypt and inspect offer #${item.offer_id}`,
          onClick: () => selectAndInspect(item.offer_id),
        }, [isSelected ? 'Viewing Now' : 'Decrypt & View']),
      ]),
    ]);
  });

  replaceChildrenAtomic(listEl, cards);
}

function selectAndInspect(offerId) {
  selectedOfferId = offerId;
  renderSharedGrants();
  inspectSharedOffer(offerId);
}

async function inspectSharedOffer(offerId) {
  const inspectorBody = document.getElementById('shared-inspector-body');
  if (!inspectorBody) return;

  try {
    let sharedData = decryptedCache.get(offerId);
    if (!sharedData) {
      sharedData = await api.get(`/api/shared/${offerId}`);
      decryptedCache.set(offerId, sharedData);
    }

    const fields = sharedData.fields || {};
    const grantMeta = sharedOffers.find(g => g.offer_id === offerId);
    const kvGrid = el('dl', { className: 'kv-grid', style: { marginTop: '1rem' } });

    for (const [key, value] of Object.entries(fields)) {
      kvGrid.appendChild(
        el('div', { className: 'kv-item' }, [
          el('dt', {}, [key.replace(/_/g, ' ')]),
          el('dd', { style: { color: 'var(--color-brand-700)' } }, [String(value)]),
        ])
      );
    }

    const header = el('div', {}, [
      el('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' } }, [
        el('span', { className: 'eyebrow', style: { marginBottom: 0 } }, [
          el('span', { className: 'eyebrow-dot', 'aria-hidden': 'true' }),
          'Live Decrypted Vault',
        ]),
        grantMeta
          ? el('span', { className: 'badge badge-evidence tabular-nums' }, [`Valid ${daysUntil(grantMeta.expires_at)}d`])
          : null,
      ]),
      el('h3', { style: { marginTop: '0.35rem', marginBottom: '0.25rem' } }, [`Authorized Offer #${offerId}`]),
      el('p', { className: 'text-muted', style: { fontSize: '0.85rem', marginBottom: 0 } }, [
        'Decrypted on the fly via Fernet key scoping. Only candidate-approved fields are displayed.',
      ]),
    ]);

    const securityNotice = el('div', {
      className: 'card',
      style: { backgroundColor: 'var(--color-surface-raised)', fontSize: '0.82rem', marginTop: '1.25rem', marginBottom: 0, padding: '0.9rem 1rem' }
    }, [
      el('strong', {}, ['🛡️ Cryptographic Enforcement Active']),
      el('p', { style: { margin: '0.3rem 0 0 0' } }, [
        'Unapproved fields, personal contacts, raw documents, and hashes are cryptographically restricted and never transmitted.',
      ]),
    ]);

    replaceChildrenAtomic(inspectorBody, [header, kvGrid, securityNotice]);
    announce(`Decrypted and displayed authorized fields for offer #${offerId}.`);
  } catch (err) {
    announce(`Error loading shared offer: ${err.message}`);
    replaceChildrenAtomic(inspectorBody, [
      el('h3', {}, [`Offer #${offerId}`]),
      el('p', { className: 'form-error' }, [`Could not decrypt offer details: ${err.message}`]),
    ]);
  }
}
