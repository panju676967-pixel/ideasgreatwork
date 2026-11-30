/**
 * Shared Offers Dashboard Logic (shared.html)
 */
import { api } from './api.js';
import { initNav, requireAuth } from './auth.js';
import {
  el,
  clearChildren,
  announce,
  openDetailPanel,
  closeDetailPanel,
} from './ui.js';

let sharedOffers = [];

document.addEventListener('DOMContentLoaded', async () => {
  await initNav();
  const user = await requireAuth();
  if (!user) return;

  setupSharedDetailPanel();
  loadSharedOffers();
});

async function loadSharedOffers() {
  const tableBody = document.getElementById('shared-table-body');
  const emptyState = document.getElementById('shared-empty-state');
  if (!tableBody) return;
  clearChildren(tableBody);

  try {
    const res = await api.get('/api/shared?page=1&page_size=50');
    sharedOffers = res.items || [];

    if (sharedOffers.length === 0) {
      if (emptyState) emptyState.style.display = 'block';
      return;
    }

    if (emptyState) emptyState.style.display = 'none';

    sharedOffers.forEach(item => {
      const tr = el('tr', {}, [
        el('th', { scope: 'row' }, [`Offer #${item.offer_id}`]),
        el('td', {}, [item.allowed_fields.join(', ')]),
        el('td', {}, [new Date(item.expires_at).toLocaleDateString()]),
        el('td', {}, [
          el('button', {
            type: 'button',
            className: 'btn btn-primary',
            style: { minHeight: '36px', padding: '0.25rem 0.5rem', fontSize: '0.875rem' },
            'aria-label': `View shared details for offer #${item.offer_id}`,
            onClick: (e) => openSharedDetail(item.offer_id, e.currentTarget),
          }, ['View Authorized Fields']),
        ]),
      ]);

      tableBody.appendChild(tr);
    });

    announce(`Loaded ${sharedOffers.length} offers shared with your account.`);
  } catch (err) {
    announce(`Failed to load shared offers: ${err.message}`);
  }
}

function setupSharedDetailPanel() {
  const panel = document.getElementById('shared-detail-panel');
  const closeBtn = document.getElementById('shared-panel-close');
  const overlay = document.getElementById('panel-overlay');

  if (closeBtn) closeBtn.addEventListener('click', () => closeDetailPanel(panel));
  if (overlay) overlay.addEventListener('click', () => closeDetailPanel(panel));
}

async function openSharedDetail(offerId, triggerEl) {
  const panel = document.getElementById('shared-detail-panel');
  const content = document.getElementById('shared-detail-content');
  clearChildren(content);
  announce(`Decrypting authorized offer #${offerId} fields...`);

  try {
    const sharedData = await api.get(`/api/shared/${offerId}`);
    const fields = sharedData.fields || {};

    const dl = el('dl', { style: { display: 'grid', gridTemplateColumns: 'auto 1fr', gap: '0.75rem 1.5rem', marginTop: '1rem' } });

    for (const [key, value] of Object.entries(fields)) {
      const readableLabel = key.replace(/_/g, ' ').toUpperCase();
      dl.appendChild(el('dt', { style: { fontWeight: '700', color: 'var(--color-text)' } }, [`${readableLabel}:`]));
      dl.appendChild(el('dd', { style: { color: 'var(--color-primary)', fontWeight: '600' } }, [String(value)]));
    }

    const card = el('div', { className: 'card', style: { padding: '1.25rem' } }, [
      el('h3', {}, [`Authorized Offer Data (#${offerId})`]),
      el('p', { className: 'text-muted', style: { fontSize: '0.875rem' } }, [
        'Decrypted securely on the fly. Candidate has authorized only the fields listed below under granular consent policy.',
      ]),
      dl,
    ]);

    const securityNotice = el('div', {
      className: 'card',
      style: { backgroundColor: 'var(--color-surface-raised)', fontSize: '0.85rem', marginTop: '1rem' }
    }, [
      el('strong', {}, ['🛡️ Cryptographic Access Controls']),
      el('p', { style: { margin: '0.25rem 0 0 0' } }, [
        'Unapproved fields (such as unshared compensation components, candidate personal contact, raw offer files, and hashes) are cryptographically restricted and not transmitted by the server.',
      ]),
    ]);

    content.appendChild(card);
    content.appendChild(securityNotice);

    openDetailPanel(panel, triggerEl);
    announce(`Decrypted and displayed authorized fields for offer #${offerId}.`);
  } catch (err) {
    announce(`Error loading shared offer: ${err.message}`);
    alert(`Could not access offer details: ${err.message}`);
  }
}
