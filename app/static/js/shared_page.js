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
  const countEl = document.getElementById('shared-kpi-count');
  if (!tableBody) return;
  clearChildren(tableBody);

  try {
    const res = await api.get('/api/shared?page=1&page_size=50');
    sharedOffers = res.items || [];
    if (countEl) countEl.textContent = String(sharedOffers.length);

    if (sharedOffers.length === 0) {
      if (emptyState) emptyState.style.display = 'block';
      return;
    }

    if (emptyState) emptyState.style.display = 'none';

    sharedOffers.forEach(item => {
      const chips = el('div', { style: { display: 'flex', flexWrap: 'wrap', gap: '0.35rem' } },
        item.allowed_fields.map(f => el('span', { className: 'tag-chip' }, [f.replace(/_/g, ' ')]))
      );

      const tr = el('tr', {}, [
        el('th', { scope: 'row', className: 'tabular-nums' }, [`#${item.offer_id}`]),
        el('td', {}, [chips]),
        el('td', { className: 'tabular-nums' }, [new Date(item.expires_at).toLocaleDateString()]),
        el('td', {}, [
          el('button', {
            type: 'button',
            className: 'btn btn-primary btn-sm',
            'aria-label': `View shared details for offer #${item.offer_id}`,
            onClick: (e) => openSharedDetail(item.offer_id, e.currentTarget),
          }, ['View Fields']),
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

    const kvGrid = el('dl', { className: 'kv-grid', style: { marginTop: '1rem' } });

    for (const [key, value] of Object.entries(fields)) {
      const readableLabel = key.replace(/_/g, ' ');
      kvGrid.appendChild(
        el('div', { className: 'kv-item' }, [
          el('dt', {}, [readableLabel]),
          el('dd', { style: { color: 'var(--color-brand-700)' } }, [String(value)]),
        ])
      );
    }

    const card = el('div', { style: { marginBottom: '1.25rem' } }, [
      el('h3', {}, [`Authorized Offer #${offerId}`]),
      el('p', { className: 'text-muted', style: { fontSize: '0.875rem' } }, [
        'Decrypted on the fly. Only the fields authorized by the candidate are shown below.',
      ]),
      kvGrid,
    ]);

    const securityNotice = el('div', {
      className: 'card',
      style: { backgroundColor: 'var(--color-surface-raised)', fontSize: '0.85rem', marginBottom: 0 }
    }, [
      el('strong', {}, ['🛡️ Cryptographic Access Controls']),
      el('p', { style: { margin: '0.35rem 0 0 0' } }, [
        'Unapproved fields, personal contacts, raw documents, and hashes are cryptographically restricted and never transmitted.',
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
