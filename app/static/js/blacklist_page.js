/**
 * Public Blacklist Registry Logic (blacklist.html)
 */
import { api } from './api.js';
import { initNav, getCurrentUser } from './auth.js';
import { el, clearChildren, announce, openDetailPanel, closeDetailPanel } from './ui.js';

let currentPage = 1;
const pageSize = 15;
let totalPages = 1;

document.addEventListener('DOMContentLoaded', async () => {
  await initNav();
  setupPagination();
  setupAppealModal();
  loadBlacklist(currentPage);
});

async function loadBlacklist(page = 1) {
  const tableBody = document.getElementById('blacklist-table-body');
  const emptyState = document.getElementById('blacklist-empty-state');
  const pageIndicator = document.getElementById('page-indicator');
  const prevBtn = document.getElementById('prev-page-btn');
  const nextBtn = document.getElementById('next-page-btn');

  if (!tableBody) return;
  clearChildren(tableBody);
  announce(`Loading blacklist page ${page}...`);

  try {
    const res = await api.get(`/api/blacklist?page=${page}&page_size=${pageSize}`);
    const entries = res.items || [];
    currentPage = res.page;
    totalPages = res.total_pages || 1;

    if (pageIndicator) {
      pageIndicator.textContent = `Page ${currentPage} of ${totalPages} (Total: ${res.total})`;
    }
    if (prevBtn) prevBtn.disabled = (currentPage <= 1);
    if (nextBtn) nextBtn.disabled = (currentPage >= totalPages);

    if (entries.length === 0) {
      if (emptyState) emptyState.style.display = 'block';
      return;
    }

    if (emptyState) emptyState.style.display = 'none';

    entries.forEach(e => {
      const tr = el('tr', {}, [
        el('th', { scope: 'row' }, [
          el('span', { style: { textTransform: 'capitalize', fontWeight: '700' } }, [e.entity_type]),
        ]),
        el('td', { style: { fontFamily: 'var(--font-family-mono)', fontWeight: '600' } }, [e.identifier]),
        el('td', {}, [e.reason]),
        el('td', {}, [
          el('span', { className: 'badge badge-evidence' }, [
            el('span', { 'aria-hidden': 'true' }, ['✔']),
            `Evidence-backed (${e.evidence_count} file${e.evidence_count > 1 ? 's' : ''})`,
          ]),
        ]),
        el('td', {}, [new Date(e.added_at || e.created_at).toLocaleDateString()]),
        el('td', {}, [
          el('button', {
            type: 'button',
            className: 'btn btn-outline',
            style: { minHeight: '36px', padding: '0.25rem 0.5rem', fontSize: '0.875rem' },
            'aria-label': `Submit an appeal for entry ${e.identifier}`,
            onClick: (evt) => openAppealModal(e, evt.currentTarget),
          }, ['Appeal']),
        ]),
      ]);

      tableBody.appendChild(tr);
    });

    announce(`Loaded ${entries.length} active blacklist entries on page ${currentPage}.`);
  } catch (err) {
    announce(`Failed to load blacklist: ${err.message}`);
  }
}

function setupPagination() {
  const prevBtn = document.getElementById('prev-page-btn');
  const nextBtn = document.getElementById('next-page-btn');

  if (prevBtn) {
    prevBtn.addEventListener('click', () => {
      if (currentPage > 1) {
        loadBlacklist(currentPage - 1);
      }
    });
  }

  if (nextBtn) {
    nextBtn.addEventListener('click', () => {
      if (currentPage < totalPages) {
        loadBlacklist(currentPage + 1);
      }
    });
  }
}

let activeAppealEntry = null;

function setupAppealModal() {
  const panel = document.getElementById('appeal-panel');
  const closeBtn = document.getElementById('appeal-panel-close');
  const overlay = document.getElementById('panel-overlay');
  const form = document.getElementById('appeal-form');
  const statusMsg = document.getElementById('appeal-status-msg');

  if (closeBtn) closeBtn.addEventListener('click', () => closeDetailPanel(panel));
  if (overlay) overlay.addEventListener('click', () => closeDetailPanel(panel));

  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!activeAppealEntry) return;

      const user = await getCurrentUser();
      if (!user) {
        alert('You must be signed in to submit a formal appeal.');
        window.location.href = '/login.html?redirect=/blacklist.html';
        return;
      }

      const noteInput = document.getElementById('appeal-note');
      const note = noteInput.value.trim();

      if (note.length < 10) {
        alert('Appeal explanation must be at least 10 characters long.');
        return;
      }

      const submitBtn = document.getElementById('submit-appeal-btn');
      submitBtn.disabled = true;

      try {
        await api.post(`/api/blacklist/${activeAppealEntry.id}/appeal`, {
          appeal_note: note,
        });

        if (statusMsg) {
          statusMsg.textContent = '✔ Appeal submitted successfully! The entry status has been updated to under_appeal for administrator review.';
          statusMsg.style.display = 'block';
        }
        form.reset();
        announce('Appeal submitted successfully.');
      } catch (err) {
        alert(`Appeal submission failed: ${err.message}`);
      } finally {
        submitBtn.disabled = false;
      }
    });
  }
}

function openAppealModal(entry, triggerEl) {
  activeAppealEntry = entry;
  const panel = document.getElementById('appeal-panel');
  const title = document.getElementById('appeal-entry-title');
  const statusMsg = document.getElementById('appeal-status-msg');

  if (title) title.textContent = `Appeal Contested Entry: ${entry.identifier}`;
  if (statusMsg) statusMsg.style.display = 'none';

  openDetailPanel(panel, triggerEl);
}
