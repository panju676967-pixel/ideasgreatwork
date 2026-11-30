/**
 * Public Blacklist Registry Logic (blacklist.html)
 */
import { api } from './api.js';
import { initNav, getCurrentUser } from './auth.js';
import { el, replaceChildrenAtomic, announce, openDetailPanel, closeDetailPanel } from './ui.js';
import { renderDonutChart, renderHorizontalBreakdown } from './charts.js';

let currentPage = 1;
const pageSize = 15;
let totalPages = 1;
let loadedEntries = [];
let activeEntityType = '';

document.addEventListener('DOMContentLoaded', () => {
  initNav();
  setupPagination();
  setupAppealModal();
  setupFilters();
  loadBlacklist(currentPage);
});

function setupFilters() {
  const searchInput = document.getElementById('blacklist-search');
  if (searchInput) searchInput.addEventListener('input', renderBlacklistCards);

  const tabs = document.querySelectorAll('[data-bl-type]');
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      activeEntityType = (tab.getAttribute('data-bl-type') || '').toLowerCase();
      tabs.forEach(t => {
        const active = t === tab;
        t.classList.toggle('active', active);
        t.setAttribute('aria-pressed', String(active));
      });
      renderBlacklistCards();
    });
  });
}

function updateBlacklistCharts(entries, totalCount) {
  const typeChartEl = document.getElementById('bl-type-chart');
  const evChartEl = document.getElementById('bl-evidence-chart');

  const counts = { organization: 0, domain: 0, email: 0, recruiter: 0, phone: 0 };
  const evCounts = { organization: 0, domain: 0, email: 0, recruiter: 0, phone: 0 };

  entries.forEach(e => {
    const t = (e.entity_type || 'organization').toLowerCase();
    counts[t] = (counts[t] || 0) + 1;
    evCounts[t] = (evCounts[t] || 0) + (e.evidence_count || 1);
  });

  if (typeChartEl) {
    renderDonutChart(typeChartEl, {
      centerValue: totalCount ?? entries.length,
      centerLabel: 'Listed',
      segments: [
        { label: 'Organizations', value: counts.organization, color: '#1f36b0' },
        { label: 'Domains', value: counts.domain, color: '#be123c' },
        { label: 'Emails', value: counts.email, color: '#b45309' },
        { label: 'Recruiters / Phone', value: counts.recruiter + counts.phone, color: '#4c38c2' },
      ],
    });
  }

  if (evChartEl) {
    const maxEv = Math.max(1, ...Object.values(evCounts));
    renderHorizontalBreakdown(evChartEl, [
      { label: 'Organization Proof Files', value: evCounts.organization, max: maxEv, color: '#1f36b0', suffix: 'files' },
      { label: 'Domain Spoof Proof Files', value: evCounts.domain, max: maxEv, color: '#be123c', suffix: 'files' },
      { label: 'Email Header Proof Files', value: evCounts.email, max: maxEv, color: '#b45309', suffix: 'files' },
      { label: 'Recruiter / Phone Proof', value: evCounts.recruiter + evCounts.phone, max: maxEv, color: '#4c38c2', suffix: 'files' },
    ]);
  }
}

async function loadBlacklist(page = 1) {
  const listEl = document.getElementById('blacklist-card-list');
  const pageIndicator = document.getElementById('page-indicator');
  const prevBtn = document.getElementById('prev-page-btn');
  const nextBtn = document.getElementById('next-page-btn');
  const kpiTotal = document.getElementById('bl-kpi-total');

  if (!listEl) return;
  announce(`Loading blacklist page ${page}...`);

  try {
    const res = await api.get(`/api/blacklist?page=${page}&page_size=${pageSize}`);
    loadedEntries = res.items || [];
    currentPage = res.page;
    totalPages = res.total_pages || 1;

    if (kpiTotal) kpiTotal.textContent = String(res.total ?? loadedEntries.length);

    if (pageIndicator) {
      pageIndicator.textContent = `Page ${currentPage} of ${totalPages} (${res.total} total)`;
    }
    if (prevBtn) prevBtn.disabled = (currentPage <= 1);
    if (nextBtn) nextBtn.disabled = (currentPage >= totalPages);

    updateBlacklistCharts(loadedEntries, res.total);
    renderBlacklistCards();
    announce(`Loaded ${loadedEntries.length} active blacklist entries on page ${currentPage}.`);
  } catch (err) {
    announce(`Failed to load blacklist: ${err.message}`);
  }
}

function renderBlacklistCards() {
  const listEl = document.getElementById('blacklist-card-list');
  const emptyState = document.getElementById('blacklist-empty-state');
  const query = (document.getElementById('blacklist-search')?.value || '').trim().toLowerCase();

  if (!listEl) return;

  const filtered = loadedEntries.filter(e => {
    const matchesType = !activeEntityType || (e.entity_type || '').toLowerCase() === activeEntityType;
    const hay = `${e.entity_type || ''} ${e.identifier || ''} ${e.reason || ''}`.toLowerCase();
    const matchesQuery = !query || hay.includes(query);
    return matchesType && matchesQuery;
  });

  if (filtered.length === 0) {
    replaceChildrenAtomic(listEl, []);
    if (emptyState) emptyState.style.display = 'block';
    return;
  }

  if (emptyState) emptyState.style.display = 'none';

  const cards = filtered.map(e =>
    el('article', { className: 'record-card tone-border-fake', role: 'listitem' }, [
      el('div', { className: 'record-card-layout cols-3' }, [
        el('div', { className: 'record-primary' }, [
          el('span', { className: 'record-icon-badge', style: { backgroundColor: 'var(--color-danger-bg)', color: 'var(--color-danger)' }, 'aria-hidden': 'true' }, ['🚫']),
          el('div', { className: 'record-title-group' }, [
            el('div', { style: { display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' } }, [
              el('span', { className: 'mono-code' }, [e.identifier]),
              el('span', { className: 'badge', style: { textTransform: 'capitalize' } }, [e.entity_type]),
            ]),
            el('div', { className: 'record-subtitle', style: { marginTop: '0.25rem', color: 'var(--color-ink)' } }, [
              e.reason,
            ]),
          ]),
        ]),

        el('div', { className: 'record-meta-cluster' }, [
          el('span', { className: 'badge badge-evidence' }, [
            el('span', { 'aria-hidden': 'true' }, ['✔']),
            `Evidence (${e.evidence_count} file${e.evidence_count > 1 ? 's' : ''})`,
          ]),
          el('span', { className: 'text-muted tabular-nums', style: { fontSize: '0.78rem' } }, [
            `Listed ${new Date(e.added_at || e.created_at).toLocaleDateString()}`,
          ]),
        ]),

        el('div', { className: 'record-actions' }, [
          el('button', {
            type: 'button',
            className: 'btn btn-outline btn-sm',
            'aria-label': `Submit an appeal for entry ${e.identifier}`,
            onClick: (evt) => openAppealModal(e, evt.currentTarget),
          }, ['Appeal']),
        ]),
      ]),
    ])
  );

  replaceChildrenAtomic(listEl, cards);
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

  if (title) title.textContent = `Appeal Entry: ${entry.identifier}`;
  if (statusMsg) statusMsg.style.display = 'none';

  openDetailPanel(panel, triggerEl);
}
