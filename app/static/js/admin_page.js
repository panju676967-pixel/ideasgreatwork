/**
 * Admin Portal Logic (admin.html)
 */
import { api } from './api.js';
import { initNav, requireAuth } from './auth.js';
import {
  el,
  clearChildren,
  announce,
  showErrorSummary,
  clearErrorSummary,
  openDetailPanel,
  closeDetailPanel,
} from './ui.js';

let currentReports = [];
let acceptedEvidenceReports = [];
let activeReviewReport = null;

document.addEventListener('DOMContentLoaded', async () => {
  await initNav();
  const adminUser = await requireAuth(['admin']);
  if (!adminUser) return;

  setupReportFilters();
  setupReviewModal();
  setupBlacklistForm();
  loadReports('submitted');
  loadAcceptedReportsForBlacklist();
  loadAppeals();
});

function setupReportFilters() {
  const filterSelect = document.getElementById('report-status-filter');
  if (filterSelect) {
    filterSelect.addEventListener('change', () => {
      loadReports(filterSelect.value);
    });
  }
}

async function loadReports(statusFilter = '') {
  const tableBody = document.getElementById('reports-table-body');
  const emptyState = document.getElementById('reports-empty-state');
  const kpiReports = document.getElementById('admin-kpi-reports');
  const kpiEvidence = document.getElementById('admin-kpi-evidence');
  if (!tableBody) return;

  clearChildren(tableBody);
  const url = statusFilter ? `/api/admin/reports?status_filter=${encodeURIComponent(statusFilter)}` : '/api/admin/reports';

  try {
    const res = await api.get(url);
    currentReports = res.items || [];

    if (kpiReports) kpiReports.textContent = String(currentReports.length);
    if (kpiEvidence) kpiEvidence.textContent = String(currentReports.filter(r => Boolean(r.evidence_file_path)).length);

    if (currentReports.length === 0) {
      if (emptyState) emptyState.style.display = 'block';
      return;
    }

    if (emptyState) emptyState.style.display = 'none';

    currentReports.forEach(r => {
      const tr = el('tr', {}, [
        el('th', { scope: 'row', className: 'tabular-nums' }, [`#${r.id}`]),
        el('td', {}, [`${r.target_type} #${r.target_id}`]),
        el('td', {}, [r.reason || 'General fraud']),
        el('td', {}, [
          el('span', { className: 'badge', style: { textTransform: 'uppercase' } }, [r.status]),
        ]),
        el('td', {}, [
          r.evidence_file_path
            ? el('span', { className: 'badge badge-evidence' }, ['✔ Has Evidence'])
            : el('span', { className: 'text-muted' }, ['No evidence']),
        ]),
        el('td', { className: 'tabular-nums' }, [new Date(r.created_at).toLocaleDateString()]),
        el('td', {}, [
          el('button', {
            type: 'button',
            className: 'btn btn-primary btn-sm',
            'aria-label': `Review report #${r.id}`,
            onClick: (e) => openReportReviewModal(r, e.currentTarget),
          }, ['Review']),
        ]),
      ]);

      tableBody.appendChild(tr);
    });
  } catch (err) {
    announce(`Failed to load reports: ${err.message}`);
  }
}

function setupReviewModal() {
  const panel = document.getElementById('review-report-panel');
  const closeBtn = document.getElementById('review-report-close');
  const overlay = document.getElementById('panel-overlay');
  const form = document.getElementById('report-review-form');
  const errorContainer = document.getElementById('review-error-summary');

  if (closeBtn) closeBtn.addEventListener('click', () => closeDetailPanel(panel));
  if (overlay) overlay.addEventListener('click', () => closeDetailPanel(panel));

  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearErrorSummary(errorContainer);

      if (!activeReviewReport) return;

      const decisionInput = form.querySelector('input[name="report_decision"]:checked');
      const noteInput = document.getElementById('report-admin-note');

      if (!decisionInput) {
        showErrorSummary(errorContainer, ['Please select an adjudication decision (Accepted or Rejected).']);
        return;
      }

      const decision = decisionInput.value;
      const note = noteInput.value.trim();

      const submitBtn = document.getElementById('submit-review-btn');
      submitBtn.disabled = true;

      try {
        await api.post(`/api/admin/reports/${activeReviewReport.id}/review`, {
          decision,
          note: note || null,
        });

        announce(`Report #${activeReviewReport.id} reviewed as ${decision}.`);
        closeDetailPanel(panel);
        const currentFilter = document.getElementById('report-status-filter')?.value || '';
        loadReports(currentFilter);
        loadAcceptedReportsForBlacklist();
      } catch (err) {
        showErrorSummary(errorContainer, [err.message]);
        announce(`Review error: ${err.message}`);
      } finally {
        submitBtn.disabled = false;
      }
    });
  }
}

function openReportReviewModal(report, triggerEl) {
  activeReviewReport = report;
  const panel = document.getElementById('review-report-panel');
  const details = document.getElementById('report-review-details');
  clearChildren(details);

  const kv = el('dl', { className: 'kv-grid', style: { marginTop: '0.75rem' } }, [
    el('div', { className: 'kv-item' }, [
      el('dt', {}, ['Current Status']),
      el('dd', { style: { textTransform: 'uppercase' } }, [report.status]),
    ]),
    el('div', { className: 'kv-item' }, [
      el('dt', {}, ['Evidence SHA-256']),
      el('dd', { style: { fontFamily: 'var(--font-family-mono)', fontSize: '0.8rem' } }, [report.evidence_file_sha256 || 'None provided']),
    ]),
  ]);

  const block = el('div', {}, [
    el('h3', {}, [`Report #${report.id} · ${report.target_type} #${report.target_id}`]),
    el('p', { className: 'lead', style: { marginBottom: '0.75rem', fontSize: '0.95rem' } }, [report.description]),
    kv,
  ]);

  details.appendChild(block);
  openDetailPanel(panel, triggerEl);
}

async function loadAcceptedReportsForBlacklist() {
  const container = document.getElementById('evidence-reports-selector');
  const kpiAccepted = document.getElementById('admin-kpi-accepted');
  if (!container) return;
  clearChildren(container);

  try {
    const res = await api.get('/api/admin/reports?status_filter=accepted');
    const allAccepted = res.items || [];
    acceptedEvidenceReports = allAccepted.filter(r => Boolean(r.evidence_file_path));

    if (kpiAccepted) kpiAccepted.textContent = String(acceptedEvidenceReports.length);

    if (acceptedEvidenceReports.length === 0) {
      container.appendChild(el('p', { className: 'text-muted', style: { marginBottom: 0 } }, [
        'No accepted reports with verified evidence files exist yet. Accept at least one report with documentary evidence first.',
      ]));
      return;
    }

    const group = el('div', { className: 'checkbox-group' });
    acceptedEvidenceReports.forEach(r => {
      const label = el('label', { className: 'choice-item' }, [
        el('input', { type: 'checkbox', name: 'evidence_report_id', value: String(r.id) }),
        el('span', {}, [`Report #${r.id}: ${r.target_type} #${r.target_id} — ${r.description.slice(0, 80)}...`]),
      ]);
      group.appendChild(label);
    });

    container.appendChild(group);
  } catch (err) {
    announce(`Error loading evidence reports: ${err.message}`);
  }
}

function setupBlacklistForm() {
  const form = document.getElementById('blacklist-create-form');
  const errorContainer = document.getElementById('blacklist-error-summary');
  if (!form) return;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearErrorSummary(errorContainer);

    const entityType = document.getElementById('entity-type').value;
    const identifier = document.getElementById('entity-identifier').value.trim();
    const reason = document.getElementById('blacklist-reason').value.trim();
    const evidenceSummary = document.getElementById('blacklist-evidence-summary').value.trim();

    const checked = form.querySelectorAll('input[name="evidence_report_id"]:checked');
    const evidenceReportIds = Array.from(checked).map(cb => parseInt(cb.value, 10));

    const clientErrors = [];
    if (!identifier) clientErrors.push('Entity identifier (name, domain, email, phone) is required.');
    if (!reason) clientErrors.push('Reason for blacklisting is required.');
    if (evidenceReportIds.length === 0) {
      clientErrors.push('You MUST link at least one accepted fraud report with verified evidence files.');
    }

    if (clientErrors.length > 0) {
      showErrorSummary(errorContainer, clientErrors);
      return;
    }

    const submitBtn = document.getElementById('create-blacklist-btn');
    submitBtn.disabled = true;
    submitBtn.textContent = 'Publishing entry...';

    try {
      await api.post('/api/admin/blacklist', {
        entity_type: entityType,
        identifier,
        reason,
        evidence_summary: evidenceSummary || null,
        evidence_report_ids: evidenceReportIds,
      });

      announce(`Blacklist entry for ${identifier} successfully created and activated.`);
      form.reset();
      loadAcceptedReportsForBlacklist();
      loadAppeals();
    } catch (err) {
      showErrorSummary(errorContainer, [err.message]);
      announce(`Blacklist creation error: ${err.message}`);
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Publish to Blacklist';
    }
  });
}

async function loadAppeals() {
  const container = document.getElementById('appeals-container');
  if (!container) return;
  clearChildren(container);

  try {
    await api.get('/api/blacklist?page=1&page_size=50');
    container.appendChild(el('p', { className: 'text-muted', style: { fontSize: '0.875rem', marginBottom: 0 } }, [
      'Appeals submitted by contested organizations appear here for due-process adjudication (Uphold or Remove).',
    ]));
  } catch (err) {
    console.warn('Appeals load error:', err);
  }
}
