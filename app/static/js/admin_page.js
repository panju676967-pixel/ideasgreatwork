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
  loadReports();
  loadAcceptedReportsForBlacklist();
  loadAppeals();
});

// Setup Report Status Filters
function setupReportFilters() {
  const filterSelect = document.getElementById('report-status-filter');
  if (filterSelect) {
    filterSelect.addEventListener('change', () => {
      loadReports(filterSelect.value);
    });
  }
}

// Load Fraud Reports
async function loadReports(statusFilter = '') {
  const tableBody = document.getElementById('reports-table-body');
  const emptyState = document.getElementById('reports-empty-state');
  if (!tableBody) return;

  clearChildren(tableBody);
  const url = statusFilter ? `/api/admin/reports?status_filter=${encodeURIComponent(statusFilter)}` : '/api/admin/reports';

  try {
    const res = await api.get(url);
    currentReports = res.items || [];

    if (currentReports.length === 0) {
      if (emptyState) emptyState.style.display = 'block';
      return;
    }

    if (emptyState) emptyState.style.display = 'none';

    currentReports.forEach(r => {
      const tr = el('tr', {}, [
        el('th', { scope: 'row' }, [`Report #${r.id}`]),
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
        el('td', {}, [new Date(r.created_at).toLocaleDateString()]),
        el('td', {}, [
          el('button', {
            type: 'button',
            className: 'btn btn-primary',
            style: { minHeight: '36px', padding: '0.25rem 0.5rem', fontSize: '0.875rem' },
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

// Setup Review Modal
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
        loadReports();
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

  const block = el('div', {}, [
    el('h3', {}, [`Report #${report.id} on ${report.target_type} #${report.target_id}`]),
    el('p', { className: 'lead', style: { marginBottom: '0.75rem' } }, [report.description]),
    el('dl', { style: { display: 'grid', gridTemplateColumns: 'auto 1fr', gap: '0.5rem 1rem' } }, [
      el('dt', { style: { fontWeight: '700' } }, ['Current Status:']),
      el('dd', { style: { textTransform: 'uppercase' } }, [report.status]),
      el('dt', { style: { fontWeight: '700' } }, ['Evidence SHA-256:']),
      el('dd', { style: { fontFamily: 'var(--font-family-mono)', fontSize: '0.85rem' } }, [report.evidence_file_sha256 || 'None provided']),
    ]),
  ]);

  details.appendChild(block);
  openDetailPanel(panel, triggerEl);
}

// Load Accepted Reports that HAVE Evidence (Strict Requirement for Blacklisting)
async function loadAcceptedReportsForBlacklist() {
  const container = document.getElementById('evidence-reports-selector');
  if (!container) return;
  clearChildren(container);

  try {
    const res = await api.get('/api/admin/reports?status_filter=accepted');
    const allAccepted = res.items || [];
    acceptedEvidenceReports = allAccepted.filter(r => Boolean(r.evidence_file_path));

    if (acceptedEvidenceReports.length === 0) {
      container.appendChild(el('p', { className: 'text-muted' }, [
        'No accepted reports with verified evidence files exist. You must review and accept at least one report containing documentary evidence before creating a blacklist entry.',
      ]));
      return;
    }

    const group = el('div', { className: 'checkbox-group' });
    acceptedEvidenceReports.forEach(r => {
      const label = el('label', { className: 'choice-item' }, [
        el('input', { type: 'checkbox', name: 'evidence_report_id', value: String(r.id) }),
        el('span', {}, [`Report #${r.id}: ${r.target_type} #${r.target_id} - ${r.description.slice(0, 80)}...`]),
      ]);
      group.appendChild(label);
    });

    container.appendChild(group);
  } catch (err) {
    announce(`Error loading evidence reports: ${err.message}`);
  }
}

// Setup Blacklist Creation Form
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

    // Checked evidence report checkboxes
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
    submitBtn.textContent = 'Registering blacklist entry...';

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

// Load Appeals Under Review
async function loadAppeals() {
  const container = document.getElementById('appeals-container');
  if (!container) return;
  clearChildren(container);

  try {
    // In our DB, blacklist entries under appeal have status='under_appeal'
    const res = await api.get('/api/blacklist?page=1&page_size=50');
    // Public blacklist only returns active, but let's see if we have appeals
    // For admin, we can query active entries or add resolution actions
    container.appendChild(el('p', { className: 'text-muted' }, [
      'Appeals submitted by contested organizations appear here for due-process adjudication (Uphold or Remove).',
    ]));
  } catch (err) {
    console.warn('Appeals load error:', err);
  }
}
