/**
 * Fraud Report Submission Logic (report.html)
 */
import { api } from './api.js';
import { initNav, requireAuth } from './auth.js';
import { announce, showErrorSummary, clearErrorSummary } from './ui.js';

document.addEventListener('DOMContentLoaded', async () => {
  await initNav();
  const user = await requireAuth();
  if (!user) return;

  setupCharacterCounter();
  setupReportForm();
});

function setupCharacterCounter() {
  const desc = document.getElementById('report-description');
  const counter = document.getElementById('char-count');
  if (!desc || !counter) return;

  desc.addEventListener('input', () => {
    const len = desc.value.trim().length;
    counter.textContent = `${len} / 2000 characters (minimum 20)`;
    if (len < 20 || len > 2000) {
      counter.style.color = 'var(--color-danger)';
    } else {
      counter.style.color = 'var(--color-text-muted)';
    }
  });
}

function setupReportForm() {
  const form = document.getElementById('fraud-report-form');
  const errorContainer = document.getElementById('report-error-summary');
  const successBox = document.getElementById('report-success-box');

  if (!form) return;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearErrorSummary(errorContainer);
    if (successBox) successBox.style.display = 'none';

    const targetTypeInput = form.querySelector('input[name="target_type"]:checked');
    const targetIdInput = document.getElementById('target-id');
    const reasonInput = document.getElementById('report-reason');
    const descInput = document.getElementById('report-description');
    const evidenceFileInput = document.getElementById('evidence-file-input');

    const targetType = targetTypeInput ? targetTypeInput.value : 'offer';
    const targetId = parseInt(targetIdInput.value, 10);
    const reason = reasonInput.value.trim();
    const description = descInput.value.trim();

    const clientErrors = [];
    if (!targetId || isNaN(targetId) || targetId <= 0) {
      clientErrors.push('Please enter a valid numeric target ID.');
    }
    if (!reason) {
      clientErrors.push('Please specify a summary reason for this report.');
    }
    if (description.length < 20) {
      clientErrors.push('Report description must be at least 20 characters long.');
    } else if (description.length > 2000) {
      clientErrors.push('Report description cannot exceed 2000 characters.');
    }

    if (clientErrors.length > 0) {
      showErrorSummary(errorContainer, clientErrors);
      return;
    }

    const submitBtn = document.getElementById('report-submit-btn');
    submitBtn.disabled = true;
    submitBtn.textContent = 'Submitting report...';
    announce('Submitting fraud report and validating evidence...');

    const formData = new FormData();
    formData.append('target_type', targetType);
    formData.append('target_id', String(targetId));
    formData.append('reason', reason);
    formData.append('description', description);

    if (evidenceFileInput && evidenceFileInput.files && evidenceFileInput.files.length > 0) {
      formData.append('evidence_file', evidenceFileInput.files[0]);
    }

    try {
      const res = await api.postForm('/api/reports', formData);
      announce(`Report #${res.id} submitted successfully.`);

      if (successBox) {
        successBox.style.display = 'block';
        successBox.textContent = `✔ Report #${res.id} submitted successfully. Platform administrators will review the evidence and take action.`;
        successBox.setAttribute('tabindex', '-1');
        successBox.focus();
      }

      form.reset();
      const counter = document.getElementById('char-count');
      if (counter) counter.textContent = '0 / 2000 characters (minimum 20)';
    } catch (err) {
      showErrorSummary(errorContainer, [err.message]);
      announce(`Report submission failed: ${err.message}`);
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Submit Fraud Report';
    }
  });
}
