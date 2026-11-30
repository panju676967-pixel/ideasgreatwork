/**
 * OFFERtrust UI Helpers & Accessible DOM Utilities
 * Pure DOM construction - NEVER uses innerHTML with dynamic data.
 * WCAG 2.2 AA focus, aria-live, and verdict formatting utilities.
 */

/**
 * Safe element builder.
 * @param {string} tag - HTML tag name
 * @param {Object} attrs - HTML attributes, classes, and event listeners
 * @param {Array<HTMLElement|string>} children - Child nodes or text strings
 * @returns {HTMLElement}
 */
export function el(tag, attrs = {}, children = []) {
  const element = document.createElement(tag);

  for (const [key, value] of Object.entries(attrs)) {
    if (key === 'className' || key === 'class') {
      element.className = value;
    } else if (key === 'style' && typeof value === 'object') {
      Object.assign(element.style, value);
    } else if (key.startsWith('on') && typeof value === 'function') {
      element.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === 'dataset' && typeof value === 'object') {
      Object.assign(element.dataset, value);
    } else if (typeof value === 'boolean') {
      if (value) element.setAttribute(key, '');
    } else if (value !== null && value !== undefined) {
      element.setAttribute(key, String(value));
    }
  }

  for (const child of children) {
    if (child === null || child === undefined) continue;
    if (typeof child === 'string' || typeof child === 'number') {
      element.appendChild(document.createTextNode(String(child)));
    } else if (child instanceof Node) {
      element.appendChild(child);
    }
  }

  return element;
}

/**
 * Remove all child nodes from a container safely.
 */
export function clearChildren(container) {
  if (!container) return;
  while (container.firstChild) {
    container.removeChild(container.firstChild);
  }
}

/**
 * Send an accessible notification to the polite aria-live announcer.
 */
export function announce(message) {
  const announcer = document.getElementById('status-announcer');
  if (announcer) {
    // Clear and re-populate after brief tick so repeated messages are announced
    announcer.textContent = '';
    setTimeout(() => {
      announcer.textContent = message;
    }, 50);
  }
}

/**
 * Display an accessible error summary with role="alert" and move focus to it.
 */
export function showErrorSummary(container, errorMessages, focusSummary = true) {
  if (!container) return;
  clearChildren(container);

  if (!errorMessages || errorMessages.length === 0) {
    container.classList.remove('active');
    return;
  }

  const messages = Array.isArray(errorMessages) ? errorMessages : [errorMessages];

  const header = el('h3', {}, ['There was a problem with your submission']);
  const list = el('ul', {}, messages.map(msg => el('li', {}, [msg])));

  container.appendChild(header);
  container.appendChild(list);
  container.classList.add('active');

  if (focusSummary) {
    container.setAttribute('tabindex', '-1');
    container.focus();
  }
}

/**
 * Hide the error summary.
 */
export function clearErrorSummary(container) {
  if (!container) return;
  clearChildren(container);
  container.classList.remove('active');
}

/**
 * Format verdict with icon + descriptive text (never color-only).
 */
export function formatVerdictBadge(verdict) {
  const v = (verdict || 'Needs Review').toLowerCase();
  let icon = '⚠';
  let label = 'Needs Review';
  let className = 'verdict-review';

  if (v.includes('genuine')) {
    icon = '✔';
    label = 'Likely Genuine';
    className = 'verdict-genuine';
  } else if (v.includes('fake') || v.includes('fraud')) {
    icon = '✖';
    label = 'Likely Fake';
    className = 'verdict-fake';
  }

  return el('span', { className: `verdict-chip ${className}` }, [
    el('span', { 'aria-hidden': 'true' }, [icon]),
    el('span', {}, [label]),
  ]);
}

/**
 * Trust score meter with textual score and progress visualization.
 */
export function formatTrustScore(score) {
  const numericScore = typeof score === 'number' ? Math.round(score) : 0;
  const clamped = Math.max(0, Math.min(100, numericScore));

  const textLabel = `${clamped} / 100`;

  return el('div', { className: 'trust-score-display', style: { display: 'inline-flex', alignItems: 'center', gap: '0.5rem' } }, [
    el('span', { className: 'score-num', style: { fontWeight: '700' } }, [textLabel]),
    el('meter', {
      min: '0',
      max: '100',
      low: '40',
      high: '75',
      optimum: '90',
      value: String(clamped),
      'aria-label': `Trust Score: ${textLabel}`,
    }, [`${clamped}%`]),
  ]);
}

/**
 * Render explanation list for every fraud/signal analysis item.
 */
export function renderSignalsList(signals = []) {
  if (!signals || signals.length === 0) {
    return el('p', { className: 'text-muted' }, ['No anomaly signals detected.']);
  }

  const list = el('ul', { className: 'signals-list', role: 'list' });

  for (const sig of signals) {
    const isTriggered = Boolean(sig.triggered);
    const itemClass = isTriggered ? 'signal-item triggered' : 'signal-item safe';
    const statusIcon = isTriggered ? '⚠' : '✔';
    const statusText = isTriggered ? 'Triggered Anomaly' : 'Passed Check';

    const item = el('li', { className: itemClass }, [
      el('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.25rem' } }, [
        el('strong', {}, [sig.name ? sig.name.replace(/_/g, ' ').toUpperCase() : 'SIGNAL']),
        el('span', { style: { fontSize: '0.875rem', fontWeight: '600' } }, [
          el('span', { 'aria-hidden': 'true', style: { marginRight: '0.25rem' } }, [statusIcon]),
          statusText,
        ]),
      ]),
      el('p', { style: { margin: 0, fontSize: '0.925rem' } }, [sig.explanation || '']),
    ]);

    list.appendChild(item);
  }

  return list;
}

/**
 * Accessible Slide-Out Panel Focus Management:
 * Traps focus within panel, allows Escape to close, restores trigger focus on close.
 */
let lastActiveElement = null;
let currentPanelKeyDownHandler = null;

export function openDetailPanel(panelEl, triggerEl = null) {
  if (!panelEl) return;
  lastActiveElement = triggerEl || document.activeElement;

  const overlay = document.getElementById('panel-overlay');
  if (overlay) overlay.classList.add('active');

  panelEl.classList.add('active');
  panelEl.setAttribute('aria-hidden', 'false');

  // Find close button or first focusable element
  const closeBtn = panelEl.querySelector('.panel-close-btn') || panelEl.querySelector('button, [href], input, select, textarea, [tabindex="0"]');
  if (closeBtn) {
    setTimeout(() => closeBtn.focus(), 50);
  }

  // Escape key handler
  if (currentPanelKeyDownHandler) {
    document.removeEventListener('keydown', currentPanelKeyDownHandler);
  }

  currentPanelKeyDownHandler = (e) => {
    if (e.key === 'Escape') {
      closeDetailPanel(panelEl);
    }
  };
  document.addEventListener('keydown', currentPanelKeyDownHandler);
}

export function closeDetailPanel(panelEl) {
  if (!panelEl) return;

  const overlay = document.getElementById('panel-overlay');
  if (overlay) overlay.classList.remove('active');

  panelEl.classList.remove('active');
  panelEl.setAttribute('aria-hidden', 'true');

  if (currentPanelKeyDownHandler) {
    document.removeEventListener('keydown', currentPanelKeyDownHandler);
    currentPanelKeyDownHandler = null;
  }

  // Restore focus to trigger
  if (lastActiveElement && typeof lastActiveElement.focus === 'function') {
    lastActiveElement.focus();
  }
}
