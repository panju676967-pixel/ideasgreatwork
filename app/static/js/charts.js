/**
 * OFFERtrust CSP-Safe SVG & DOM Data Visualization Utilities
 * Pure DOM/SVG construction without external dependencies or inline scripts.
 */
import { el, clearChildren } from './ui.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs = {}, children = []) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== null && v !== undefined) {
      node.setAttribute(k, String(v));
    }
  }
  for (const c of children) {
    if (c) node.appendChild(c);
  }
  return node;
}

/**
 * Render an accessible SVG Donut Chart with legend inside a container.
 * @param {HTMLElement} container
 * @param {Object} config - { title, centerValue, centerLabel, segments: [{ label, value, color }] }
 */
export function renderDonutChart(container, config) {
  if (!container) return;
  const { centerValue = '0', centerLabel = 'Total', segments = [] } = config;
  const total = segments.reduce((sum, s) => sum + (s.value || 0), 0);

  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const svg = svgEl('svg', {
    viewBox: '0 0 120 120',
    class: 'donut-svg',
    role: 'img',
    'aria-label': `${centerLabel}: ${centerValue}. ${segments.map(s => `${s.label}: ${s.value}`).join(', ')}`,
  });

  // Base track circle
  svg.appendChild(svgEl('circle', {
    cx: '60',
    cy: '60',
    r: String(radius),
    fill: 'none',
    stroke: '#eef4ff',
    'stroke-width': '16',
  }));

  if (total > 0) {
    let offset = 0;
    for (const seg of segments) {
      if (!seg.value || seg.value <= 0) continue;
      const frac = seg.value / total;
      const dashLen = frac * circumference;
      const gap = Math.max(0, circumference - dashLen);

      svg.appendChild(svgEl('circle', {
        cx: '60',
        cy: '60',
        r: String(radius),
        fill: 'none',
        stroke: seg.color,
        'stroke-width': '16',
        'stroke-dasharray': `${dashLen.toFixed(2)} ${gap.toFixed(2)}`,
        'stroke-dashoffset': String(-offset.toFixed(2)),
        transform: 'rotate(-90 60 60)',
        'stroke-linecap': segments.filter(s => s.value > 0).length > 1 ? 'butt' : 'round',
      }));
      offset += dashLen;
    }
  }

  const valText = svgEl('text', {
    x: '60',
    y: '58',
    'text-anchor': 'middle',
    fill: '#0e1b3d',
    'font-size': '18',
    'font-weight': '800',
    'font-family': 'var(--font-family-display)',
  });
  valText.textContent = String(centerValue);
  svg.appendChild(valText);

  const lblText = svgEl('text', {
    x: '60',
    y: '74',
    'text-anchor': 'middle',
    fill: '#334155',
    'font-size': '9',
    'font-weight': '700',
    'font-family': 'var(--font-family-base)',
  });
  lblText.textContent = String(centerLabel).toUpperCase();
  svg.appendChild(lblText);

  const legend = el('ul', { className: 'chart-legend', role: 'list' },
    segments.map(seg => {
      const pct = total > 0 ? Math.round((seg.value / total) * 100) : 0;
      return el('li', { className: 'chart-legend-item' }, [
        el('span', { className: 'chart-legend-left' }, [
          el('span', { className: 'legend-dot', style: { backgroundColor: seg.color }, 'aria-hidden': 'true' }),
          el('span', {}, [seg.label]),
        ]),
        el('span', { className: 'tabular-nums', style: { fontWeight: '700', color: 'var(--color-ink)' } }, [
          `${seg.value} (${pct}%)`,
        ]),
      ]);
    })
  );

  const wrap = el('div', { className: 'donut-wrap' }, [svg, legend]);
  clearChildren(container);
  container.appendChild(wrap);
}

/**
 * Render an accessible SVG Vertical Bar Chart for numeric series (e.g. Trust Scores across items).
 * @param {HTMLElement} container
 * @param {Array<{ label: string, value: number, color: string }>} items
 * @param {number} maxVal
 */
export function renderVerticalBarChart(container, items = [], maxVal = 100) {
  if (!container) return;
  clearChildren(container);

  if (!items || items.length === 0) {
    container.appendChild(el('p', { className: 'text-muted', style: { fontSize: '0.85rem', margin: 0 } }, [
      'Data visualization will appear once records are available.',
    ]));
    return;
  }

  const slice = items.slice(0, 8);
  const width = 420;
  const height = 165;
  const padLeft = 28;
  const padBottom = 28;
  const padTop = 18;
  const plotW = width - padLeft - 12;
  const plotH = height - padTop - padBottom;
  const slotW = plotW / slice.length;
  const barW = Math.min(34, Math.max(14, slotW * 0.56));

  const svg = svgEl('svg', {
    viewBox: `0 0 ${width} ${height}`,
    class: 'bar-chart-svg',
    role: 'img',
    'aria-label': `Comparison chart: ${slice.map(i => `${i.label} ${i.value}`).join(', ')}`,
  });

  // Subtle horizontal reference gridlines (0, 50, 100)
  [0, 0.5, 1].forEach(frac => {
    const y = padTop + plotH * (1 - frac);
    svg.appendChild(svgEl('line', {
      x1: String(padLeft),
      y1: String(y.toFixed(1)),
      x2: String(width - 8),
      y2: String(y.toFixed(1)),
      stroke: 'rgba(31, 54, 176, 0.1)',
      'stroke-dasharray': frac === 0 ? 'none' : '3 3',
    }));

    const tick = svgEl('text', {
      x: String(padLeft - 5),
      y: String((y + 3).toFixed(1)),
      'text-anchor': 'end',
      fill: '#475569',
      'font-size': '9',
      'font-weight': '600',
    });
    tick.textContent = String(Math.round(maxVal * frac));
    svg.appendChild(tick);
  });

  slice.forEach((item, idx) => {
    const clamped = Math.max(0, Math.min(maxVal, item.value || 0));
    const barH = Math.max(3, (clamped / maxVal) * plotH);
    const x = padLeft + idx * slotW + (slotW - barW) / 2;
    const y = padTop + plotH - barH;

    svg.appendChild(svgEl('rect', {
      x: String(x.toFixed(1)),
      y: String(y.toFixed(1)),
      width: String(barW.toFixed(1)),
      height: String(barH.toFixed(1)),
      rx: '5',
      fill: item.color || '#1f36b0',
    }));

    const valNode = svgEl('text', {
      x: String((x + barW / 2).toFixed(1)),
      y: String((y - 4).toFixed(1)),
      'text-anchor': 'middle',
      fill: '#0e1b3d',
      'font-size': '9.5',
      'font-weight': '800',
    });
    valNode.textContent = String(Math.round(clamped));
    svg.appendChild(valNode);

    const shortLabel = item.label.length > 9 ? `${item.label.slice(0, 8)}…` : item.label;
    const lblNode = svgEl('text', {
      x: String((x + barW / 2).toFixed(1)),
      y: String(height - 8),
      'text-anchor': 'middle',
      fill: '#334155',
      'font-size': '9',
      'font-weight': '600',
    });
    lblNode.textContent = shortLabel;
    svg.appendChild(lblNode);
  });

  container.appendChild(svg);
}

/**
 * Render horizontal proportion bars for categorical counts (e.g. signals, disclosed fields, entity types).
 * @param {HTMLElement} container
 * @param {Array<{ label: string, value: number, max?: number, color?: string, suffix?: string }>} rows
 */
export function renderHorizontalBreakdown(container, rows = []) {
  if (!container) return;
  clearChildren(container);

  if (!rows || rows.length === 0) {
    container.appendChild(el('p', { className: 'text-muted', style: { fontSize: '0.85rem', margin: 0 } }, [
      'No breakdown metrics available yet.',
    ]));
    return;
  }

  const maxTotal = Math.max(1, ...rows.map(r => r.max ?? r.value ?? 0));
  const list = el('div', { className: 'hbar-list' });

  for (const row of rows) {
    const denom = row.max || maxTotal;
    const pct = Math.max(0, Math.min(100, Math.round(((row.value || 0) / denom) * 100)));

    list.appendChild(
      el('div', { className: 'hbar-row' }, [
        el('div', { className: 'hbar-head' }, [
          el('span', {}, [row.label]),
          el('span', { className: 'tabular-nums text-muted' }, [
            row.suffix ? `${row.value} ${row.suffix}` : String(row.value),
          ]),
        ]),
        el('div', { className: 'hbar-track', 'aria-hidden': 'true' }, [
          el('div', {
            className: 'hbar-fill',
            style: {
              width: `${pct}%`,
              background: row.color || 'linear-gradient(90deg, #1f36b0, #2a43c4)',
            },
          }),
        ]),
      ])
    );
  }

  container.appendChild(list);
}
