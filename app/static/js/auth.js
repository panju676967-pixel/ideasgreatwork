/**
 * OFFERtrust Authentication & Left Sidebar Navigation
 * Handles session discovery, zero-flicker cached sidebar rendering with icons & labels,
 * role guards, mobile drawer controls, and demo access.
 */

import { api } from './api.js';
import { el, replaceChildrenAtomic, announce, normalizeDisplayName } from './ui.js';

const USER_CACHE_KEY = 'offertrust_nav_user';
const SVG_NS = 'http://www.w3.org/2000/svg';

let cachedUser = null;
let lastRenderedSignature = null;

function readSessionUserCache() {
  try {
    const raw = sessionStorage.getItem(USER_CACHE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function writeSessionUserCache(user) {
  try {
    if (user) {
      sessionStorage.setItem(USER_CACHE_KEY, JSON.stringify({
        id: user.id,
        email: user.email,
        full_name: user.full_name,
        role: user.role,
        company_name: user.company_name,
      }));
    } else {
      sessionStorage.removeItem(USER_CACHE_KEY);
    }
  } catch {
    // Ignore storage errors
  }
}

export async function getCurrentUser() {
  if (cachedUser) return cachedUser;
  try {
    cachedUser = await api.get('/api/auth/me');
    writeSessionUserCache(cachedUser);
    return cachedUser;
  } catch {
    cachedUser = null;
    writeSessionUserCache(null);
    return null;
  }
}

export async function logout() {
  try {
    await api.post('/api/auth/logout');
  } catch (err) {
    console.warn('Logout API error:', err);
  } finally {
    cachedUser = null;
    writeSessionUserCache(null);
    announce('You have been signed out.');
    window.location.href = '/index.html';
  }
}

export async function demoLogin(role) {
  try {
    const user = await api.post(`/api/auth/demo/${role}`);
    if (user && user.role) writeSessionUserCache(user);
    announce(`Signed in as sample ${role}. Redirecting...`);

    if (role === 'candidate') {
      window.location.href = '/candidate.html';
    } else if (role === 'hr' || role === 'company_admin') {
      window.location.href = '/hr.html';
    } else if (role === 'admin') {
      window.location.href = '/admin.html';
    } else {
      window.location.href = '/index.html';
    }
  } catch (err) {
    announce(`Quick access sign-in failed: ${err.message}`);
    alert(`Quick access sign-in failed: ${err.message}`);
  }
}

export async function requireAuth(allowedRoles = []) {
  const user = await getCurrentUser();
  if (!user) {
    window.location.href = `/login.html?redirect=${encodeURIComponent(window.location.pathname)}`;
    return null;
  }

  if (allowedRoles.length > 0 && !allowedRoles.includes(user.role)) {
    announce('Unauthorized access. Redirecting...');
    window.location.href = '/index.html';
    return null;
  }

  return user;
}

function getInitials(nameOrEmail) {
  const str = (nameOrEmail || 'U').trim();
  const parts = str.split(/\s+/);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return str.slice(0, 2).toUpperCase();
}

function makeNavIcon(name) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('width', '18');
  svg.setAttribute('height', '18');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.1');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');

  const paths = {
    overview: [
      { tag: 'rect', attrs: { width: '7', height: '9', x: '3', y: '3', rx: '1' } },
      { tag: 'rect', attrs: { width: '7', height: '5', x: '14', y: '3', rx: '1' } },
      { tag: 'rect', attrs: { width: '7', height: '9', x: '14', y: '12', rx: '1' } },
      { tag: 'rect', attrs: { width: '7', height: '5', x: '3', y: '16', rx: '1' } },
    ],
    blacklist: [
      { tag: 'path', attrs: { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10' } },
      { tag: 'path', attrs: { d: 'm15 9-6 6' } },
      { tag: 'path', attrs: { d: 'm9 9 6 6' } },
    ],
    vault: [
      { tag: 'path', attrs: { d: 'M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z' } },
      { tag: 'path', attrs: { d: 'M14 2v4a2 2 0 0 0 2 2h4' } },
      { tag: 'path', attrs: { d: 'm9 15 2 2 4-4' } },
    ],
    queue: [
      { tag: 'path', attrs: { d: 'M9 11l3 3L22 4' } },
      { tag: 'path', attrs: { d: 'M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11' } },
    ],
    governance: [
      { tag: 'path', attrs: { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10' } },
      { tag: 'path', attrs: { d: 'm9 12 2 2 4-4' } },
    ],
    shared: [
      { tag: 'path', attrs: { d: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2' } },
      { tag: 'circle', attrs: { cx: '9', cy: '7', r: '4' } },
      { tag: 'path', attrs: { d: 'M22 21v-2a4 4 0 0 0-3-3.87' } },
      { tag: 'path', attrs: { d: 'M16 3.13a4 4 0 0 1 0 7.75' } },
    ],
    report: [
      { tag: 'path', attrs: { d: 'm21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z' } },
      { tag: 'path', attrs: { d: 'M12 9v4' } },
      { tag: 'path', attrs: { d: 'M12 17h.01' } },
    ],
    login: [
      { tag: 'path', attrs: { d: 'M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4' } },
      { tag: 'polyline', attrs: { points: '10 17 15 12 10 7' } },
      { tag: 'line', attrs: { x1: '15', x2: '3', y1: '12', y2: '12' } },
    ],
  };

  for (const spec of (paths[name] || paths.overview)) {
    const shape = document.createElementNS(SVG_NS, spec.tag);
    for (const [k, v] of Object.entries(spec.attrs)) {
      shape.setAttribute(k, v);
    }
    svg.appendChild(shape);
  }

  return el('span', { className: 'nav-link-icon', 'aria-hidden': 'true' }, [svg]);
}

function setupSidebarDrawer() {
  const sidebar = document.getElementById('site-sidebar');
  const toggleBtn = document.getElementById('sidebar-toggle-btn');
  const closeBtn = document.getElementById('sidebar-close-btn');
  const backdrop = document.getElementById('sidebar-backdrop');
  if (!sidebar || sidebar.dataset.drawerBound === '1') return;
  sidebar.dataset.drawerBound = '1';

  const closeSidebar = () => {
    sidebar.classList.remove('open');
    if (backdrop) backdrop.classList.remove('active');
    if (toggleBtn) toggleBtn.setAttribute('aria-expanded', 'false');
  };

  const openSidebar = () => {
    sidebar.classList.add('open');
    if (backdrop) backdrop.classList.add('active');
    if (toggleBtn) toggleBtn.setAttribute('aria-expanded', 'true');
  };

  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      if (sidebar.classList.contains('open')) {
        closeSidebar();
      } else {
        openSidebar();
      }
    });
  }
  if (closeBtn) closeBtn.addEventListener('click', closeSidebar);
  if (backdrop) backdrop.addEventListener('click', closeSidebar);

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && sidebar.classList.contains('open')) {
      closeSidebar();
    }
  });
}

function renderNavContents(navContainer, user) {
  const currentPath = window.location.pathname;
  const sig = `${currentPath}::${user ? `${user.email}:${user.role}` : 'anon'}`;
  if (lastRenderedSignature === sig) return;
  lastRenderedSignature = sig;

  const makeLink = (href, label, iconName, matchPaths) => {
    const isActive = matchPaths.some((p) => currentPath === p || currentPath.endsWith(p));
    return el('li', {}, [
      el('a', {
        href,
        className: 'nav-link',
        'aria-current': isActive ? 'page' : undefined,
      }, [
        makeNavIcon(iconName),
        el('span', { className: 'nav-link-text' }, [label]),
      ]),
    ]);
  };

  const primaryList = el('ul', { className: 'nav-menu', role: 'list' });
  primaryList.appendChild(makeLink('/index.html', 'Overview', 'overview', ['/', 'index.html']));
  primaryList.appendChild(makeLink('/blacklist.html', 'Fraud Blacklist', 'blacklist', ['blacklist.html', '/blacklist']));

  if (user) {
    if (user.role === 'candidate') {
      primaryList.appendChild(makeLink('/candidate.html', 'Offer Vault', 'vault', ['candidate.html', '/candidate']));
    }
    if (user.role === 'hr' || user.role === 'company_admin') {
      primaryList.appendChild(makeLink('/hr.html', 'Verification Queue', 'queue', ['hr.html', '/hr']));
    }
    if (user.role === 'admin') {
      primaryList.appendChild(makeLink('/admin.html', 'Governance', 'governance', ['admin.html', '/admin']));
    }

    primaryList.appendChild(makeLink('/shared.html', 'Shared Offers', 'shared', ['shared.html', '/shared']));
    primaryList.appendChild(makeLink('/report.html', 'Report Fraud', 'report', ['report.html', '/report']));
  }

  const navSection = el('div', {}, [
    el('div', { className: 'sidebar-section-label' }, ['Workspace']),
    primaryList,
  ]);

  const footerSection = el('div', { className: 'sidebar-footer' });

  if (user) {
    const displayName = normalizeDisplayName(user.full_name, user.email);
    const roleLabel = (user.role || '').replace('_', ' ');
    footerSection.appendChild(
      el('div', { className: 'nav-user-pill' }, [
        el('span', { className: 'nav-avatar', 'aria-hidden': 'true' }, [getInitials(displayName)]),
        el('div', { className: 'nav-user-meta' }, [
          el('span', { className: 'nav-user-name' }, [displayName]),
          el('span', { className: 'nav-role-tag' }, [roleLabel]),
        ]),
      ])
    );

    footerSection.appendChild(
      el('button', {
        type: 'button',
        className: 'btn btn-outline btn-sm',
        style: { width: '100%' },
        onClick: logout,
      }, ['Sign Out'])
    );
  } else {
    footerSection.appendChild(
      el('div', { className: 'sidebar-auth-actions' }, [
        el('a', {
          href: '/login.html',
          className: 'nav-link',
          'aria-current': (currentPath.endsWith('login.html') || currentPath === '/login') ? 'page' : undefined,
        }, [
          makeNavIcon('login'),
          el('span', { className: 'nav-link-text' }, ['Sign In']),
        ]),
        el('a', {
          href: '/register.html',
          className: 'btn btn-primary btn-sm',
          style: { width: '100%' },
        }, ['Get Started']),
      ])
    );
  }

  replaceChildrenAtomic(navContainer, [navSection, footerSection]);
}

export async function initNav() {
  setupSidebarDrawer();
  const navContainer = document.getElementById('main-nav');
  if (!navContainer) return;

  // Render synchronously from session cache first to eliminate flicker on page switches
  const cached = readSessionUserCache();
  renderNavContents(navContainer, cached);

  // Silently verify live session and update only if changed
  const liveUser = await getCurrentUser();
  renderNavContents(navContainer, liveUser);
}
