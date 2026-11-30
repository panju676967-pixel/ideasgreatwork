/**
 * OFFERtrust Authentication & Role Navigation
 * Handles session discovery, role-based navigation rendering, guards, and demo access.
 */

import { api } from './api.js';
import { el, clearChildren, announce } from './ui.js';

let cachedUser = null;

export async function getCurrentUser() {
  if (cachedUser) return cachedUser;
  try {
    cachedUser = await api.get('/api/auth/me');
    return cachedUser;
  } catch {
    cachedUser = null;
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
    announce('You have been signed out.');
    window.location.href = '/index.html';
  }
}

export async function demoLogin(role) {
  try {
    await api.post(`/api/auth/demo/${role}`);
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

export async function initNav() {
  const navContainer = document.getElementById('main-nav');
  if (!navContainer) return;

  clearChildren(navContainer);
  const currentPath = window.location.pathname;
  const user = await getCurrentUser();

  const navList = el('ul', { className: 'nav-menu', role: 'list' });
  const pillGroup = el('div', { className: 'nav-links-group' });

  const makeLink = (href, label, matchPaths) => {
    const isActive = matchPaths.some((p) => currentPath === p || currentPath.endsWith(p));
    return el('a', {
      href,
      className: 'nav-link',
      'aria-current': isActive ? 'page' : undefined,
    }, [label]);
  };

  pillGroup.appendChild(makeLink('/index.html', 'Overview', ['/', 'index.html']));
  pillGroup.appendChild(makeLink('/blacklist.html', 'Blacklist', ['blacklist.html', '/blacklist']));

  if (user) {
    if (user.role === 'candidate') {
      pillGroup.appendChild(makeLink('/candidate.html', 'Offer Vault', ['candidate.html', '/candidate']));
    }
    if (user.role === 'hr' || user.role === 'company_admin') {
      pillGroup.appendChild(makeLink('/hr.html', 'Verification Queue', ['hr.html', '/hr']));
    }
    if (user.role === 'admin') {
      pillGroup.appendChild(makeLink('/admin.html', 'Governance', ['admin.html', '/admin']));
    }

    pillGroup.appendChild(makeLink('/shared.html', 'Shared', ['shared.html', '/shared']));
    pillGroup.appendChild(makeLink('/report.html', 'Report Fraud', ['report.html', '/report']));

    navList.appendChild(el('li', {}, [pillGroup]));

    const displayName = user.full_name || user.email;
    const roleLabel = (user.role || '').replace('_', ' ');
    const userPill = el('span', { className: 'nav-user-pill' }, [
      el('span', { className: 'nav-avatar', 'aria-hidden': 'true' }, [getInitials(displayName)]),
      el('span', {}, [displayName]),
      el('span', { className: 'nav-role-tag' }, [roleLabel]),
    ]);
    navList.appendChild(el('li', {}, [userPill]));

    const logoutBtn = el('button', {
      type: 'button',
      className: 'btn btn-outline btn-sm',
      onClick: logout,
    }, ['Sign Out']);
    navList.appendChild(el('li', {}, [logoutBtn]));
  } else {
    navList.appendChild(el('li', {}, [pillGroup]));

    const loginLink = el('a', {
      href: '/login.html',
      className: 'nav-link',
      'aria-current': (currentPath.endsWith('login.html') || currentPath === '/login') ? 'page' : undefined,
    }, ['Sign In']);
    navList.appendChild(el('li', {}, [loginLink]));

    const registerLink = el('a', {
      href: '/register.html',
      className: 'btn btn-primary btn-sm',
    }, ['Get Started']);
    navList.appendChild(el('li', {}, [registerLink]));
  }

  navContainer.appendChild(navList);
}
