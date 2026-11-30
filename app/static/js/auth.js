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
    
    // Redirect based on role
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

export async function initNav() {
  const navContainer = document.getElementById('main-nav');
  if (!navContainer) return;

  clearChildren(navContainer);
  const currentPath = window.location.pathname;
  const user = await getCurrentUser();

  const navList = el('ul', { className: 'nav-menu', role: 'list' });

  // Home Link
  const homeLink = el('a', {
    href: '/index.html',
    className: 'nav-link',
    'aria-current': (currentPath === '/' || currentPath.endsWith('index.html')) ? 'page' : undefined,
  }, ['Home']);
  navList.appendChild(el('li', {}, [homeLink]));

  // Public Blacklist Link
  const blacklistLink = el('a', {
    href: '/blacklist.html',
    className: 'nav-link',
    'aria-current': currentPath.endsWith('blacklist.html') ? 'page' : undefined,
  }, ['Fraud Blacklist']);
  navList.appendChild(el('li', {}, [blacklistLink]));

  if (user) {
    // Authenticated role links
    if (user.role === 'candidate') {
      const candLink = el('a', {
        href: '/candidate.html',
        className: 'nav-link',
        'aria-current': currentPath.endsWith('candidate.html') ? 'page' : undefined,
      }, ['My Offers']);
      navList.appendChild(el('li', {}, [candLink]));
    }

    if (user.role === 'hr' || user.role === 'company_admin') {
      const hrLink = el('a', {
        href: '/hr.html',
        className: 'nav-link',
        'aria-current': currentPath.endsWith('hr.html') ? 'page' : undefined,
      }, ['HR Queue']);
      navList.appendChild(el('li', {}, [hrLink]));
    }

    if (user.role === 'admin') {
      const adminLink = el('a', {
        href: '/admin.html',
        className: 'nav-link',
        'aria-current': currentPath.endsWith('admin.html') ? 'page' : undefined,
      }, ['Admin Portal']);
      navList.appendChild(el('li', {}, [adminLink]));
    }

    // Shared with me (available to all authenticated users)
    const sharedLink = el('a', {
      href: '/shared.html',
      className: 'nav-link',
      'aria-current': currentPath.endsWith('shared.html') ? 'page' : undefined,
    }, ['Shared Offers']);
    navList.appendChild(el('li', {}, [sharedLink]));

    // Report fraud (available to all authenticated users)
    const reportLink = el('a', {
      href: '/report.html',
      className: 'nav-link',
      'aria-current': currentPath.endsWith('report.html') ? 'page' : undefined,
    }, ['Report Fraud']);
    navList.appendChild(el('li', {}, [reportLink]));

    // User badge
    const roleBadge = el('span', {
      className: 'badge',
      style: { backgroundColor: 'var(--color-surface-raised)', border: '1px solid var(--color-border)' },
    }, [`${user.full_name || user.email} (${user.role})`]);
    navList.appendChild(el('li', {}, [roleBadge]));

    // Sign out button
    const logoutBtn = el('button', {
      type: 'button',
      className: 'btn btn-outline',
      style: { minHeight: '38px', padding: '0.25rem 0.75rem', fontSize: '0.875rem' },
      onClick: logout,
    }, ['Sign Out']);
    navList.appendChild(el('li', {}, [logoutBtn]));
  } else {
    // Unauthenticated links
    const loginLink = el('a', {
      href: '/login.html',
      className: 'nav-link',
      'aria-current': currentPath.endsWith('login.html') ? 'page' : undefined,
    }, ['Sign In']);
    navList.appendChild(el('li', {}, [loginLink]));

    const registerLink = el('a', {
      href: '/register.html',
      className: 'btn btn-primary',
      style: { minHeight: '38px', padding: '0.25rem 0.75rem', fontSize: '0.875rem' },
    }, ['Register']);
    navList.appendChild(el('li', {}, [registerLink]));
  }

  navContainer.appendChild(navList);
}
