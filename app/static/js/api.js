/**
 * OFFERtrust API Client
 * Secure fetch wrapper with CSRF double-submit protection, error normalization,
 * and automatic 401 handling.
 */

export function getCookie(name) {
  const match = document.cookie.match(new RegExp('(^|;\\s*)(' + name + ')=([^;]*)'));
  return match ? decodeURIComponent(match[3]) : null;
}

export function getCsrfToken() {
  return getCookie('csrf_token') || '';
}

export class ApiError extends Error {
  constructor(status, message, details = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.details = details;
  }
}

async function request(endpoint, options = {}) {
  const url = endpoint.startsWith('/') ? endpoint : `/${endpoint}`;
  const method = (options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers || {});

  // Add credentials for SameSite cookies
  options.credentials = 'same-origin';

  // Attach X-CSRF-Token on state-modifying requests
  const stateModifyingMethods = ['POST', 'PUT', 'PATCH', 'DELETE'];
  if (stateModifyingMethods.includes(method)) {
    const csrfToken = getCsrfToken();
    if (csrfToken) {
      headers.set('X-CSRF-Token', csrfToken);
    }
  }

  // Handle JSON vs FormData content types
  if (options.body && !(options.body instanceof FormData)) {
    if (!headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    options.body = typeof options.body === 'string' ? options.body : JSON.stringify(options.body);
  }

  options.headers = headers;

  let response;
  try {
    response = await fetch(url, options);
  } catch (err) {
    throw new ApiError(0, 'Network error. Please check your internet connection.');
  }

  // Handle 401 Unauthorized
  if (response.status === 401) {
    const currentPath = window.location.pathname;
    const publicPages = ['/', '/index.html', '/login.html', '/register.html', '/blacklist.html', '/login', '/register', '/blacklist'];
    if (!publicPages.some(p => currentPath === p || currentPath.endsWith(p))) {
      window.location.href = '/login.html?expired=1';
    }
  }

  let data = null;
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    try {
      data = await response.json();
    } catch {
      data = null;
    }
  } else {
    data = await response.text();
  }

  if (!response.ok) {
    let message = 'An unexpected error occurred.';
    let details = null;

    if (data && typeof data === 'object') {
      if (typeof data.detail === 'string') {
        message = data.detail;
      } else if (Array.isArray(data.detail)) {
        // Pydantic validation errors list
        details = data.detail;
        message = data.detail.map(d => `${d.loc ? d.loc.slice(1).join('.') + ': ' : ''}${d.msg}`).join(', ');
      } else if (data.message) {
        message = data.message;
      }
    } else if (typeof data === 'string' && data.trim()) {
      message = data;
    }

    throw new ApiError(response.status, message, details);
  }

  return data;
}

export const api = {
  get: (url, options = {}) => request(url, { ...options, method: 'GET' }),
  post: (url, body, options = {}) => request(url, { ...options, method: 'POST', body }),
  postForm: (url, formData, options = {}) => request(url, { ...options, method: 'POST', body: formData }),
  put: (url, body, options = {}) => request(url, { ...options, method: 'PUT', body }),
  delete: (url, options = {}) => request(url, { ...options, method: 'DELETE' }),
};
