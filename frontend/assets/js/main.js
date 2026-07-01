// ScamShield AI — shared frontend utilities
const API_BASE = (window.__API_BASE__) || '/api';

const store = {
  get token() { return localStorage.getItem('ss_token'); },
  set token(v) { v ? localStorage.setItem('ss_token', v) : localStorage.removeItem('ss_token'); },
  get user() { try { return JSON.parse(localStorage.getItem('ss_user') || 'null'); } catch { return null; } },
  set user(v) { v ? localStorage.setItem('ss_user', JSON.stringify(v)) : localStorage.removeItem('ss_user'); },
  clear() { this.token = null; this.user = null; },
};

async function api(path, { method = 'GET', body, auth = true } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (auth && store.token) headers.Authorization = `Bearer ${store.token}`;
  const res = await fetch(`${API_BASE}${path}`, {
    method, headers, body: body ? JSON.stringify(body) : undefined,
  });
  const isJson = (res.headers.get('content-type') || '').includes('application/json');
  const data = isJson ? await res.json() : await res.text();
  if (!res.ok) {
    const msg = (data && data.message) || `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return data;
}

function toast(msg, type = 'info') {
  let root = document.getElementById('toast-root');
  if (!root) {
    root = document.createElement('div'); root.id = 'toast-root'; document.body.appendChild(root);
  }
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = msg;
  root.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transform = 'translateX(120%)'; el.style.transition = 'all .3s'; }, 3200);
  setTimeout(() => el.remove(), 3600);
}

function showLoader(show = true) {
  let el = document.getElementById('loader');
  if (show) {
    if (el) return;
    el = document.createElement('div');
    el.id = 'loader'; el.className = 'loader-overlay';
    el.innerHTML = '<div class="spinner"></div>';
    document.body.appendChild(el);
  } else if (el) { el.remove(); }
}

function requireAuth() {
  if (!store.token) { window.location.href = '/pages/login.html'; return false; }
  return true;
}

function logout() {
  store.clear();
  window.location.href = '/pages/login.html';
}

function formatDate(iso) {
  try { return new Date(iso).toLocaleString(); } catch { return iso; }
}

// Highlight active side-nav link
document.addEventListener('DOMContentLoaded', () => {
  const path = window.location.pathname;
  document.querySelectorAll('.side-nav a, .nav-links a').forEach(a => {
    const href = a.getAttribute('href') || '';
    if (href && path.endsWith(href.split('/').pop())) a.classList.add('active');
  });
});

window.ScamShield = { api, store, toast, showLoader, requireAuth, logout, formatDate };
