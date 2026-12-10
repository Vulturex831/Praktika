const Meken = {
  user: null,
  favoriteIds: new Set(),

  async api(url, options = {}) {
    const opts = { credentials: 'include', headers: { ...(options.headers || {}) }, ...options };
    if (opts.body && !(opts.body instanceof FormData) && !opts.headers['Content-Type']) {
      opts.headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(url, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || 'Ошибка запроса');
    return data;
  },

  async init() {
    try {
      const data = await this.api('/api/auth/me');
      this.user = data.user || null;
    } catch {
      this.user = null;
    }
    this.renderHeader();
    return this.user;
  },

  renderHeader() {
    const el = document.getElementById('headerAuthControls');
    if (!el) return;
    if (!this.user) {
      el.innerHTML = `
        <button type="button" class="head-action" onclick="openAuthModal('login')">Войти</button>
        <button type="button" class="head-action" onclick="openAuthModal('register')">Регистрация</button>
      `;
      return;
    }
    const adminBtn = this.user.role === 'ADMIN' ? `<a class="head-action" href="/admin">Админ-панель</a>` : '';
    el.innerHTML = `
      ${adminBtn}
      <a class="head-action" href="/account.html">Кабинет (${esc(this.user.first_name)})</a>
      <button type="button" class="head-action" onclick="Meken.logout()">Выйти</button>
    `;
  },

  async logout() {
    await this.api('/api/auth/logout', { method: 'POST' });
    this.user = null;
    this.favoriteIds.clear();
    toast('Вы вышли из аккаунта');
    this.renderHeader();
    if (location.pathname.includes('account.html') || location.pathname.includes('/admin')) {
      location.href = '/index.html';
    } else if (typeof loadCatalog === 'function') {
      loadCatalog();
    }
  }
};

function esc(v) {
  return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function toast(msg) {
  const t = document.getElementById('toast');
  if (!t) return;
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(window._t);
  window._t = setTimeout(() => t.classList.remove('show'), 2800);
}

function ensureAuthModal() {
  if (document.getElementById('authModal')) return;
  const m = document.createElement('div');
  m.className = 'modal';
  m.id = 'authModal';
  m.onclick = (e) => { if (e.target === m) closeAuthModal(); };
  m.innerHTML = `
    <div class="modal-box">
      <button type="button" class="close" onclick="closeAuthModal()">×</button>
      <div class="auth-tabs">
        <button type="button" class="auth-tab active" id="tabLogin" onclick="switchAuthTab('login')">Вход</button>
        <button type="button" class="auth-tab" id="tabRegister" onclick="switchAuthTab('register')">Регистрация</button>
        <button type="button" class="auth-tab" id="tabForgot" onclick="switchAuthTab('forgot')">Пароль</button>
      </div>

      <form id="formLogin" onsubmit="handleAuthSubmit(event, '/api/auth/login')">
        <h2>Вход в MEKEN</h2>
        <div class="field"><label>Email</label><input type="email" name="email" required></div>
        <div class="field" style="margin-top:10px"><label>Пароль</label><input type="password" name="password" required></div>
        <button type="submit" class="primary" style="width:100%;margin-top:14px">Войти</button>
      </form>

      <form id="formRegister" style="display:none" onsubmit="handleAuthSubmit(event, '/api/auth/register')">
        <h2>Регистрация</h2>
        <p>Пароль: от 8 символов, минимум 1 заглавная буква и 1 цифра.</p>
        <div class="grid-2">
          <div class="field"><label>Имя</label><input type="text" name="first_name" required minlength="2"></div>
          <div class="field"><label>Фамилия</label><input type="text" name="last_name" required minlength="2"></div>
        </div>
        <div class="field" style="margin-top:10px"><label>Email</label><input type="email" name="email" required></div>
        <div class="field" style="margin-top:10px"><label>Телефон</label><input type="tel" name="phone" required minlength="7"></div>
        <div class="field" style="margin-top:10px"><label>Пароль</label><input type="password" name="password" required minlength="8"></div>
        <div class="field" style="margin-top:10px"><label>Подтверждение пароля</label><input type="password" name="password_confirm" required minlength="8"></div>
        <button type="submit" class="primary" style="width:100%;margin-top:14px">Создать аккаунт</button>
      </form>

      <form id="formForgot" style="display:none" onsubmit="handleForgot(event)">
        <h2>Восстановление пароля</h2>
        <div class="field"><label>Email</label><input type="email" name="email" required></div>
        <button type="submit" class="primary" style="width:100%;margin-top:14px">Получить код</button>
        <div id="resetBox" style="display:none;margin-top:12px;border-top:1px solid #3c3635;padding-top:12px">
          <div class="field"><label>Код восстановления</label><input type="text" id="rToken"></div>
          <div class="field" style="margin-top:8px"><label>Новый пароль</label><input type="password" id="rPass" minlength="8"></div>
          <div class="field" style="margin-top:8px"><label>Подтверждение пароля</label><input type="password" id="rPassConf" minlength="8"></div>
          <button type="button" class="outline" style="width:100%;margin-top:10px" onclick="handleReset()">Обновить пароль</button>
        </div>
      </form>
    </div>
  `;
  document.body.appendChild(m);
}

function openAuthModal(tab = 'login') {
  ensureAuthModal();
  switchAuthTab(tab);
  document.getElementById('authModal').classList.add('show');
}
function closeAuthModal() { document.getElementById('authModal')?.classList.remove('show'); }
function switchAuthTab(tab) {
  ['login', 'register', 'forgot'].forEach((t) => {
    const cap = t[0].toUpperCase() + t.slice(1);
    document.getElementById(`tab${cap}`).classList.toggle('active', t === tab);
    document.getElementById(`form${cap}`).style.display = t === tab ? 'block' : 'none';
  });
}

async function handleAuthSubmit(e, url) {
  e.preventDefault();
  try {
    const data = await Meken.api(url, {
      method: 'POST',
      body: JSON.stringify(Object.fromEntries(new FormData(e.target).entries()))
    });
    Meken.user = data.user;
    Meken.renderHeader();
    closeAuthModal();
    toast(data.message);
    if (typeof onAuthChanged === 'function') onAuthChanged();
  } catch (err) {
    toast(err.message);
  }
}

async function handleForgot(e) {
  e.preventDefault();
  try {
    const data = await Meken.api('/api/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify(Object.fromEntries(new FormData(e.target).entries()))
    });
    toast(data.message);
    document.getElementById('resetBox').style.display = 'block';
    if (data.reset_token) document.getElementById('rToken').value = data.reset_token;
  } catch (err) {
    toast(err.message);
  }
}

async function handleReset() {
  try {
    const data = await Meken.api('/api/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify({
        token: document.getElementById('rToken').value,
        password: document.getElementById('rPass').value,
        password_confirm: document.getElementById('rPassConf').value
      })
    });
    toast(data.message);
    switchAuthTab('login');
  } catch (err) {
    toast(err.message);
  }
}

document.addEventListener('DOMContentLoaded', () => {
  ensureAuthModal();
});
function switchAuthTab(tab) {
  ['login', 'register', 'forgot'].forEach((t) => {
    const cap = t[0].toUpperCase() + t.slice(1);
    const tabEl = document.getElementById(`tab${cap}`);
    const formEl = document.getElementById(`form${cap}`);
    const isActive = t === tab;
    if (tabEl) {
      tabEl.classList.toggle('active', isActive);
      tabEl.setAttribute('aria-selected', String(isActive));
    }
    if (formEl) {
      formEl.style.display = isActive ? 'block' : 'none';
    }
  });
}