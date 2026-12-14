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
        <button type="button" class="auth-tab" id="tabForgot" onclick="switchAuthTab('forgot')">Админ</button>
      </div>

      <form id="formLogin" onsubmit="handleAuthSubmit(event, '/api/auth/phone/login')">
        <h2>Вход в MEKEN</h2>
        <div class="field"><label>Телефон</label><input type="tel" name="phone" placeholder="+7 700 000 00 00" required></div>
        <button type="button" class="outline" style="width:100%;margin-top:10px" onclick="requestPhoneCode(this)">Получить код</button>
        <div class="field" style="margin-top:10px"><label>Одноразовый код</label><input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></div>
        <button type="submit" class="primary">Войти</button>
      </form>
      <form id="formRegister" style="display:none" onsubmit="handleAuthSubmit(event, '/api/auth/phone/register')">
        <h2>Регистрация</h2>
        <div class="grid-2"><div class="field"><label>Имя</label><input name="first_name" required minlength="2" maxlength="100"></div><div class="field"><label>Фамилия</label><input name="last_name" required minlength="2" maxlength="100"></div></div>
        <div class="field"><label>Email</label><input type="email" name="email" required></div>
        <div class="field"><label>Телефон</label><input type="tel" name="phone" placeholder="+7 700 000 00 00" required></div>
        <button type="button" class="outline" style="width:100%;margin-top:10px" onclick="requestPhoneCode(this)">Получить код</button>
        <div class="field" style="margin-top:10px"><label>Одноразовый код</label><input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></div>
        <label style="display:flex;align-items:flex-start;gap:10px;margin:16px 0;font-size:13px;line-height:1.5"><input type="checkbox" name="legal_consent" value="2026-12-14" required style="width:18px;height:18px;flex:none;accent-color:#c5a36a"><span>Я принимаю <a href="/terms.html" target="_blank" rel="noopener" style="color:#c5a36a">правила использования</a> и даю согласие на обработку данных согласно <a href="/privacy.html" target="_blank" rel="noopener" style="color:#c5a36a">политике конфиденциальности</a>.</span></label>
        <button type="submit" class="primary">Создать аккаунт</button>
      </form>
      <form id="formForgot" style="display:none" onsubmit="handleAuthSubmit(event, '/api/auth/login')">
        <h2>Вход администратора</h2>
        <div class="field"><label>Email</label><input type="email" name="email" required></div>
        <div class="field"><label>Пароль</label><input type="password" name="password" required></div>
        <button type="submit" class="primary">Войти</button>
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

async function requestPhoneCode(button) {
  const form = button.closest('form');
  button.disabled = true;
  try {
    const data = await Meken.api('/api/auth/phone/send', {method:'POST', body:JSON.stringify({phone:form.elements.phone.value})});
    toast(data.message);
    setTimeout(() => { button.disabled = false; }, 60000);
  } catch (err) { toast(err.message); button.disabled = false; }
}

document.addEventListener('DOMContentLoaded', () => {
  ensureAuthModal();
  const footer = document.querySelector('footer');
  if (footer && !footer.querySelector('.legal-links')) {
    const links = document.createElement('div');
    links.className = 'wrap legal-links';
    links.style.cssText = 'display:flex;flex-wrap:wrap;gap:20px;padding-top:16px;padding-bottom:16px;font-size:13px';
    links.innerHTML = '<a style="color:#c5a36a" href="/terms.html">Правила использования</a><a style="color:#c5a36a" href="/privacy.html">Политика конфиденциальности</a>';
    footer.appendChild(links);
  }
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