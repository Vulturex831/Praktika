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
        <button type="button" class="hbtn hbtn--ghost" onclick="openAuthModal('login')">Войти</button>
        <button type="button" class="hbtn hbtn--gold" onclick="openAuthModal('register')">Регистрация</button>
      `;
      return;
    }
    const adminBtn = this.user.role === 'ADMIN' ? `<a class="hbtn hbtn--ghost" href="/admin">Админ-панель</a>` : '';
    const initial = esc((this.user.first_name || '?').charAt(0).toUpperCase());
    el.innerHTML = `
      ${adminBtn}
      <a class="hbtn hbtn--ghost" href="/account.html"><span class="hbtn__avatar">${initial}</span>${esc(this.user.first_name)}</a>
      <button type="button" class="hbtn hbtn--text" onclick="Meken.logout()">Выйти</button>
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
  m.setAttribute('role', 'dialog');
  m.setAttribute('aria-modal', 'true');
  m.innerHTML = `
    <div class="modal-box">
      <button type="button" class="close" aria-label="Закрыть" onclick="closeAuthModal()">×</button>
      <div class="auth-tabs" role="tablist">
        <button type="button" class="auth-tab active" id="tabLogin" role="tab" onclick="switchAuthTab('login')">Вход</button>
        <button type="button" class="auth-tab" id="tabRegister" role="tab" onclick="switchAuthTab('register')">Регистрация</button>
        <button type="button" class="auth-tab" id="tabForgot" role="tab" onclick="switchAuthTab('forgot')">Пароль</button>
      </div>

      <form id="formLogin" class="auth-form" onsubmit="handleAuthSubmit(event, '/api/auth/login')">
        <h2>С возвращением</h2>
        <p>Войдите, чтобы пользоваться избранным и отправлять заявки.</p>
        <div class="field"><label for="l-email">Email</label><input id="l-email" type="email" name="email" autocomplete="email" placeholder="name@mail.kz" required></div>
        <div class="field"><label for="l-pass">Пароль</label><input id="l-pass" type="password" name="password" autocomplete="current-password" placeholder="Ваш пароль" required></div>
        <button type="submit" class="primary btn-block">Войти</button>
        <div class="auth-switch"><button type="button" class="link-btn" onclick="switchAuthTab('forgot')">Забыли пароль?</button> · Нет аккаунта? <button type="button" class="link-btn" onclick="switchAuthTab('register')">Регистрация</button></div>
      </form>

      <form id="formRegister" class="auth-form" style="display:none" onsubmit="handleAuthSubmit(event, '/api/auth/register')">
        <h2>Создать аккаунт</h2>
        <p>Пароль: от 8 символов, минимум 1 заглавная буква и 1 цифра.</p>
        <div class="grid-2">
          <div class="field"><label for="r-first">Имя</label><input id="r-first" type="text" name="first_name" autocomplete="given-name" required minlength="2"></div>
          <div class="field"><label for="r-last">Фамилия</label><input id="r-last" type="text" name="last_name" autocomplete="family-name" required minlength="2"></div>
        </div>
        <div class="field"><label for="r-email">Email</label><input id="r-email" type="email" name="email" autocomplete="email" placeholder="name@mail.kz" required></div>
        <div class="field"><label for="r-phone">Телефон</label><input id="r-phone" type="tel" name="phone" autocomplete="tel" placeholder="+7 ___ ___ __ __" required minlength="7"></div>
        <div class="field"><label for="r-pass">Пароль</label><input id="r-pass" type="password" name="password" autocomplete="new-password" required minlength="8"></div>
        <div class="field"><label for="r-pass2">Подтверждение пароля</label><input id="r-pass2" type="password" name="password_confirm" autocomplete="new-password" required minlength="8"></div>
        <button type="submit" class="primary btn-block">Создать аккаунт</button>
        <div class="auth-switch">Уже есть аккаунт? <button type="button" class="link-btn" onclick="switchAuthTab('login')">Войти</button></div>
      </form>

      <form id="formForgot" class="auth-form" style="display:none" onsubmit="handleForgot(event)">
        <h2>Восстановление пароля</h2>
        <p>Укажите email, и мы подготовим код для смены пароля.</p>
        <div class="field"><label for="f-email">Email</label><input id="f-email" type="email" name="email" autocomplete="email" placeholder="name@mail.kz" required></div>
        <button type="submit" class="primary btn-block">Получить код</button>
        <div id="resetBox" class="reset-box" style="display:none">
          <div class="field"><label for="rToken">Код восстановления</label><input type="text" id="rToken"></div>
          <div class="field"><label for="rPass">Новый пароль</label><input type="password" id="rPass" minlength="8" autocomplete="new-password"></div>
          <div class="field"><label for="rPassConf">Подтверждение пароля</label><input type="password" id="rPassConf" minlength="8" autocomplete="new-password"></div>
          <button type="button" class="outline btn-block" onclick="handleReset()">Обновить пароль</button>
        </div>
        <div class="auth-switch"><button type="button" class="link-btn" onclick="switchAuthTab('login')">← Назад ко входу</button></div>
      </form>
    </div>
  `;
  document.body.appendChild(m);
  enhancePasswordFields(m);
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

function enhancePasswordFields(root = document) {
  root.querySelectorAll('input[type=password]:not([data-pw])').forEach((input) => {
    input.dataset.pw = '1';
    const wrap = document.createElement('div');
    wrap.className = 'pw';
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'pw-toggle';
    btn.textContent = 'Показать';
    btn.setAttribute('aria-label', 'Показать пароль');
    btn.onclick = () => {
      const hidden = input.type === 'password';
      input.type = hidden ? 'text' : 'password';
      btn.textContent = hidden ? 'Скрыть' : 'Показать';
      btn.setAttribute('aria-label', hidden ? 'Скрыть пароль' : 'Показать пароль');
    };
    wrap.appendChild(btn);
  });
}

document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeAuthModal(); });

document.addEventListener('DOMContentLoaded', () => {
  ensureAuthModal();
  enhancePasswordFields();
});
