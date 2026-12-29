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
    const adminBtn =
      this.user.role === 'admin' ? `<a class="head-action" href="/admin">Админ-панель</a>` : '';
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
    } else {
      location.reload();
    }
  },
};

function esc(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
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
  m.onclick = (e) => {
    if (e.target === m) closeAuthModal();
  };
  m.innerHTML = `
    <div class="modal-box">
      <button type="button" class="close" onclick="closeAuthModal()">×</button>
      <div class="auth-tabs">
        <button type="button" class="auth-tab active" id="tabLogin" onclick="switchAuthTab('login')">Вход</button>
        <button type="button" class="auth-tab" id="tabRegister" onclick="switchAuthTab('register')">Регистрация</button>
      </div>

      <form id="formLogin" onsubmit="handleAuthSubmit(event, '/api/auth/login')">
        <h2>Вход в MEKEN</h2>
        <div class="field"><label>Email</label><input type="email" name="email" autocomplete="email" required></div>
        <div class="field"><label>Пароль</label><input type="password" name="password" autocomplete="current-password" required></div>
        <button type="submit" class="primary">Войти</button>
      </form>
      <form id="formRegister" style="display:none" onsubmit="handleAuthSubmit(event, '/api/auth/register')">
        <h2>Регистрация</h2>
        <div class="grid-2"><div class="field"><label>Имя</label><input name="first_name" required minlength="2" maxlength="100"></div><div class="field"><label>Фамилия</label><input name="last_name" required minlength="2" maxlength="100"></div></div>
        <div class="field"><label>Email</label><input type="email" name="email" required></div>
        <div class="field"><label>Пароль</label><input type="password" name="password" autocomplete="new-password" minlength="8" required></div>
        <div class="field"><label>Повторите пароль</label><input type="password" name="password_confirm" autocomplete="new-password" minlength="8" required></div>
        <label style="display:flex;align-items:flex-start;gap:10px;margin:16px 0;font-size:13px;line-height:1.5"><input type="checkbox" name="legal_consent" value="2026-12-14" required style="width:18px;height:18px;flex:none;accent-color:#c5a36a"><span>Я принимаю <a href="/terms.html" target="_blank" rel="noopener" style="color:#c5a36a">правила использования</a> и даю согласие на обработку данных согласно <a href="/privacy.html" target="_blank" rel="noopener" style="color:#c5a36a">политике конфиденциальности</a>.</span></label>
        <button type="submit" class="primary">Создать аккаунт</button>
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
function closeAuthModal() {
  document.getElementById('authModal')?.classList.remove('show');
}
function switchAuthTab(tab) {
  ['login', 'register'].forEach((t) => {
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
      body: JSON.stringify(Object.fromEntries(new FormData(e.target).entries())),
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

document.addEventListener('DOMContentLoaded', () => {
  ensureAuthModal();
  const footer = document.querySelector('footer');
  if (footer && !footer.querySelector('.legal-links')) {
    const links = document.createElement('div');
    links.className = 'wrap legal-links';
    links.style.cssText =
      'display:flex;flex-wrap:wrap;gap:20px;padding-top:16px;padding-bottom:16px;font-size:13px';
    links.innerHTML =
      '<a style="color:#c5a36a" href="/terms.html">Правила использования</a><a style="color:#c5a36a" href="/privacy.html">Политика конфиденциальности</a>';
    footer.appendChild(links);
  }
});
const el = (id) => document.getElementById(id);
const api = (path, body, method) =>
  Meken.api(
    '/api/' + path,
    body === undefined
      ? {}
      : { method: method || 'POST', body: body instanceof FormData ? body : JSON.stringify(body) },
  );
const formData = (f) => Object.fromEntries(new FormData(f));
const deals = { sale: 'Купить', rent_long: 'Снять надолго', rent_short: 'Снять посуточно' };
const units = { sale: '', rent_long: '/мес', rent_short: '/сут' };
const types = { apartment: 'Квартира', house: 'Дом', room: 'Комната' };
const states = {
  draft: 'Черновик',
  published: 'Опубликовано',
  pending: 'На модерации',
  changes_requested: 'Требует исправлений',
  unpublished: 'Снято с публикации',
  sold: 'Продано',
  rented: 'Сдано',
  blocked: 'Заблокировано',
};
const labels = {
  title: 'Заголовок',
  description: 'Описание',
  deal_type: 'Сделка',
  property_type: 'Тип жилья',
  price: 'Цена, ₸',
  city: 'Город',
  district: 'Район',
  street: 'Улица',
  house_number: 'Дом',
  show_exact_address: 'Показывать точный адрес',
  rooms: 'Комнаты',
  area: 'Площадь, м²',
  floor: 'Этаж',
  floors_total: 'Этажей в доме',
  land_area: 'Участок, соток',
  complex_name: 'ЖК',
  build_year: 'Год постройки',
  condition: 'Состояние',
  balcony: 'Балкон',
  wall_material: 'Материал стен',
  heating: 'Отопление',
  deposit: 'Депозит, ₸',
  utilities_included: 'Коммунальные включены',
  furnished: 'С мебелью',
  pets_allowed: 'Можно с животными',
  max_guests: 'Гостей до',
  min_stay: 'Минимум ночей',
  check_in_time: 'Заезд',
  check_out_time: 'Выезд',
  images: 'Фото',
  price_min: 'Цена от, ₸',
  price_max: 'Цена до, ₸',
  area_min: 'Площадь от, м²',
  area_max: 'Площадь до, м²',
  sort: 'Сортировка',
};
const choicesByKey = {
  deal_type: deals,
  property_type: types,
  sort: {
    newest: 'Сначала новые',
    price_asc: 'Сначала дешевле',
    price_desc: 'Сначала дороже',
    area_desc: 'Сначала просторнее',
  },
};
for (const k of ['utilities_included', 'pets_allowed', 'furnished', 'balcony', 'show_exact_address'])
  choicesByKey[k] = { true: 'Да', false: 'Нет' };
let dirs = [],
  featuredId,
  own = [],
  editing,
  photos = [],
  section;
const stamp = (v) => new Date(v).toLocaleString('ru-RU', { timeZone: 'Asia/Almaty' });
const badge = (s) => `<span class="state ${esc(s)}">${esc(states[s] || s)}</span>`;
const place = (p) =>
  [
    p.city,
    p.district,
    p.show_exact_address && (p.address || [p.street, p.house_number].filter(Boolean).join(', ')),
  ]
    .filter(Boolean)
    .map(esc)
    .join(' · ');
const format = (n) => Number(n).toLocaleString('ru-RU');
const sqm = (p) => (p.price_per_sqm ? `<div class="sub">${format(p.price_per_sqm)} ₸/м²</div>` : '');
const valueText = (k, v) => (v == null || v === '' ? '—' : esc(choicesByKey[k]?.[v] ?? v));
function applicable(k, p) {
  if (k === 'land_area') return !p.property_type || p.property_type === 'house';
  if (['floor', 'complex_name', 'balcony'].includes(k)) return p.property_type !== 'house';
  if (['max_guests', 'min_stay', 'check_in_time', 'check_out_time'].includes(k))
    return p.deal_type === 'rent_short';
  if (['deposit', 'utilities_included'].includes(k)) return p.deal_type === 'rent_long';
  if (['furnished', 'pets_allowed'].includes(k)) return p.deal_type !== 'sale';
  return true;
}
function facts(p, compact = false) {
  const keys = compact
    ? ['property_type', 'rooms', 'area', 'floor']
    : ['property_type', ...Object.keys(labels).slice(10, 29)];
  return (
    '<div class="specs">' +
    keys
      .filter((k) => applicable(k, p) && p[k] != null && p[k] !== '')
      .map((k) => `<span>${k === 'property_type' ? '' : labels[k] + ' · '}${valueText(k, p[k])}</span>`)
      .join('') +
    '</div>'
  );
}
const star = (id) => (Meken.favoriteIds.has(+id) ? '♥ В избранном' : '♡ В избранное');
async function favorite(id) {
  if (!Meken.user) return openAuthModal();
  const r = await api('favorites/' + id + '/toggle', {});
  Meken.favoriteIds = new Set(r.favoriteIds);
  document.querySelectorAll('[data-star="' + id + '"]').forEach((b) => {
    b.textContent = b.classList.contains('fav') ? star(id)[0] : star(id);
    b.classList.toggle('on', r.favorited);
  });
  if (section === 'favorites') await showSection(section);
}
function card(p, mode = 'public') {
  const link = ['published', 'sold', 'rented'].includes(p.status);
  const src = p.images?.[0];
  return `<article class="card"><div class="card-img">${src ? `<img loading="lazy" src="${esc(src)}" alt="${esc(p.title)}">` : '<div class="noimg">MEKEN</div>'}
 <span class="tag">${esc(deals[p.deal_type] || 'Объект')}</span>${mode === 'mine' ? '' : `<button class="fav" data-star="${p.id}" aria-label="В избранное" onclick="favorite(${p.id})">${star(p.id)[0]}</button>`}</div>
 <div class="card-body">${mode === 'public' ? '' : badge(p.status)}
 ${p.price != null ? `<div class="card-price">${format(p.price)} ₸${units[p.deal_type]}</div>${sqm(p)}` : ''}
 <a class="card-title card-title-link" ${link ? `href="/property.html?id=${p.id}"` : ''}>${esc(p.title || 'Без названия')}</a>
 <div class="address">${place(p)}</div>${facts(p, true)}
 ${link ? `<a class="card-more" href="/property.html?id=${p.id}">Подробнее об объекте ↗</a>` : ''}
 ${mode === 'mine' ? ownerButtons(p) : ''}</div></article>`;
}
const options = (map, v) =>
  Object.entries(map)
    .map(([k, n]) => `<option value="${esc(k)}" ${String(v) === k ? 'selected' : ''}>${esc(n)}</option>`)
    .join('');
function field(k, v = '', filter = false) {
  const map = choicesByKey[k];
  const numeric =
    'price area rooms floor floors_total land_area deposit build_year min_stay max_guests price_min price_max area_min area_max'
      .split(' ')
      .includes(k);
  const type = numeric ? 'number' : k.endsWith('_time') ? 'time' : 'text';
  const list = ['city', 'district'].includes(k) ? 'list="' + k + 'List"' : '';
  const control =
    k === 'description'
      ? `<textarea name="description" rows="4">${esc(v)}</textarea>`
      : k === 'show_exact_address'
        ? `<input type="checkbox" name="${k}" value="true" ${v === true ? 'checked' : ''}>`
        : map
          ? `<select name="${k}">${k !== 'sort' && (filter || !['property_type', 'deal_type'].includes(k)) ? '<option value="">' + (filter ? 'Любые' : 'Не указано') + '</option>' : ''}${options(map, v)}</select>`
          : `<input name="${k}" ${list} type="${type}" min="0" step="any" value="${esc(v)}">`;
  return `<label data-key="${k}">${labels[k]}${control}</label>`;
}
function dynamic(form) {
  const refresh = () => {
    const p = formData(form);
    form.querySelectorAll('[data-key]').forEach((l) => {
      l.hidden = !applicable(l.dataset.key, p);
      l.firstElementChild.disabled = l.hidden;
    });
    for (const kind of ['city', 'district'])
      el(kind + 'List').innerHTML = dirs
        .filter((d) => d.kind === kind && (!d.parent || !p.city || p.city === d.parent))
        .map((d) => `<option value="${esc(d.name)}"></option>`)
        .join('');
  };
  form.insertAdjacentHTML(
    'beforeend',
    '<datalist id="cityList"></datalist><datalist id="districtList"></datalist>',
  );
  form.onchange = (e) => {
    if (e.target.name === 'city') form.elements.district.value = '';
    refresh();
  };
  refresh();
}
function filters() {
  const q = Object.fromEntries(new URLSearchParams(location.search));
  q.deal_type = q.deal_type || { buy: 'sale', rent: 'rent_long', daily: 'rent_short' }[q.deal] || '';
  const keys =
    'property_type city district price_min price_max rooms area_min area_max floor floors_total land_area furnished pets_allowed sort'.split(
      ' ',
    );
  el('market').innerHTML = `<div class="tabs">${Object.entries({ '': 'Все объекты', ...deals })
    .map(
      ([k, n]) => `<button class="tab ${k === q.deal_type ? 'active' : ''}" data-deal="${k}">${n}</button>`,
    )
    .join('')}</div>
 <form class="controls" id="filters"><input type="hidden" name="deal_type" value="${esc(q.deal_type)}">${keys.map((k) => field(k, q[k], true)).join('')}<button class="primary">Найти</button><button type="button" class="outline" onclick="resetMarket()">Сбросить фильтры</button></form>
 <p class="sub" id="found" aria-live="polite"></p><div class="cards" id="cardsGrid"></div><div class="tabs" id="pages"></div>`;
  const f = el('filters');
  dynamic(f);
  f.onsubmit = (e) => {
    e.preventDefault();
    navigateMarket(1);
  };
  f.elements.sort.onchange = () => navigateMarket(1);
  document.querySelectorAll('[data-deal]').forEach(
    (b) =>
      (b.onclick = () => {
        f.elements.deal_type.value = b.dataset.deal;
        f.onchange({ target: b });
        navigateMarket(1);
      }),
  );
  if (!el('spotlight'))
    document.querySelectorAll('.nav a[href*="deal_type"]').forEach((a) => {
      a.classList.toggle('active', new URL(a.href).searchParams.get('deal_type') === q.deal_type);
      a.removeAttribute('aria-current');
    });
  return loadCatalog();
}
function navigateMarket(page, reset = false) {
  const q = new URLSearchParams(reset ? {} : new FormData(el('filters')));
  for (const [k, v] of [...q]) if (!v) q.delete(k);
  q.set('page', page);
  history.pushState({}, '', location.pathname + '?' + q + (el('spotlight') ? '#catalog' : ''));
  filters().then(() => el('market').scrollIntoView({ block: 'start' }));
}
function resetMarket() {
  navigateMarket(1, true);
}
let requestNumber = 0;
async function loadCatalog() {
  const n = ++requestNumber;
  const q = new URLSearchParams(new FormData(el('filters')));
  q.set('page', new URLSearchParams(location.search).get('page') || 1);
  const data = await api('properties?' + q);
  if (n !== requestNumber) return;
  Meken.favoriteIds = new Set(data.favoriteIds);
  const { total, properties, page, limit } = data;
  el('found').textContent = 'Найдено объектов — ' + total;
  el('cardsGrid').innerHTML =
    properties.map((p) => card(p)).join('') ||
    '<div class="panel">Объекты не найдены. <button class="outline" onclick="resetMarket()">Сбросить фильтры</button></div>';
  el('pages').innerHTML = '';
  for (let i = Math.max(1, page - 3); i <= Math.min(page + 3, Math.ceil(total / limit)); i++)
    el('pages').insertAdjacentHTML(
      'beforeend',
      `<button class="tab ${page === i ? 'active' : ''}" onclick="navigateMarket(${i})">${i}</button>`,
    );
  if (el('spotlight')) {
    const { properties: list } = await api('properties?limit=1&sort=newest&deal_type=sale');
    if (n !== requestNumber) return;
    const p = list[0];
    if (!p) {
      el('spotlight').hidden = true;
      return;
    }
    featuredId = p.id;
    const box = el('spotlight');
    box.hidden = false;
    box.querySelector('.location').textContent = [p.city, p.district].filter(Boolean).join(' · ');
    box.querySelector('.eyebrow').textContent = 'Избранная недвижимость · ' + p.city;
    box.querySelector('h2').textContent = p.title;
    box.querySelector('.price').textContent = format(p.price) + ' ₸';
    box.querySelector('.facts').innerHTML = facts(p, true);
    box.querySelector('.amenities').innerHTML = facts(p);
    el('description').textContent = p.description;
    box.querySelectorAll('img').forEach((img, i) => {
      img.hidden = !p.images.length;
      if (p.images.length) img.src = p.images[i % p.images.length];
      img.alt = p.title;
      img.onclick = openFeatured;
    });
    el('topFavBtn').dataset.star = p.id;
    el('topFavBtn').textContent = star(p.id);
  }
}
function openFeatured() {
  location.href = '/property.html?id=' + featuredId;
}
async function shareFeatured() {
  await navigator.clipboard.writeText(location.origin + '/property.html?id=' + featuredId);
  toast('Ссылка скопирована');
}
function toggleDescription(btn) {
  btn.textContent = el('description').classList.toggle('expanded') ? 'Свернуть' : 'Читать далее';
}
async function sendApplication(e) {
  e.preventDefault();
  const f = e.target;
  toast((await api('applications', { ...formData(f), property_id: featuredId })).message);
  f.reset();
}
function onAuthChanged() {
  location.reload();
}
window.addEventListener('unhandledrejection', (e) => toast(e.reason.message));
const button = (text, call, primary = false) =>
  `<button type="button" class="${primary ? 'primary' : 'outline'}" onclick="${esc(call)}">${esc(text)}</button>`;
const panel = (html) => `<div class="panel">${html}</div>`;
async function updateProfile(e) {
  e.preventDefault();
  const r = await api('users/profile', formData(e.target), 'PATCH');
  Meken.user = r.user;
  Meken.renderHeader();
  profileInfo();
  toast(r.message);
}
async function changePass(e) {
  e.preventDefault();
  const f = e.target;
  toast((await api('users/change-password', formData(f))).message);
  f.reset();
}
function profileInfo() {
  const u = Meken.user;
  el('uHeading').textContent = u.first_name + ' ' + u.last_name;
  for (const [k, v] of Object.entries({
    fFirst: u.first_name,
    fLast: u.last_name,
    fEmail: u.email,
    fPhone: u.phone,
  }))
    el(k).value = v;
  el('fPhone').readOnly = u.role === 'admin';
  el('fRole').textContent = u.role === 'admin' ? 'Администратор' : 'Пользователь';
  el('verify').innerHTML = u.phone_verified
    ? badge('Телефон подтверждён')
    : `<h2>Подтверждение телефона</h2><p>Сохраните номер в профиле и запросите код. Он действует 5 минут.</p><form class="controls" onsubmit="verifyPhone(event)">${button('Получить код', 'requestCode()')}<input name="code" required pattern="[0-9]{6}" placeholder="6 цифр" inputmode="numeric"><button class="primary">Подтвердить</button></form>`;
}
async function requestCode() {
  toast((await api('users/otp', {})).message);
}
async function verifyPhone(e) {
  e.preventDefault();
  toast((await api('users/verify', formData(e.target))).message);
  Meken.user.phone_verified = true;
  profileInfo();
}
function ownerButtons(p) {
  const action = (text, a) => button(text, `listingAction(${p.id},'${a}')`);
  return `<div class="owner">${p.review_status ? 'Правки ' + badge(p.review_status) : ''}<p>${esc(p.moderation_note)}</p>
 ${
   p.status === 'blocked'
     ? ''
     : button('Изменить', `editListing(${p.id})`) +
       (p.status === 'published'
         ? action('Снять с публикации', 'unpublish') +
           (p.deal_type === 'sale' ? action('Продано', 'sold') : action('Сдано', 'rented'))
         : p.status === 'pending'
           ? action('Отозвать', 'unpublish')
           : '') +
       action('Удалить', 'delete')
 }</div>`;
}
async function listingAction(id, action) {
  if (!confirm('Подтвердить действие?')) return;
  await api('properties/' + id, { action }, action === 'delete' ? 'DELETE' : 'PATCH');
  await showSection('mine');
}
function editListing(id, legacy) {
  const p = legacy || own.find((x) => +x.id === id) || {};
  editing = id;
  const data = { deal_type: 'sale', property_type: 'apartment', city: 'Алматы', ...p, ...p.pending_changes };
  photos = (data.images || []).map((url) => ({ url }));
  el('profile').hidden = true;
  section = 'mine';
  history.replaceState({}, '', '#mine');
  el('sections')
    .querySelectorAll('button')
    .forEach((b) => b.classList.toggle('active', b.textContent === userTabs.mine));
  el('workspace').innerHTML = panel(`<h2>${id ? 'Редактирование' : 'Новое объявление'}</h2>
 <p>${esc(p.moderation_note || 'Указывайте точный адрес только в полях улицы и дома.')}</p>
 ${p.status === 'published' ? '<p>Цена и скрытие адреса применяются сразу. Остальные правки видны посетителям после одобрения.</p>' : ''}
 <form id="editor" onsubmit="saveListing(event)">
 <div class="controls">${Object.keys(labels)
   .slice(0, 29)
   .map((k) => field(k, data[k]))
   .join('')}</div>
 <p>До 8 фото JPEG, PNG или WebP, до 5 МБ каждое. Первое фото станет главным.</p>
 <input type="file" id="upload" multiple accept="image/png,image/jpeg,image/webp"><div id="photos" class="photos"></div>
 <div class="row">${button('Предпросмотр', 'previewListing()')}<button class="outline" value="draft">Сохранить черновик</button><button class="primary" value="submit">На модерацию</button>${button('Отмена', "showSection('mine')")}</div>
 </form><div id="preview"></div>`);
  dynamic(el('editor'));
  el('upload').onchange = (e) => {
    const added = [...e.target.files];
    e.target.value = '';
    if (photos.length + added.length > 8 || added.some((f) => f.size > 5242880))
      return toast('До 8 фото, каждое до 5 МБ');
    photos.push(...added.map((file) => ({ file, url: URL.createObjectURL(file) })));
    renderPhotos();
  };
  renderPhotos();
  el('workspace').scrollIntoView();
}
function renderPhotos() {
  el('photos').innerHTML = photos
    .map(
      (pic, i) =>
        `<div><img src="${esc(pic.url)}" alt="Фото ${i + 1}"><div>${i ? button('Главное', `movePhoto(${i},0)`) : 'Обложка'} ${i ? button('←', `movePhoto(${i},${i - 1})`) : ''}${i < photos.length - 1 ? button('→', `movePhoto(${i},${i + 1})`) : ''}${button('Удалить', `movePhoto(${i},-1)`)}</div></div>`,
    )
    .join('');
}
function movePhoto(i, j) {
  const [pic] = photos.splice(i, 1);
  if (j >= 0) photos.splice(j, 0, pic);
  else if (pic.file) URL.revokeObjectURL(pic.url);
  renderPhotos();
}
function previewListing() {
  const p = formData(el('editor'));
  p.show_exact_address = !!p.show_exact_address;
  el('preview').innerHTML =
    `<h2>${esc(p.title)}</h2><div class="card-price">${format(p.price)} ₸${units[p.deal_type]}</div>${p.area && p.deal_type === 'sale' ? sqm({ price_per_sqm: Math.round(p.price / p.area) }) : ''}<p>${place(p)}</p>${facts(p)}<p>${esc(p.description)}</p><div class="photos">${photos.map((x) => `<img src="${esc(x.url)}" alt="Фото">`).join('')}</div>`;
  el('preview').scrollIntoView();
}
async function saveListing(e) {
  e.preventDefault();
  const f = new FormData(e.target);
  for (const l of e.target.querySelectorAll('[data-key][hidden]')) f.set(l.dataset.key, '');
  f.set('action', e.submitter?.value || 'draft');
  if (!f.has('show_exact_address')) f.set('show_exact_address', 'false');
  let count = 0;
  f.set(
    'photo_order',
    JSON.stringify(
      photos.map((p) => {
        if (!p.file) return p.url;
        f.append('images', p.file);
        return 'new:' + count++;
      }),
    ),
  );
  const b = e.submitter;
  if (b) b.disabled = true;
  try {
    await api('properties' + (editing ? '/' + editing : ''), f, editing ? 'PATCH' : 'POST');
    await showSection('mine');
    toast('Сохранено');
  } finally {
    if (b) b.disabled = false;
  }
}
let legacyList = [];
function importOld(i) {
  const p = legacyList[i];
  const id = own.find((x) => x.id === p.property_id)?.id;
  editListing(id ? Number(id) : undefined, {
    ...p,
    images: [],
    street: p.address,
    deal_type: { buy: 'sale', rent: 'rent_long', daily: 'rent_short' }[p.deal_type] || 'sale',
    property_type: p.property_type === 'Дом' ? 'house' : p.property_type === 'Комната' ? 'room' : 'apartment',
  });
}
const appStates = { NEW: 'Новая', IN_REVIEW: 'В работе', APPROVED: 'Одобрена', REJECTED: 'Отклонена' };
function applications(list, admin = false) {
  return (
    list
      .map((a) =>
        panel(
          `<b>${esc(a.property_title)} · ${appStates[a.status]}</b><p>${[a.name, a.phone, a.email, a.preferred_time, a.message].map(esc).join(' · ')}</p>${admin ? `<select onchange="adminChange('applications/${a.id}/status',{status:this.value})">${options(appStates, a.status)}</select>` : ''}`,
        ),
      )
      .join('') || '<p class="sub">Нет заявок</p>'
  );
}
async function accountSection(k) {
  el('profile').hidden = k !== 'profile';
  if (k === 'profile') return '';
  if (k === 'favorites') {
    const { properties } = await api('favorites');
    Meken.favoriteIds = new Set(properties.map((p) => +p.id));
    return properties.length
      ? '<div class="cards">' + properties.map((p) => card(p, 'fav')).join('') + '</div>'
      : 'В избранном пока нет объявлений';
  }
  if (k === 'inbox')
    return (
      '<h2>Входящие</h2>' +
      applications((await api('incoming')).applications) +
      '<h2>Отправленные</h2>' +
      applications((await api('applications/my')).applications)
    );
  const r = await api('my/properties');
  own = r.properties;
  legacyList = r.legacy;
  return (
    button('Создать объявление', 'editListing()', true) +
    '<div class="cards">' +
    own.map((p) => card(p, 'mine')).join('') +
    '</div><h2>Уведомления</h2>' +
    (r.notifications
      .map((n) => panel(`${stamp(n.created_at)} · №${n.property_id || '—'} · ${esc(n.message)}`))
      .join('') || 'Уведомлений пока нет') +
    (r.legacy.length
      ? '<h2>Архив прежних заявок</h2>' +
        r.legacy
          .map((p, i) =>
            panel(
              esc(p.title) +
                ' · ' +
                esc(p.status) +
                ' ' +
                esc(p.admin_comment) +
                (p.status === 'PENDING'
                  ? ' Загрузите фото и отправьте заявку повторно. ' +
                    button('Перенести в редактор', `importOld(${i})`)
                  : ''),
            ),
          )
          .join('')
      : '')
  );
}
const adminTabs = {
  moderation: 'Модерация',
  complaints: 'Жалобы',
  users: 'Пользователи',
  directories: 'Справочники',
  audit_logs: 'Журнал действий',
  applications: 'Заявки',
  contacts: 'Сообщения',
};
const userTabs = { profile: 'Профиль', mine: 'Мои объявления', favorites: 'Избранное', inbox: 'Заявки' };
const reasons = {
  fraud: 'Мошенничество',
  incorrect: 'Неверная информация',
  duplicate: 'Дубликат',
  other: 'Другое',
};
const statuses = { PENDING: 'Открыта', RESOLVED: 'Закрыта', REJECTED: 'Отклонена' };
const kinds = { city: 'Город', district: 'Район', property_type: 'Тип жилья' };
let adminQuery = {},
  tabs;
async function adminChange(path, body, method = 'PATCH', ask = false) {
  if (ask) {
    body.reason = prompt('Укажите причину');
    if (!body.reason?.trim()) return;
  }
  await api('admin/' + path, body, method);
  if (section === 'directories') await loadDirs();
  await showSection(section, true);
}
function filterAdmin(e) {
  e.preventDefault();
  adminQuery = formData(e.target);
  showSection(section, true);
}
function diffValue(k, v) {
  return k === 'images' && Array.isArray(v)
    ? v
        .map(
          (url) =>
            `<a href="${esc(url)}" target="_blank" rel="noopener"><img class="thumb" src="${esc(url)}" alt="Фото"></a>`,
        )
        .join('')
    : valueText(k, v);
}
function directoryEdit(id, remove = false) {
  const d = dirs.find((x) => +x.id === id);
  if (remove && !confirm('Удалить запись?')) return;
  const name = remove ? '' : prompt('Новое название', d.name);
  if (!remove && !name?.trim()) return;
  adminChange('directories', { id, name }, 'POST');
}
async function adminSection(k) {
  const data = await api('admin/' + k + '?' + new URLSearchParams(adminQuery));
  let head = '',
    html = '';
  if (k === 'moderation')
    html = data
      .map((p) =>
        panel(`<h2>№${p.id} · ${esc(p.title)} · ${p.pending_changes ? 'Правки' : 'Публикация'}</h2>
 <p>Собственник №${p.created_by} · ${format(p.price)} ₸ · ${place(p)}</p>
 <div class="diff"><b>Поле</b><b>Было</b><b>Предложено</b>
 ${Object.entries(p.diff)
   .filter(([k, v]) => v.old != null || v.new != null)
   .map(
     ([k, v]) => `<div>${labels[k]}</div><div>${diffValue(k, v.old)}</div><div>${diffValue(k, v.new)}</div>`,
   )
   .join('')}</div>
 <div class="row">${button('Одобрить', `adminChange('moderation/${p.id}',{revision:${p.revision},action:'approve'},'POST')`, true)}
 ${button('Вернуть на доработку', `adminChange('moderation/${p.id}',{revision:${p.revision},action:'return'},'POST',true)`)}</div>`),
      )
      .join('');
  if (k === 'complaints') {
    head = `<form class="controls" onsubmit="filterAdmin(event)"><label>Дата<input type="date" name="date" value="${esc(adminQuery.date)}"></label><label>Причина<select name="reason"><option value="">Все</option>${options(reasons, adminQuery.reason)}</select></label><label>Статус<select name="status"><option value="">Все</option>${options(statuses, adminQuery.status)}</select></label><button class="primary">Применить</button></form>`;
    html = data
      .map((c) =>
        panel(`<b>${reasons[c.reason]} · ${statuses[c.status]}</b><p>${stamp(c.created_at)} · Автор №${c.user_id} · <a class="viewall" href="/property.html?id=${c.property_id}">${esc(c.title || 'Удалено')}</a></p><p>${esc(c.comment)}</p>
 <div class="row">${
   c.status === 'PENDING'
     ? Object.entries({ close: 'Закрыть', hide: 'Скрыть объявление', block: 'Заблокировать аккаунт' })
         .filter(([a]) => a === 'close' || (a === 'hide' ? c.property_id : c.created_by))
         .map(([a, n]) =>
           button(n, `adminChange('complaints/${c.id}',{action:'${a}'},'PATCH',${a !== 'close'})`),
         )
         .join('')
     : ''
 }</div>`),
      )
      .join('');
  }
  if (k === 'users') {
    head = `<form class="controls" onsubmit="filterAdmin(event)"><input name="q" placeholder="Имя, email, телефон" value="${esc(adminQuery.q)}"><button class="primary">Поиск</button></form>`;
    html = data
      .map((u) =>
        panel(
          `№${u.id} · ${[u.first_name, u.last_name, u.email, u.phone].map(esc).join(' · ')} ${u.role === 'admin' ? 'Администратор' : button(u.is_blocked ? 'Разблокировать' : 'Заблокировать', `adminChange('users/${u.id}',{is_blocked:${!u.is_blocked}},'PATCH',true)`)}`,
        ),
      )
      .join('');
  }
  if (k === 'directories') {
    head = `<form class="controls" onsubmit="event.preventDefault();adminChange('directories',formData(this),'POST')"><select name="kind" onchange="this.form.elements.parent.hidden=this.value==='city'"><option value="city">Город</option><option value="district">Район</option></select><select name="parent" hidden>${data
      .filter((d) => d.kind === 'city')
      .map((d) => `<option>${esc(d.name)}</option>`)
      .join(
        '',
      )}</select><input name="name" required placeholder="Название"><button class="primary">Добавить</button></form>`;
    html = data
      .map((d) =>
        panel(
          `${kinds[d.kind]} · ${esc(d.parent)} ${esc(d.name)} ${button('Переименовать', `directoryEdit(${d.id})`)}${d.code ? '' : button('Удалить', `directoryEdit(${d.id},true)`)}`,
        ),
      )
      .join('');
  }
  if (k === 'audit_logs')
    html = data
      .map((a) =>
        panel(
          `${stamp(a.created_at)} · ${esc(a.email)} · ${esc(a.object_type)} №${a.object_id} · ${esc(a.action)} · ${esc(a.reason)}`,
        ),
      )
      .join('');
  if (k === 'applications') html = applications(data.applications, true);
  if (k === 'contacts')
    html = data.messages
      .map((m) =>
        panel(
          [m.name, m.email, m.message].map(esc).join(' · ') +
            button(m.processed ? 'Открыть' : 'Обработано', `adminChange('contacts/${m.id}',{})`),
        ),
      )
      .join('');
  return head + (html || '<p class="sub">Записей нет</p>');
}
let sectionVersion = 0;
async function showSection(k, keep = false) {
  const n = ++sectionVersion;
  section = k;
  if (!keep) adminQuery = {};
  history.replaceState({}, '', '#' + k);
  el('sections').innerHTML = Object.entries(tabs)
    .map(
      ([key, name]) =>
        `<button class="tab ${key === k ? 'active' : ''}" onclick="showSection('${key}')">${name}</button>`,
    )
    .join('');
  const html = await (tabs === userTabs ? accountSection(k) : adminSection(k));
  if (n === sectionVersion) el('workspace').innerHTML = html;
}
async function loadDirs() {
  dirs = await api('directories');
  for (const d of dirs) if (d.code) types[d.code] = d.name;
}
document.addEventListener('DOMContentLoaded', async () => {
  if (!el('market') && !el('sections') && !el('propertyContent')) return;
  await loadDirs();
  if (el('propertyContent')) {
    await Meken.init();
    await loadProperty();
    return;
  }
  await Meken.init();
  if (el('market')) {
    window.addEventListener('popstate', filters);
    await filters();
    if (
      location.hash === '#catalog' &&
      performance.getEntriesByType('navigation')[0]?.type !== 'back_forward'
    )
      el('market').scrollIntoView();
    return;
  }
  tabs = el('userBox') ? userTabs : adminTabs;
  if (tabs === userTabs) {
    if (!Meken.user) {
      el('guestBox').style.display = 'block';
      return;
    }
    el('userBox').style.display = 'block';
    profileInfo();
  }
  const key = location.hash.slice(1);
  await showSection(Object.hasOwn(tabs, key) ? key : key === 'publish' ? 'mine' : Object.keys(tabs)[0]);
  if (key === 'publish' && tabs === userTabs) editListing();
});
document.addEventListener('click', (event) => {
  if (event.target.closest('a,button,.owner') || window.getSelection()?.toString()) return;
  const link = event.target.closest('.card')?.querySelector('.card-title-link[href]');
  if (link) link.click();
});
