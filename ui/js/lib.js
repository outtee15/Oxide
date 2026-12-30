// Small helpers shared by every page. Text always goes in as text nodes, so
// nothing read from the registry can become markup.
const { core, event } = window.__TAURI__;
export const call = (cmd, args) => core.invoke(cmd, args);
export const listen = (name, fn) => event.listen(name, (e) => fn(e.payload));
export const $ = (s, root = document) => root.querySelector(s);

export function h(tag, props, ...kids) {
  const [name, ...cls] = tag.split('.');
  const el = document.createElement(name || 'div');
  if (cls.length) el.className = cls.join(' ');
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className += ' ' + v;
    else if (k in el && k !== 'style' && k !== 'list') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...real(kids));
  return el;
}
const real = (kids) => kids.flat(3).filter((k) => k != null && k !== false && k !== '');
/** replaceChildren that ignores empty slots instead of printing "null". */
export const fill = (el, ...kids) => el.replaceChildren(...real(kids));

export function icon(name) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  s.setAttribute('class', 'ic');
  s.setAttribute('viewBox', '0 0 20 20');
  s.setAttribute('aria-hidden', 'true');
  const u = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  u.setAttribute('href', '#i-' + name);
  s.append(u);
  return s;
}

export function bytes(n) {
  if (!n) return '';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(4, Math.floor(Math.log(n) / Math.log(1024)));
  const v = n / 1024 ** i;
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}
export const plural = (n, one, many = one + 's') => `${n.toLocaleString()} ${n === 1 ? one : many}`;
// Many apps already carry their version in the name.
export const extraVersion = (a) => (a.version && !a.name.includes(a.version) ? a.version : '');
export const day = (iso) => (iso ? new Date(iso + 'T12:00').toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '');
export const when = (s) => new Date(s * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

let timer;
export function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.add('on');
  clearTimeout(timer);
  timer = setTimeout(() => t.classList.remove('on'), 4500);
}
export const oops = (e) => toast(String(e));

/** Modal question. Resolves to the chosen button's value, or null. */
export function ask({ title, body, content, buttons }) {
  const d = $('#dialog');
  return new Promise((done) => {
    const finish = (v) => { d.onclose = null; if (d.open) d.close(); done(v); };
    fill(d,
      h('h2', {}, title),
      body ? h('p', {}, body) : null,
      content || '',
      h('div.choices', {}, buttons.map((b) => h('button.btn', { class: b.kind || '', onclick: () => finish(b.value) }, b.label))),
    );
    d.onclose = () => finish(null);
    d.showModal();
  });
}

export function face(app, cls = '') {
  if (app.iconUrl) return h('img', { class: cls, src: app.iconUrl, alt: '' });
  return h('div.tile', { class: cls, 'aria-hidden': 'true' }, (app.name.match(/[\p{L}\p{N}]/u) || ['?'])[0].toUpperCase());
}
