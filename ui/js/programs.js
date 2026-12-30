import { $, ask, bytes, call, day, face, fill, h, icon, oops, plural, toast } from './lib.js';
import { openWizard } from './wizard.js';

export const store = { apps: [], loaded: false, settings: null };
const ui = { sort: 'name', desc: false, query: '', current: null, picked: new Set(), kind: 'desktop' };
let root;

export async function loadApps() {
  const old = new Map(store.apps.map((a) => [a.id, a]));
  const apps = await call('list_apps');
  for (const a of apps) {
    const o = old.get(a.id);
    if (o) { a.iconUrl = o.iconUrl; if (!a.size) a.size = o.size; }
  }
  store.apps = apps;
  store.loaded = true;
  for (const id of ui.picked) if (!apps.some((a) => a.id === id)) ui.picked.delete(id);
  if (!apps.some((a) => a.id === ui.current)) ui.current = null;
  loadIcons();
}

async function loadIcons() {
  const need = store.apps.filter((a) => !a.iconUrl && !a.hidden).map((a) => a.id);
  for (let i = 0; i < need.length; i += 16) {
    const got = await call('icons', { ids: need.slice(i, i + 16) }).catch(() => ({}));
    for (const a of store.apps) {
      if (!got[a.id]) continue;
      a.iconUrl = got[a.id];
      const slot = document.querySelector(`[data-id="${CSS.escape(a.id)}"] > .tile`);
      slot?.replaceWith(face(a));
    }
  }
  if (ui.current) drawInspect();
  for (const a of store.apps.filter((a) => !a.size && !a.hidden)) {
    a.size = await call('size_of', { id: a.id }).catch(() => 0);
    const cell = document.querySelector(`[data-id="${CSS.escape(a.id)}"] .weight`);
    if (a.size) cell?.replaceWith(weight(a));
    if (a.id === ui.current) drawInspect();
  }
}

const visible = () => {
  const q = ui.query.toLowerCase();
  const dir = ui.desc ? -1 : 1;
  const key = { name: (a) => a.name.toLowerCase(), size: (a) => a.size, date: (a) => a.installDate }[ui.sort];
  return store.apps
    .filter((a) => a.kind === ui.kind && (store.settings.showHidden || !a.hidden))
    .filter((a) => !q || `${a.name} ${a.publisher}`.toLowerCase().includes(q))
    .sort((a, b) => (key(a) < key(b) ? -dir : key(a) > key(b) ? dir : 0));
};

function weight(a) {
  // Log scale: 1 MB is a dot, 100 GB fills the column.
  const w = a.size ? Math.max(3, Math.min(100, (Math.log10(a.size / 1e6 + 1) / 5) * 100)) : 0;
  return h('div.weight.num', {}, bytes(a.size) || '–', h('i', { style: `width:${w}%` }));
}

export async function showPrograms(el, kind) {
  root = el;
  if (ui.kind !== kind) Object.assign(ui, { kind, query: '', current: null });
  ui.picked.clear();
  const col = (id, label) => h('button', {
    'aria-sort': ui.sort === id ? (ui.desc ? 'descending' : 'ascending') : null,
    onclick: () => { ui.desc = ui.sort === id ? !ui.desc : id !== 'name'; ui.sort = id; showPrograms(el, kind); },
  }, label);
  const refresh = h('button.btn.icon.plain', { title: 'Refresh (F5)', 'aria-label': 'Refresh', onclick: async () => {
    refresh.classList.add('spin');
    await loadApps().catch(oops);
    showPrograms(el, kind);
  } }, icon('refresh'));
  fill(el, 
    h('div.head', {},
      h('div.grow', {}, h('h1', {}, kind === 'store' ? 'Store apps' : 'Programs'), h('div.sub', { id: 'count' }, '')),
      h('label.search', {}, icon('search'), h('input', { id: 'q', type: 'text', placeholder: 'Search name or publisher', value: ui.query, autocomplete: 'off', spellcheck: false, oninput: (e) => { ui.query = e.target.value; drawRows(); } })),
      refresh,
      kind === 'desktop' ? h('button.btn', { onclick: forcedDialog, title: 'For programs that are not in this list' }, 'Remove a folder…') : null,
      h('button.btn', { onclick: () => call('export_list').then((p) => p && toast(`Saved to ${p}`)).catch(oops) }, 'Export'),
    ),
    h('div.split', {},
      h('div.list', {},
        h('div.cols', {}, h('input.box', { type: 'checkbox', id: 'all', 'aria-label': 'Select all', onchange: (e) => { visible().forEach((a) => (e.target.checked ? ui.picked.add(a.id) : ui.picked.delete(a.id))); drawRows(); } }), h('span'), col('name', 'Name'), col('size', 'Size'), col('date', 'Installed')),
        h('div.rows', { id: 'rows', tabIndex: 0, role: 'listbox', 'aria-label': 'Installed apps', onkeydown: keys })),
      h('aside.inspect', { id: 'inspect' })),
  );
  if (!store.loaded) {
    $('#rows').append(h('div.empty', {}, h('p', {}, 'Reading installed apps…')));
    await loadApps().catch(oops);
    if (!el.isConnected || !$('#rows')) return;
  }
  drawRows();
}

function drawRows() {
  const list = visible();
  const rows = $('#rows');
  $('#count').textContent = plural(list.length, 'app') + (list.some((a) => a.size) ? `, ${bytes(list.reduce((s, a) => s + a.size, 0))}` : '');
  rows.classList.toggle('picking', ui.picked.size > 0);
  fill(rows, ...list.map((a) =>
    h('div.item', {
      'data-id': a.id, role: 'option', 'aria-selected': String(ui.current === a.id), class: ui.current === a.id ? 'on' : '',
      onclick: (e) => { if (e.target.type === 'checkbox') return; if (e.ctrlKey) toggle(a.id); else select(a.id); },
      ondblclick: (e) => { if (e.target.type !== 'checkbox') openWizard([a], {}); },
    },
      h('input.box', { type: 'checkbox', tabIndex: -1, checked: ui.picked.has(a.id), 'aria-label': `Select ${a.name}`, onchange: () => toggle(a.id) }),
      face(a),
      h('div.who', {}, h('p.clip', { title: a.name }, h('b', {}, a.name), a.broken ? h('span.tag', {}, 'Uninstaller missing') : null), h('div.clip', {}, [a.publisher, a.version].filter(Boolean).join(', ') || ' ')),
      weight(a),
      h('div.muted.num', {}, day(a.installDate)))));
  if (!list.length) rows.append(h('div.empty', {}, h('h2', {}, ui.query ? 'Nothing matches that search' : 'No apps here'), ui.query ? h('p', {}, 'A program that is missing from this list can still be removed with “Remove a folder”.') : null));
  const all = $('#all');
  const n = list.filter((a) => ui.picked.has(a.id)).length;
  all.checked = n > 0 && n === list.length;
  all.indeterminate = n > 0 && n < list.length;
  drawInspect();
}

function toggle(id) { ui.picked.has(id) ? ui.picked.delete(id) : ui.picked.add(id); const y = $('#rows').scrollTop; drawRows(); $('#rows').scrollTop = y; }

function select(id) {
  ui.current = id;
  document.querySelectorAll('.item').forEach((r) => { const on = r.dataset.id === id; r.classList.toggle('on', on); r.setAttribute('aria-selected', on); if (on) r.scrollIntoView({ block: 'nearest' }); });
  drawInspect();
}

function keys(e) {
  const list = visible();
  const i = list.findIndex((a) => a.id === ui.current);
  const go = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: list.length - 1, PageDown: i + 10, PageUp: i - 10 }[e.key];
  if (go !== undefined && list.length) { e.preventDefault(); select(list[Math.max(0, Math.min(list.length - 1, go))].id); }
  else if (e.key === ' ' && i >= 0) { e.preventDefault(); toggle(ui.current); }
  else if ((e.key === 'Enter' || e.key === 'Delete') && i >= 0) openWizard(ui.picked.size ? chosen() : [list[i]], {});
}

const chosen = () => store.apps.filter((a) => ui.picked.has(a.id));

function drawInspect() {
  const box = $('#inspect');
  if (!box) return;
  if (ui.picked.size) {
    const apps = chosen();
    const size = apps.reduce((s, a) => s + a.size, 0);
    fill(box, 
      h('h2', { style: 'margin-top:14px' }, plural(apps.length, 'app') + ' selected'),
      size ? h('p.muted', {}, `${bytes(size)} in total`) : null,
      h('div.acts', {}, h('button.btn.out', { onclick: () => openWizard(apps, {}) }, `Uninstall ${plural(apps.length, 'app')}`), h('button.btn.plain', { onclick: () => { ui.picked.clear(); drawRows(); } }, 'Clear selection')),
      h('p.muted', {}, 'Each uninstaller runs in turn. Leftovers from all of them are reviewed together at the end.'));
    return;
  }
  const a = store.apps.find((x) => x.id === ui.current);
  if (!a) { fill(box, h('div.empty', {}, h('p', {}, 'Select an app to see its details, or tick several to remove them together.'))); return; }
  const fact = (k, v, mono) => (v ? h('div', {}, h('dt', {}, k), h('dd', { class: mono ? 'mono' : '' }, v)) : null);
  fill(box, 
    face(a, 'face'),
    h('h2', {}, a.name),
    a.publisher ? h('p.muted', {}, a.publisher) : null,
    h('div.acts', {},
      a.broken
        ? h('button.btn.out', { onclick: () => openWizard([a], { forced: true }) }, 'Remove by force')
        : h('button.btn.out', { onclick: () => openWizard([a], {}) }, 'Uninstall'),
      a.broken || a.kind === 'store' ? null : h('button.btn', { onclick: () => openWizard([a], { forced: true }), title: 'Skip its uninstaller and clean up directly' }, 'Remove by force')),
    a.broken ? h('p.muted', {}, 'Its own uninstaller is gone, so Oxide removes the files and registry entries itself.') : null,
    h('dl', {},
      fact('Version', a.version), fact('Size', bytes(a.size)), fact('Installed', day(a.installDate)),
      fact('Installer', [a.installer, a.arch, a.kind === 'desktop' && (a.scope === 'user' ? 'just you' : 'all users')].filter(Boolean).join(', ')),
      fact('Location', a.installLocation, true), fact('Comment', a.comment)),
    h('div.row.wrap', {},
      h('button.btn.small', { onclick: () => call('reveal_app', { id: a.id }).catch(oops) }, icon('folder'), 'Folder'),
      a.registryKey ? h('button.btn.small', { onclick: () => call('open_app_key', { id: a.id }).catch(oops) }, icon('key'), 'Registry') : null,
      a.website ? h('button.btn.small', { onclick: () => call('open_website', { id: a.id }).catch(oops) }, icon('open'), 'Website') : null),
  );
}

export async function forcedDialog(_, folder = '') {
  const path = h('input', { type: 'text', value: folder, placeholder: 'C:\\Program Files\\Example', autocomplete: 'off', spellcheck: false });
  const name = h('input', { type: 'text', placeholder: 'Only needed if the folder has a different name', autocomplete: 'off', spellcheck: false });
  const content = h('div', {},
    h('label.field', {}, h('span', {}, 'Program folder'), h('div.row', {}, path, h('button.btn', { type: 'button', onclick: async () => { const p = await call('pick_folder').catch(oops); if (p) path.value = p; } }, 'Browse…'))),
    h('label.field', {}, h('span', {}, 'Program name'), name));
  const go = await ask({
    title: 'Remove a program that is not listed',
    body: 'Point to where it is installed. Oxide looks for everything that belongs to it, and you choose what goes.',
    content, buttons: [{ label: 'Cancel', value: null, kind: 'plain' }, { label: 'Continue', value: 'go', kind: 'out' }],
  });
  if (!go) return;
  openWizard(null, { forced: true, folder: path.value, name: name.value });
}

export function focusApp(id) {
  ui.query = '';
  ui.current = id;
  ui.kind = store.apps.find((a) => a.id === id)?.kind || 'desktop';
  return ui.kind;
}
export const revealCurrent = () => ui.current && select(ui.current);
