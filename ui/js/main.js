import { $, ask, call, h, icon, listen, oops, toast } from './lib.js';
import { focusApp, forcedDialog, loadApps, revealCurrent, showPrograms, store } from './programs.js';
import { afterClose, openWizard, wizardOpen } from './wizard.js';
import * as pages from './pages.js';

const PAGES = [
  ['programs', 'Programs', (el) => showPrograms(el, 'desktop')], ['store', 'Store apps', (el) => showPrograms(el, 'store')], null,
  ['startup', 'Startup', pages.startup], ['junk', 'Junk files', pages.junk], ['tools', 'Windows tools', pages.tools], null,
  ['backups', 'Backups', pages.backups], ['history', 'History', pages.history], ['settings', 'Settings', (el) => pages.settings(el, status, lookForUpdate)],
];
let status;
let update = null; // { version, state: 'ready' | 'busy', percent }
let page = 'programs';

function go(id) {
  page = id;
  document.querySelectorAll('#nav button').forEach((b) => (b.dataset.page === id ? b.setAttribute('aria-current', 'page') : b.removeAttribute('aria-current')));
  // A fresh element per visit: a slow page cannot draw over a newer one.
  const el = h('main', { id: 'view', tabIndex: -1 });
  $('#view').replaceWith(el);
  return Promise.resolve(PAGES.find((p) => p?.[0] === id)[2](el)).catch(oops);
}

function notices() {
  const box = $('#notices');
  box.replaceChildren();
  if (update) box.append(updateNotice());
  if (!status.elevated) box.append(h('div.notice', {}, icon('warn'), h('span.grow', {}, 'Running without administrator rights. Many uninstallers, restore points and system-wide leftovers need them.'), h('button.btn.small', { onclick: () => call('restart_elevated').catch(oops) }, 'Restart as administrator')));
  if (status.pending.length) box.append(h('div.notice', {}, icon('history'), h('span.grow.clip', {}, `Removing ${status.pending.join(', ')} was interrupted.`),
    h('button.btn.small', { onclick: () => { clearPending(); openWizard(null, { resume: true }); } }, 'Scan for leftovers'),
    h('button.btn.small.plain', { onclick: () => { call('discard_pending'); clearPending(); } }, 'Dismiss')));
}
function updateNotice() {
  if (update.state === 'busy') return h('div.notice.news', { role: 'status' }, icon('update'), h('span.grow.num', {}, update.percent < 100 ? `Downloading Oxide ${update.version}… ${update.percent}%` : 'Installing. Oxide closes now and opens again when it is done.'));
  return h('div.notice.news', { role: 'status' }, icon('update'), h('span.grow', {}, `Oxide ${update.version} is available. You have ${status.version}.`),
    h('button.btn.small.plain', { onclick: () => call('open_release_page').catch(oops) }, 'What’s new'),
    h('button.btn.small.plain', { onclick: () => { update = null; notices(); } }, 'Later'),
    h('button.btn.small.go', { onclick: installUpdate }, 'Update'));
}

async function installUpdate() {
  update = { ...update, state: 'busy', percent: 0 };
  notices();
  try { await call('install_update'); }
  catch (e) { update = { ...update, state: 'ready' }; notices(); oops(e); }
}
listen('update', (percent) => { if (update) { update.percent = percent; notices(); } });

/** Quiet at launch: being offline is no reason to bother anyone. */
async function lookForUpdate(asked) {
  if (update?.state === 'busy') return;
  try {
    const version = await call('check_update');
    update = version ? { version, state: 'ready', percent: 0 } : null;
    notices();
    if (asked && !version) toast('Oxide is up to date');
  } catch (e) { if (asked) oops(e); }
}

function clearPending() { status.pending = []; notices(); }

function hunter() {
  const b = $('#hunter');
  let on = false;
  b.addEventListener('pointerdown', (e) => { if (e.button) return; on = true; b.setPointerCapture(e.pointerId); b.classList.add('on'); });
  b.addEventListener('pointerup', async () => {
    if (!on) return;
    on = false;
    b.classList.remove('on');
    const t = await call('pick_target').catch(oops);
    if (!t) return;
    if (t.isSelf) return ask({ title: 'Find a program by its window', body: 'Press the crosshair, keep the button down, drag onto any open window and let go. Oxide selects the app it belongs to.', buttons: [{ label: 'OK', value: 1 }] });
    if (t.appId) { await go(focusApp(t.appId) === 'store' ? 'store' : 'programs'); revealCurrent(); return; }
    if (t.isWindows) return ask({ title: 'That window belongs to Windows', body: t.exe, buttons: [{ label: 'OK', value: 1 }] });
    const y = await ask({ title: 'That program is not in the list', body: t.exe, buttons: [{ label: 'Cancel', value: null, kind: 'plain' }, { label: 'Remove its folder…', value: 1 }] });
    if (y) forcedDialog(null, t.folder);
  });
  b.addEventListener('lostpointercapture', () => { b.classList.remove('on'); });
}

document.addEventListener('keydown', (e) => {
  if (wizardOpen()) { if (e.key === 'F5') e.preventDefault(); return; }
  if (e.ctrlKey && e.key.toLowerCase() === 'f') { e.preventDefault(); $('#q')?.focus(); $('#q')?.select(); }
  if (e.key === 'F5') { e.preventDefault(); if (['programs', 'store'].includes(page)) loadApps().then(() => go(page)).catch(oops); else go(page); }
});
document.addEventListener('contextmenu', (e) => { if (!e.target.closest('input[type=text], .mono, .path')) e.preventDefault(); });

$('#nav').append(...PAGES.map((p) => (p ? h('button', { 'data-page': p[0], onclick: () => go(p[0]) }, icon(p[0]), p[1]) : h('div.gap'))));
afterClose.fn = () => go(page);
hunter();
[status, store.settings] = await Promise.all([call('status'), call('get_settings')]);
notices();
go('programs');
if (store.settings.checkUpdates) lookForUpdate(false);
