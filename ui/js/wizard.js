// The uninstall flow: prepare, restore point, own uninstaller, scan, review.
import { $, ask, bytes, call, extraVersion, face, fill, h, icon, listen, oops, plural, toast } from './lib.js';
import { loadApps, store } from './programs.js';

const KINDS = { folder: 'folder', file: 'file', shortcut: 'link', regKey: 'key', regValue: 'value', service: 'gear', task: 'history', pathEntry: 'value' };
const GROUPS = [
  ['certain', 'Belongs to the app', 'It is the app’s own folder or registration, or points into it'],
  ['strong', 'Named after the app', 'Found where programs usually keep their data'],
  ['possible', 'Might belong to it', 'Loose matches. Check each one before ticking it'],
];
const METHODS = { vault: 'Move files to an Oxide backup', recycle: 'Move files to the Recycle Bin', permanent: 'Delete files permanently' };

let w = null;
export const wizardOpen = () => !!w;
export let afterClose = { fn: () => {} };

listen('scan', (p) => progress(p));
listen('remove', (p) => progress(p));
function progress({ label, percent }) {
  const bar = $('#wizard .bar i');
  if (!bar) return;
  bar.style.width = percent + '%';
  $('#wizard .now-label').textContent = label;
}

export async function openWizard(apps, opts) {
  if (w) return;
  w = { apps: [], forced: !!opts.forced, mode: store.settings.scanMode, restore: store.settings.restorePoint, step: 'prepare', busy: false, reboot: false, outcomes: [] };
  try {
    w.apps = opts.resume ? await call('resume_pending')
      : apps ? await call('begin', { ids: apps.map((a) => a.id), forced: w.forced })
      : await call('begin_forced', { folder: opts.folder, name: opts.name });
  } catch (e) { w = null; return oops(e); }
  for (const a of w.apps) a.iconUrl = store.apps.find((x) => x.id === a.id)?.iconUrl;
  w.resume = !!opts.resume;
  $('#wizard').hidden = false;
  $('#app').inert = true;
  prepare();
}

async function close(keepPending = false) {
  if (!w) return;
  await call('end_session', { keepPending }).catch(oops);
  w = null;
  $('#wizard').hidden = true;
  $('#app').inert = false;
  await loadApps().catch(oops);
  afterClose.fn();
}

const title = () => (w.apps.length === 1 ? w.apps[0].name : plural(w.apps.length, 'app'));

function frame(step, inner, foot, { wide = false, canClose = true } = {}) {
  w.step = step;
  const steps = [['prepare', 'Prepare'], ['point', 'Restore point', !w.restore || w.resume], ['uninstall', w.apps.length > 1 ? 'Run uninstallers' : 'Run its uninstaller', w.forced || w.resume], ['scan', 'Scan for leftovers'], ['review', 'Review'], ['done', 'Done']];
  const at = steps.findIndex((s) => s[0] === step);
  fill($('#wizard'), 
    h('div.track', {},
      w.apps.length === 1 ? face(w.apps[0], 'face') : null,
      h('h2', {}, title()),
      w.apps.length === 1 ? h('p.muted', {}, extraVersion(w.apps[0])) : null,
      h('ol.steps', {}, steps.map(([, label, skip], i) => h('li', { class: skip ? 'skip' : i < at || step === 'done' ? 'done' : i === at ? 'now' : '', 'aria-current': i === at ? 'step' : null }, label))),
      canClose ? h('button.btn.plain', { onclick: () => close(w.reboot) }, step === 'done' ? 'Close' : 'Cancel') : null),
    h('section.pane', {}, h('div.inner', { class: wide ? 'wide' : '' }, inner), foot ? h('div.foot', {}, foot) : null));
}

// ---------------------------------------------------------------- prepare

function prepare() {
  const one = w.apps.length === 1;
  const known = w.apps.some((a) => a.folders.length);
  const modes = [
    ['safe', 'Safe', 'Only what the app registered, or what points into its folder'],
    ['moderate', 'Moderate', 'Also settings and data stored under its name. Best for most apps'],
    ['advanced', 'Advanced', 'Also loose matches. Needs a careful look before you delete'],
  ];
  frame('prepare', [
    h('h1', {}, w.resume ? `Finish removing ${title()}` : w.forced ? `Remove ${title()} by force` : `Uninstall ${title()}`),
    h('p', {}, w.resume ? 'The uninstall was interrupted, probably by a restart. Oxide can look for what is left.'
      : w.forced ? 'Its own uninstaller is skipped. Oxide finds the program’s files and registry entries, and you choose what goes.'
      : one ? 'Oxide starts the app’s own uninstaller first. When that has finished, it looks for anything left behind and shows it to you.'
      : 'Oxide runs each app’s own uninstaller in turn, then shows you everything they left behind.'),
    h('div', { style: 'margin-top:14px' },
      w.resume ? null : h('label.opt', {}, h('input.switch', { type: 'checkbox', checked: w.restore, onchange: (e) => { w.restore = e.target.checked; prepare(); } }),
        h('span', {}, h('b', {}, 'Create a system restore point first'), h('p', {}, 'Lets Windows undo system changes if something goes wrong. Takes up to a minute.'))),
      h('div.opt', {}, h('div.grow', {}, h('b', {}, 'How far to look for leftovers'),
        h('div.modes', {}, modes.map(([id, name, why]) => h('label', {}, h('input', { type: 'radio', name: 'mode', checked: w.mode === id, onchange: () => (w.mode = id) }), h('b', {}, name), h('small', {}, why)))))),
      !one && !w.forced && !w.resume ? h('label.opt', {}, h('input.switch', { type: 'checkbox', checked: store.settings.quietBatch, onchange: (e) => (store.settings.quietBatch = e.target.checked) }),
        h('span', {}, h('b', {}, 'Run silently where possible'), h('p', {}, 'Skips the uninstallers’ own questions, including whether to keep your settings.'))) : null),
    one && !w.forced && !w.resume && w.apps[0].command ? h('div.cmd.mono', { title: 'Command that will run' }, w.apps[0].command) : null,
    w.forced && !known ? h('p.muted', { style: 'margin-top:14px' }, 'The install folder is not known, so Oxide can only search by name.') : null,
  ], [h('span.grow'), h('button.btn.out', { onclick: start }, w.resume || w.forced ? 'Scan' : one ? 'Uninstall' : `Uninstall ${plural(w.apps.length, 'app')}`)]);
}

async function start() {
  if (w.busy) return;
  w.busy = true;
  if (w.resume) return scanNow(w.apps.map((_, i) => i));
  if (w.restore) return point();
  return afterPoint();
}
const afterPoint = () => (w.forced ? scanNow(w.apps.map((_, i) => i)) : runNext(0));

// ----------------------------------------------------------- restore point

async function point() {
  frame('point', [h('h1', {}, 'Creating a restore point'), h('p', {}, 'Windows is saving its current state. Nothing has been changed yet.'), h('div.bar.wait', {}, h('i'))], null, { canClose: false });
  let r;
  try { r = await call('make_restore_point'); } catch (e) { r = { ok: false, message: String(e) }; }
  if (r.ok) { w.pointMade = true; return afterPoint(); }
  // The user asked for a safety net, so never go on without one unasked.
  frame('point', [
    h('h1', {}, 'No restore point was made'), h('p', {}, r.message + ' Nothing has been changed.'),
    h('div.choices', {},
      r.disabled ? h('button.btn', { onclick: async (e) => {
        e.target.disabled = true;
        try { await call('enable_protection'); point(); } catch (x) { oops(x); e.target.disabled = false; }
      } }, 'Turn on System Protection and retry') : h('button.btn', { onclick: point }, 'Try again'),
      h('button.btn', { onclick: () => { w.restore = false; afterPoint(); } }, 'Continue without one')),
  ]);
}

// ------------------------------------------------------- own uninstaller(s)

async function runNext(i) {
  if (i >= w.apps.length) {
    const ok = w.outcomes.map((o, n) => (o.scan ? n : -1)).filter((n) => n >= 0);
    if (!ok.length) return done(null);
    if (w.reboot) return rebootFirst(ok);
    return scanNow(ok);
  }
  const a = w.apps[i];
  const many = w.apps.length > 1;
  if (!a.hasUninstaller) return problem(i, `${a.name} has no working uninstaller`, 'The program it registered is missing. You can remove the app by force instead.', false);
  const began = Date.now();
  const clock = h('span.num', {}, '0:00');
  const tick = setInterval(() => { const s = Math.floor((Date.now() - began) / 1000); clock.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; }, 500);
  frame('uninstall', [
    h('h1', {}, `${a.name} is being uninstalled`),
    h('p', {}, 'Follow the steps in its own window. Oxide waits until every part of the uninstaller has closed, then moves on.'),
    h('div.bar.wait', {}, h('i')), h('p.muted', {}, 'Running for ', clock),
    many ? h('ol.queue', {}, w.apps.map((x, n) => h('li', { class: n === i ? 'now' : '' }, h('span.grow.clip', {}, x.name), h('span', {}, n < i ? (w.outcomes[n].scan ? 'Uninstalled' : 'Skipped') : n === i ? 'Running' : 'Waiting')))) : null,
    h('div.choices', {}, h('button.btn', { onclick: () => call('stop_waiting') }, 'It has finished, continue')),
  ], null, { canClose: false });
  let o;
  try { o = await call('run_uninstaller', { index: i, quiet: many && store.settings.quietBatch }); }
  catch (e) { clearInterval(tick); return problem(i, `${a.name}’s uninstaller could not run`, String(e), true); }
  clearInterval(tick);
  if (o.rebootRequired) w.reboot = true;
  if (o.stillInstalled) return problem(i, `${a.name} is still installed`, o.message || 'Its uninstaller closed without removing it. It may have been cancelled.', true);
  w.outcomes[i] = { scan: true };
  runNext(i + 1);
}

function problem(i, head, why, retry) {
  const many = w.apps.length > 1;
  frame('uninstall', [h('h1', {}, head), h('p', {}, why), h('div.choices', {},
    retry ? h('button.btn', { onclick: () => runNext(i) }, 'Run the uninstaller again') : null,
    h('button.btn', { onclick: async () => {
      const y = await ask({ title: `Remove ${w.apps[i].name} by force?`, body: 'It is still installed. Oxide will list its program files and registry entries for removal. You still get to review them first.', buttons: [{ label: 'Cancel', value: null, kind: 'plain' }, { label: 'Scan for its files', value: 1, kind: 'out' }] });
      if (y) { w.outcomes[i] = { scan: true }; runNext(i + 1); }
    } }, 'Remove by force'),
    many ? h('button.btn', { onclick: () => { w.outcomes[i] = { scan: false }; runNext(i + 1); } }, 'Skip this app') : null)]);
}

function rebootFirst(ok) {
  frame('scan', [h('h1', {}, 'Windows wants to restart first'), h('p', {}, 'The uninstaller finishes its work during a restart. Scanning now can list files that are about to disappear anyway. If you restart, open Oxide again and it offers to pick up from here.'),
    h('div.choices', {}, h('button.btn', { onclick: () => close(true) }, 'Close, I’ll restart now'), h('button.btn', { onclick: () => { w.reboot = false; scanNow(ok); } }, 'Scan now anyway'))], null, { canClose: false });
}

// ------------------------------------------------------------------- scan

async function scanNow(indices) {
  w.indices = indices;
  frame('scan', [h('h1', {}, 'Looking for leftovers'), h('p', {}, 'Reading only. Nothing is removed until you have reviewed it.'), h('div.bar', {}, h('i')), h('p.muted.now-label', {}, 'Starting'),
    h('div.choices', {}, h('button.btn', { onclick: () => { w.cut = true; call('cancel_scan'); } }, 'Stop here and show what was found'))], null, { canClose: false });
  let r;
  try { r = await call('scan', { indices, mode: w.mode }); }
  catch (e) { w.busy = false; frame('scan', [h('h1', {}, 'The scan failed'), h('p', {}, String(e)), h('div.choices', {}, h('button.btn', { onclick: () => scanNow(indices) }, 'Try again'))]); return; }
  w.items = r.items;
  w.running = r.running;
  w.sel = new Set(r.items.filter((l) => l.selected).map((l) => l.id));
  if (!r.items.length) return done({ removed: 0, failed: 0, restart: 0, freed: 0, results: [], backups: [] });
  w.tab = r.items.some((l) => isFile(l)) ? 'files' : 'registry';
  w.method = store.settings.deleteMethod;
  w.closeRunning = false;
  review();
}

// ----------------------------------------------------------------- review

const isFile = (l) => ['folder', 'file', 'shortcut'].includes(l.kind);
const inTab = (l) => isFile(l) === (w.tab === 'files');

function review() {
  const nf = w.items.filter(isFile).length;
  const tab = (id, label, n) => h('button', { role: 'tab', 'aria-selected': String(w.tab === id), disabled: !n, onclick: () => { w.tab = id; review(); } }, `${label} (${n})`);
  const shown = w.items.filter(inTab);
  const setAll = (list, on) => { list.forEach((l) => (on ? w.sel.add(l.id) : w.sel.delete(l.id))); drawFinds(); };
  const method = h('select', { 'aria-label': 'What happens to files', onchange: (e) => (w.method = e.target.value) }, Object.entries(METHODS).map(([v, t]) => h('option', { value: v, selected: v === w.method }, t)));
  frame('review', [
    h('div.review-head', {}, h('h1', {}, `${plural(w.items.length, 'leftover')} found`), h('p', {}, 'Ticked items are removed. Registry entries are always backed up first, so you can undo this under Backups.')),
    h('div.tabs', { role: 'tablist' }, tab('files', 'Files and folders', nf), tab('registry', 'Registry and system', w.items.length - nf), h('span.grow'),
      h('button.btn.plain.small', { onclick: () => setAll(shown.filter((l) => l.confidence !== 'possible'), true) }, 'Tick recommended'),
      h('button.btn.plain.small', { onclick: () => setAll(shown, false) }, 'Untick all')),
    h('div.finds', { id: 'finds' }),
  ], [h('div.grow', {}, h('b.num', { id: 'sum' }, ''),
        w.running.length ? h('label.row', { style: 'margin-top:4px' }, h('input.box', { type: 'checkbox', checked: w.closeRunning, onchange: (e) => (w.closeRunning = e.target.checked) }), h('span.muted.clip', { title: w.running.join(', ') }, `Close ${w.running.slice(0, 3).join(', ')}${w.running.length > 3 ? ` and ${w.running.length - 3} more` : ''} first (still running)`)) : null),
      method, h('button.btn', { onclick: () => done(null) }, 'Keep everything'), h('button.btn.out', { id: 'go', onclick: removeNow }, 'Remove')], { wide: true });
  drawFinds();
}

function splitPath(l) {
  const full = l.kind === 'regValue' ? `${l.path} → ${l.value}` : l.kind === 'pathEntry' ? `PATH → ${l.value}` : l.kind === 'service' ? l.value || l.path : l.path;
  const cut = l.kind === 'regValue' ? l.path.length : full.lastIndexOf('\\', full.length - 2);
  return cut > 0 ? [full.slice(0, cut), full.slice(cut)] : ['', full];
}

function drawFinds() {
  const box = $('#finds');
  const y = box.scrollTop;
  const many = w.apps.length > 1;
  fill(box, ...GROUPS.flatMap(([c, name, why]) => {
    const list = w.items.filter((l) => inTab(l) && l.confidence === c);
    if (!list.length) return [];
    const on = list.filter((l) => w.sel.has(l.id)).length;
    const all = h('input.box', { type: 'checkbox', 'aria-label': `Tick all: ${name}`, checked: on === list.length, onchange: (e) => { list.forEach((l) => (e.target.checked ? w.sel.add(l.id) : w.sel.delete(l.id))); drawFinds(); } });
    all.indeterminate = on > 0 && on < list.length;
    return [h('div.group', { class: c }, all, h('span.dot'), h('b', {}, name), h('span.muted.clip', {}, why)),
      ...list.map((l) => {
        const [a, z] = splitPath(l);
        return h('div.find', {},
          h('input.box', { type: 'checkbox', checked: w.sel.has(l.id), 'aria-label': l.path, onchange: (e) => { e.target.checked ? w.sel.add(l.id) : w.sel.delete(l.id); drawFinds(); } }),
          icon(KINDS[l.kind]),
          h('div', { style: 'min-width:0' }, h('div.path', { title: a + z }, h('span.a', {}, a), h('span.z', {}, z)), h('small.clip', {}, (many ? l.app + ': ' : '') + l.reason)),
          h('span.muted.num', {}, l.files ? `${bytes(l.size) || '0 B'}, ${plural(l.files, 'file')}` : isFile(l) && l.kind === 'folder' ? 'empty' : ''),
          h('button.btn.plain.icon.small.go', { title: 'Show where this is', 'aria-label': 'Show where this is', onclick: () => call('reveal_item', { id: l.id }).catch(oops) }, icon('open')));
      })];
  }));
  box.scrollTop = y;
  const s = w.items.filter((l) => w.sel.has(l.id));
  const size = s.reduce((t, l) => t + l.size, 0);
  $('#sum').textContent = `${plural(s.length, 'item')} ticked${size ? `, ${bytes(size)}` : ''}`;
  $('#go').disabled = !s.length;
}

async function removeNow() {
  const s = w.items.filter((l) => w.sel.has(l.id));
  const loose = s.filter((l) => l.confidence === 'possible').length;
  const files = s.some(isFile);
  if (w.method === 'permanent' && files || loose) {
    const body = [w.method === 'permanent' && files ? 'Files are deleted permanently and cannot be brought back.' : '', loose ? `${plural(loose, 'item is', 'items are')} only a loose match and may belong to something else.` : ''].filter(Boolean).join(' ');
    if (!(await ask({ title: `Remove ${plural(s.length, 'item')}?`, body, buttons: [{ label: 'Go back', value: null, kind: 'plain' }, { label: 'Remove', value: 1, kind: 'out' }] }))) return;
  }
  frame('review', [h('h1', {}, 'Removing leftovers'), h('p', {}, 'Backing up first, then removing.'), h('div.bar', {}, h('i')), h('p.mono.muted.now-label.clip', {}, '')], null, { canClose: false });
  try { done(await call('remove_items', { ids: [...w.sel], method: w.method, closeRunning: w.closeRunning })); }
  catch (e) { oops(e); review(); }
}

// ------------------------------------------------------------------- done

function done(r) {
  w.busy = false;
  const failed = r?.results.filter((x) => x.status !== 'removed' ) || [];
  const gone = w.forced || w.resume || w.outcomes.some((o) => o?.scan);
  const nothing = r && !r.results.length;
  const head = !gone ? 'Nothing was changed' : failed.some((x) => x.status === 'failed') ? 'Removed, with a few exceptions' : w.forced && (!r || nothing) ? (nothing ? 'Nothing was found' : 'Nothing was removed') : `${title()} ${w.apps.length > 1 ? 'are' : 'is'} gone`;
  const facts = [];
  if (r?.removed) facts.push(`${plural(r.removed, 'leftover')} removed${r.freed ? `, ${bytes(r.freed)} ${{ vault: 'moved out of the way', recycle: 'moved to the Recycle Bin', permanent: 'freed' }[w.method]}` : ''}.`);
  if (nothing && !w.forced) facts.push('It left nothing behind that Oxide could find.');
  if (r === null && gone && w.items) facts.push('The leftovers were kept.');
  if (r?.restart) facts.push('Some files are in use and go when Windows restarts.');
  if (w.pointMade) facts.push('A restore point was made beforehand.');
  frame('done', [
    h('h1', {}, head), h('p', {}, facts.join(' ')),
    r?.backups.length && w.method === 'vault' && r.freed ? h('p.muted', { style: 'margin-top:12px;max-width:62ch' }, 'The files stay on your drive inside the backup until you delete it. Once you are sure everything works, delete it under Backups to get the space back.') : null,
    failed.length ? h('div', { style: 'margin-top:22px' }, h('h3.section', {}, 'Not removed yet'), failed.map((x) => {
      const l = w.items.find((i) => i.id === x.id);
      const [a, z] = splitPath(l);
      return h('div.card', {}, icon(KINDS[l.kind]), h('div.grow', {}, h('div.find.failed', { style: 'padding:0;display:block' }, h('div.path', { title: a + z }, h('span.a', {}, a), h('span.z', {}, z))), h('div', {}, x.message)));
    })) : null,
    r?.backups.length ? h('div.choices', {}, h('button.btn', { onclick: async (e) => {
      e.target.disabled = true;
      let bad = false;
      for (const id of r.backups) {
        const rep = await call('restore_backup', { id }).catch((x) => ({ problems: [String(x)] }));
        bad ||= rep.problems.length > 0;
        toast(rep.problems.length ? rep.problems[0] : `Put back ${plural(rep.restored, 'item')}`);
      }
      if (bad) e.target.disabled = false;
      else e.target.textContent = 'Cleanup undone';
    } }, 'Undo the cleanup')) : null,
  ], [h('span.grow'), h('button.btn', { onclick: () => close(false) }, 'Close')]);
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && w && !$('#dialog').open && ['prepare', 'done'].includes(w.step) && !w.busy) close(false);
});
