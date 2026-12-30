import { ask, bytes, call, extraVersion, fill, h, icon, oops, plural, toast, when } from './lib.js';
import { store } from './programs.js';

const head = (title, sub, ...acts) => h('div.head', {}, h('div.grow', {}, h('h1', {}, title), sub ? h('div.sub', {}, sub) : null), acts);
const empty = (t, p) => h('div.empty', {}, h('h2', {}, t), p ? h('p', {}, p) : null);
const sure = (title, body, label) => ask({ title, body, buttons: [{ label: 'Cancel', value: null, kind: 'plain' }, { label, value: 1, kind: 'out' }] });

export async function startup(el) {
  fill(el, head('Startup', 'Reading…'));
  const list = await call('startup_list');
  const on = list.filter((i) => i.enabled).length;
  fill(el, head('Startup', `${on} of ${plural(list.length, 'program')} start with Windows`),
    h('div.body', {}, h('p.lede', {}, 'Turn off what you don’t need at sign-in. It is the same switch Task Manager uses, so you can turn it back on at any time.'),
      list.length ? list.map((i) => h('div.card', { class: i.enabled ? '' : 'off' },
        h('input.switch', { type: 'checkbox', checked: i.enabled, 'aria-label': `Start ${i.name} with Windows`, onchange: async (e) => {
          try { await call('startup_toggle', { id: i.id, on: e.target.checked }); } catch (x) { oops(x); }
          startup(el);
        } }),
        h('div.grow', {}, h('p.clip', {}, h('b', {}, i.name), i.exists ? null : h('span.tag', {}, 'Program missing')), h('div.clip.mono', { title: i.command }, i.command)),
        h('span.muted', {}, i.scope),
        h('button.btn.small', { onclick: async () => {
          if (!(await sure(`Remove ${i.name} from startup?`, 'The entry is deleted, not just turned off. The program itself stays, and you can put the entry back under Backups.', 'Remove entry'))) return;
          await call('startup_remove', { id: i.id }).then(() => toast(`${i.name} no longer starts with Windows`)).catch(oops);
          startup(el);
        } }, 'Remove'))) : empty('Nothing starts with Windows')));
}

export async function junk(el) {
  fill(el, head('Junk files', 'Measuring…'));
  const groups = await call('junk_scan');
  const pick = new Set(groups.filter((g) => g.size && g.id !== 'recycle').map((g) => g.id));
  const sum = h('span.big');
  const go = h('button.btn.out', { onclick: async () => {
    const names = groups.filter((g) => pick.has(g.id)).map((g) => g.name.toLowerCase()).join(', ');
    if (!(await sure(`Delete ${sum.textContent} of junk?`, `This permanently deletes: ${names}.`, 'Delete'))) return;
    go.disabled = true;
    const r = await call('junk_clean', { ids: [...pick] }).catch(oops);
    if (r) toast(`Freed ${bytes(r[0]) || '0 B'}${r[1] ? `. ${plural(r[1], 'file')} in use or protected` : ''}`);
    junk(el);
  } }, 'Delete selected');
  const draw = () => { const n = groups.filter((g) => pick.has(g.id)).reduce((s, g) => s + g.size, 0); sum.textContent = bytes(n) || '0 B'; go.disabled = !n; };
  draw();
  fill(el, head('Junk files'), h('div.body', {},
    h('p.lede', {}, 'Temporary files that Windows and programs leave behind. Anything used in the last 24 hours is left alone.'),
    groups.map((g) => h('label.card', {}, h('input.box', { type: 'checkbox', checked: pick.has(g.id), disabled: !g.files, onchange: (e) => { e.target.checked ? pick.add(g.id) : pick.delete(g.id); draw(); } }),
      h('div.grow', {}, h('b', {}, g.name), h('div', {}, g.detail)), h('span.num.muted', {}, g.files ? plural(g.files, g.id === 'recycle' ? 'item' : 'file') : 'Clean'), h('b.num', { style: 'width:80px;text-align:right' }, bytes(g.size)))),
    h('div.total', {}, h('div.grow', {}, sum), go)));
}

export async function backups(el) {
  fill(el, head('Backups', 'Reading…'));
  const list = await call('backups');
  const points = h('div', {}, h('p.muted', {}, 'Reading…'));
  fill(el, head('Backups', list.length ? `${plural(list.length, 'backup')}, ${bytes(list.reduce((s, b) => s + b.size, 0)) || '0 B'}` : ''), h('div.body', {},
    h('p.lede', {}, 'Everything Oxide removes is kept here until you delete it, unless you chose the Recycle Bin or permanent deletion for files.'),
    list.length ? list.map((b) => {
      const files = b.entries.filter((e) => ['folder', 'file', 'shortcut'].includes(e.kind)).length;
      const other = b.entries.length - files;
      return h('div.card', {}, icon('backups'), h('div.grow', {}, h('p.clip', {}, h('b', {}, b.app), b.restored ? h('span.tag', {}, 'Restored') : null),
        h('div', {}, [when(b.created), files && plural(files, 'file or folder', 'files and folders'), other && plural(other, 'registry or system entry', 'registry and system entries')].filter(Boolean).join(', '))),
        h('span.num.muted', {}, bytes(b.size)),
        b.restored ? null : h('button.btn.small', { onclick: async (e) => {
          e.target.disabled = true;
          const r = await call('restore_backup', { id: b.id }).catch((x) => ({ restored: 0, problems: [String(x)] }));
          if (r.problems.length) await ask({ title: `${plural(r.restored, 'item')} put back, ${plural(r.problems.length, 'problem')}`, body: r.problems.join('\n'), buttons: [{ label: 'OK', value: 1 }] });
          else toast(`Put back ${plural(r.restored, 'item')}${r.needsRestart ? '. Restart Windows to bring its services back' : ''}`);
          backups(el);
        } }, 'Restore'),
        h('button.btn.small.plain', { onclick: async () => {
          if (await sure(`Delete the backup of ${b.app}?`, 'What it holds is deleted permanently, and that cleanup can no longer be undone.', 'Delete backup')) { await call('delete_backup', { id: b.id }).catch(oops); backups(el); }
        } }, 'Delete'));
    }) : empty('No backups yet', 'They appear here after you remove leftovers.'),
    h('h2.section', {}, 'Windows restore points'), points));
  const rp = await call('restore_points').catch(() => []);
  fill(points, ...(rp.length ? rp.slice(0, 12).map((p) => h('div.card', {}, icon('history'), h('div.grow', {}, h('b', {}, p.description), h('div', {}, p.created)))) : [h('p.muted', {}, 'None found. Windows only shows them to administrators, and only if System Protection is on.')]),
    h('div.total', {}, h('button.btn', { onclick: () => call('open_restore_wizard').catch(oops) }, 'Open System Restore…')));
}

export async function history(el) {
  const list = await call('history');
  fill(el, head('History', list.length ? plural(list.length, 'uninstall') : '', list.length ? h('button.btn', { onclick: async () => { if (await sure('Clear the history?', 'Backups are not affected.', 'Clear')) { await call('clear_history').catch(oops); history(el); } } }, 'Clear') : ''),
    h('div.body', {}, list.length ? list.map((e) => h('div.card', {}, h('div.grow', {}, h('p.clip', {}, h('b', {}, e.app), ' ', h('span.muted', {}, extraVersion({ name: e.app, version: e.version }))),
      h('div', {}, [when(e.time), e.forced && 'removed by force', plural(e.removed, 'leftover') + ' removed', e.failed && `${e.failed} kept`, e.restorePoint && 'restore point made'].filter(Boolean).join(', '))),
      h('span.num.muted', {}, bytes(e.freed)))) : empty('No uninstalls yet', 'Each app you remove with Oxide is listed here.')));
}

const TOOLS = [
  ['restore', 'System Restore', 'Go back to an earlier restore point'], ['protection', 'System Protection', 'Turn restore points on or off'],
  ['services', 'Services', 'Background programs and how they start'], ['tasks', 'Task Scheduler', 'Jobs that run on a timer'],
  ['taskmgr', 'Task Manager', 'What is running right now'], ['registry', 'Registry Editor', 'For careful hands'],
  ['features', 'Windows features', 'Add or remove optional parts of Windows'], ['disk', 'Disk Cleanup', 'Windows’ own cleaner'],
  ['device', 'Device Manager', 'Hardware and drivers'], ['events', 'Event Viewer', 'System and program logs'], ['sysinfo', 'System Information', 'Hardware and software summary'],
];
export function tools(el) {
  fill(el, head('Windows tools'), h('div.body', {}, h('div.tools', {}, TOOLS.map(([id, name, why]) => h('button', { onclick: () => call('launch_tool', { id }).catch(oops) }, h('span.grow', {}, h('b', {}, name), h('small', {}, why)), icon('open'))))));
}

export function settings(el, status, lookForUpdate) {
  const s = store.settings;
  const save = (k, v) => { s[k] = v; call('set_settings', { settings: s }).catch(oops); };
  const sw = (k, name, why) => h('label.opt', {}, h('input.switch', { type: 'checkbox', checked: s[k], onchange: (e) => save(k, e.target.checked) }), h('span', {}, h('b', {}, name), h('p', {}, why)));
  const pick = (k, name, why, opts) => h('div.opt', {}, h('span.grow', {}, h('b', {}, name), h('p', {}, why)), h('select', { 'aria-label': name, onchange: (e) => save(k, e.target.value) }, opts.map(([v, t]) => h('option', { value: v, selected: s[k] === v }, t))));
  fill(el, head('Settings'), h('div.body', {},
    h('h2.section', {}, 'Before uninstalling'),
    sw('restorePoint', 'Create a system restore point', 'You can still change this each time.'),
    sw('quietBatch', 'Run silently when removing several apps', 'Skips the uninstallers’ own questions where they allow it.'),
    h('h2.section', {}, 'Leftovers'),
    pick('scanMode', 'Scan depth', 'How far to look after an uninstall.', [['safe', 'Safe'], ['moderate', 'Moderate'], ['advanced', 'Advanced']]),
    pick('deleteMethod', 'Removed files', 'Backups can be restored with one click. Windows may delete items outright if they are too large for the Recycle Bin.', [['vault', 'Move to an Oxide backup'], ['recycle', 'Move to the Recycle Bin'], ['permanent', 'Delete permanently']]),
    h('h2.section', {}, 'List'),
    sw('showHidden', 'Show system components and updates', 'Entries that Windows hides from its own list. Removing them can break other apps.'),
    h('h2.section', {}, 'Updates'),
    sw('checkUpdates', 'Check for updates when Oxide opens', 'Asks GitHub for the latest version. Nothing about your apps is sent.'),
    h('div.total', {}, h('button.btn', { onclick: async (e) => { e.target.disabled = true; await lookForUpdate(true); e.target.disabled = false; } }, 'Check now')),
    h('p.muted', { style: 'margin-top:26px' }, `Oxide ${status.version}. Backups and history are stored in `, h('span.mono', {}, status.dataDir))));
}
