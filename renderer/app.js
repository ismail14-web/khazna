// The window. Text from file names is only ever added as text, never as HTML.
const api = window.khazna;
const root = document.getElementById('app');
const dialog = document.getElementById('dialog');
const toastBox = document.getElementById('toast');

let view = null;
let tab = 'files';
let folder = '/';
let selected = new Set();
let drawn = ''; // which screen is on the page, so typing is not interrupted by updates
let rows = '';

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k in el && k !== 'list') el[k] = v;
    else if (v !== null && v !== undefined) el.setAttribute(k, v);
  }
  el.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

const bytes = (n) => {
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB']; let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
  return `${n < 10 ? n.toFixed(1) : Math.round(n)} ${units[i]}`;
};
const when = (t) => new Date(t).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
const plural = (n, one) => `${n.toLocaleString()} ${one}${n === 1 ? '' : 's'}`;
const name = (text) => h('bdi', {}, text); // keeps Arabic and Latin names readable side by side

let toastTimer;
function toast(message) {
  toastBox.textContent = message; toastBox.classList.add('on');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => toastBox.classList.remove('on'), 6000);
}

/** Runs an action, showing its error; disables the button meanwhile. */
async function act(button, fn) {
  if (button) button.disabled = true;
  try { return await fn(); } catch (e) { toast(e.message); return undefined; } finally { if (button) button.disabled = false; }
}
const button = (label, fn, props = {}) => h('button', { type: 'button', ...props, onclick: (e) => act(e.currentTarget, fn) }, label);

// ---------- screens before the vault is open ----------

function gate(title, ...body) {
  return h('div', { className: 'gate' }, h('section', {},
    h('img', { className: 'mark', src: 'icon.png', alt: '' }),
    view.notice && h('p', { className: 'notice' }, view.notice),
    h('h1', {}, title), body));
}

function form(fields, submitLabel, submit, extra) {
  const error = h('p', { className: 'error', role: 'alert' });
  const go = h('button', { className: 'primary', type: 'submit' }, submitLabel);
  return h('form', {
    onsubmit: async (e) => {
      e.preventDefault(); error.textContent = ''; go.disabled = true;
      try { await submit(); } catch (x) { error.textContent = x.message; } finally { go.disabled = false; }
    },
  }, fields, h('div', { className: 'row' }, go, extra), error);
}

const field = (label, props) => { const input = h('input', { type: 'text', autocomplete: 'off', spellcheck: false, ...props }); return [h('label', { className: 'field' }, h('span', {}, label), input), input]; };
const secret = (label, props) => field(label, { type: 'password', ...props });

const screens = {
  new() {
    const [a, pass] = secret('Passphrase', { autofocus: true });
    const [b, again] = secret('Repeat the passphrase');
    return gate('Create your vault',
      h('p', { className: 'soft' }, 'Everything is encrypted on this computer before it goes to Telegram. The passphrase opens it, and nobody can reset it for you, so choose one you will remember: four or five random words work well.'),
      form([a, b], 'Create vault', async () => {
        if (pass.value !== again.value) throw new Error('The two passphrases are different.');
        await api.call('create', pass.value);
      }));
  },

  recovery() {
    const saved = h('input', { type: 'checkbox', id: 'saved', onchange: () => { next.disabled = !saved.checked; } });
    const next = button('Continue', () => api.call('recoverySaved'), { className: 'primary', disabled: true });
    return gate('Write down your recovery code',
      h('p', { className: 'soft' }, 'This code opens your vault if you forget the passphrase. It is shown only now. Keep it on paper or in a password manager, not in Telegram.'),
      h('p', { className: 'code' }, view.recoveryCode),
      h('label', { className: 'check', htmlFor: 'saved' }, saved, h('span', {}, 'I saved the code somewhere safe.')),
      next);
  },

  locked() {
    const [a, pass] = secret('Passphrase or recovery code', { autofocus: true });
    return gate('Khazna is locked',
      view.hello && h('div', { className: 'row' }, button('Unlock with Windows Hello', () => api.call('unlockWithHello'), { className: 'primary' })),
      form([a], 'Unlock', () => api.call('unlock', pass.value)));
  },

  key() {
    const [a, id] = field('api_id', { inputMode: 'numeric', placeholder: '1234567', autofocus: true });
    const [b, hash] = secret('api_hash', { placeholder: '32 characters' });
    return gate('Connect to Telegram',
      h('p', { className: 'soft' }, 'Telegram gives every app its own key, and yours is free. Sign in at ', button('my.telegram.org', () => api.call('openLink', 'apiKey'), { className: 'link' }), ', open “API development tools”, create an app with any name, and copy the two values here. They are stored encrypted on this computer only.'),
      form([a, b], 'Continue', () => api.call('setApiKey', id.value, hash.value)));
  },

  login() {
    const l = view.login;
    const back = button('Change the app key', () => api.call('changeApiKey'), { className: 'link' });
    if (l?.step === 'code' || l?.step === 'password') {
      const code = l.step === 'code';
      const [a, answer] = code ? field('Code from Telegram', { inputMode: 'numeric', autofocus: true }) : secret('Telegram two-step password', { autofocus: true });
      return gate(code ? 'Enter the code' : 'Enter your two-step password',
        h('p', { className: 'soft' }, code ? 'Telegram sent a code to your Telegram app or by SMS.' : 'Your account has two-step verification. This password goes only to Telegram and is not saved.'),
        l.error && h('p', { className: 'notice' }, l.error),
        form([a], 'Continue', () => api.call('answerLogin', answer.value)));
    }
    if (l?.step === 'qr') {
      return gate('Scan with your phone',
        h('p', { className: 'soft' }, 'In Telegram on your phone, open Settings, then Devices, then Link Desktop Device.'),
        qr(l.qr), h('div', { className: 'row' }, button('Use a phone number instead', () => { phoneMode = true; draw(true); }), back));
    }
    if (l?.step === 'wait') return gate('Contacting Telegram…', h('p', { className: 'soft' }, 'This usually takes a few seconds.'), back);
    const [a, phone] = field('Phone number', { type: 'text', inputMode: 'tel', placeholder: '+212 600 000000', autofocus: true });
    return gate('Sign in to Telegram',
      l?.error && h('p', { className: 'notice' }, l.error),
      form([a], 'Send code', () => api.call('startLogin', phone.value.trim()), button('Show a QR code', () => { phoneMode = false; return api.call('startLogin', null); })),
      back);
  },

  connecting: () => gate('Opening your storage…', h('p', { className: 'soft' }, 'Khazna is looking for its private channel in your Telegram account.')),

  failed: () => gate('Could not open your storage', button('Try again', () => api.call('retry'), { className: 'primary' })),

  adopt() {
    const [a, pass] = secret('Passphrase or recovery code of that vault', { autofocus: true });
    return gate('Your Khazna is already on Telegram',
      h('p', { className: 'soft' }, 'This account has a vault from another computer. Enter its passphrase to open it here. From now on that passphrase unlocks Khazna on this computer too.'),
      form([a], 'Open vault', () => api.call('adopt', pass.value)));
  },
};
let phoneMode = false;

function qr(matrix) {
  const scale = 6; const quiet = 4; const size = (matrix.length + quiet * 2) * scale;
  const c = h('canvas', { className: 'qr', width: size, height: size, role: 'img', 'aria-label': 'QR code for signing in to Telegram' });
  const g = c.getContext('2d');
  g.fillStyle = '#fff'; g.fillRect(0, 0, size, size); g.fillStyle = '#000';
  matrix.forEach((row, y) => row.forEach((on, x) => { if (on) g.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale); }));
  return c;
}

// ---------- the open vault ----------

const TABS = { files: 'Files', drive: 'Drive letter', trash: 'Trash', settings: 'Settings' };
let main; let status; let recover; let transferBox;

function shell() {
  main = h('main');
  status = h('p', { className: 'small soft status' });
  recover = button('Create new channel', async () => { await api.call('newChannel'); openTab(); }, { className: 'primary', hidden: true });
  const nav = h('nav', {}, h('div', { className: 'brand' }, h('img', { src: 'icon.png', alt: '' }), 'Khazna'),
    Object.entries(TABS).map(([id, label]) => h('button', { type: 'button', className: 'tab', 'data-tab': id, onclick: () => { tab = id; openTab(); } }, label)),
    h('div', { className: 'foot' }, status, recover, button('Lock now', () => api.call('lock'))));
  return h('div', { className: 'shell' }, nav, main);
}

function openTab() {
  for (const b of root.querySelectorAll('.tab')) { if (b.dataset.tab === tab) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); }
  transferBox = h('div', { className: 'transfers', hidden: true });
  selected = new Set(); rows = '';
  ({ files: filesTab, drive: driveTab, trash: trashTab, settings: settingsTab })[tab]();
  update();
}

let fileBody; let toolbar; let crumbs;
function filesTab() {
  crumbs = h('div', { className: 'crumbs' }); toolbar = h('div', { className: 'row' });
  fileBody = h('div', { className: 'scroll' });
  const over = (on) => (e) => { e.preventDefault(); fileBody.classList.toggle('over', on); };
  fileBody.addEventListener('dragover', over(true)); fileBody.addEventListener('dragleave', over(false));
  fileBody.addEventListener('drop', (e) => {
    over(false)(e);
    const files = [...e.dataTransfer.files];
    if (files.length) act(null, () => api.uploadDropped(folder, files)).then(() => loadFiles(true));
  });
  main.replaceChildren(h('div', { className: 'bar' }, crumbs, toolbar), fileBody, transferBox);
  drawToolbar([]);
}

const go = (to) => { folder = to; selected = new Set(); rows = ''; loadFiles(); };
const child = (n) => `${folder === '/' ? '' : folder}/${n}`;

async function loadFiles(force = false) {
  let items;
  try { items = await api.call('list', folder); } catch { if (folder !== '/') go('/'); return; }
  const key = folder + JSON.stringify(items);
  if (tab !== 'files' || (!force && key === rows)) return;
  rows = key;
  selected = new Set([...selected].filter((n) => items.some((i) => i.name === n)));

  const parts = folder.split('/').filter(Boolean);
  crumbs.replaceChildren(...['Files', ...parts].flatMap((label, i) => {
    const last = i === parts.length;
    const el = last ? h('strong', {}, name(label)) : button(name(label), () => go(`/${parts.slice(0, i).join('/')}`), { className: 'link' });
    return i ? [h('span', { className: 'soft', 'aria-hidden': 'true' }, '/'), el] : [el];
  }));

  if (!items.length) {
    fileBody.replaceChildren(h('div', { className: 'empty' }, h('h2', {}, 'Nothing here yet'), h('p', { className: 'soft' }, 'Drag files into this window, or use “Add files”.')));
  } else {
    fileBody.replaceChildren(h('table', {},
      h('thead', {}, h('tr', {}, h('th', { className: 'c-check' }), h('th', {}, 'Name'), h('th', { className: 'c-size' }, 'Size'), h('th', { className: 'c-time' }, 'Changed'))),
      h('tbody', {}, items.map((i) => {
        const pick = () => { if (selected.has(i.name)) selected.delete(i.name); else selected.add(i.name); tr.classList.toggle('on', selected.has(i.name)); box.checked = selected.has(i.name); drawToolbar(items); };
        const box = h('input', { type: 'checkbox', checked: selected.has(i.name), 'aria-label': `Select ${i.name}`, onchange: pick });
        const tr = h('tr', { className: selected.has(i.name) ? 'on' : '' },
          h('td', { className: 'c-check' }, box),
          h('td', { className: 'name' }, h('button', { type: 'button', className: i.dir ? 'dir' : '', title: i.name, onclick: () => (i.dir ? go(child(i.name)) : pick()) }, name(i.name))),
          h('td', { className: 'c-size num' }, i.dir ? 'Folder' : bytes(i.size)),
          h('td', { className: 'c-time num' }, when(i.time)));
        return tr;
      }))));
  }
  drawToolbar(items);
}

function drawToolbar(items) {
  const chosen = items.filter((i) => selected.has(i.name));
  const upload = (folders) => async () => { await api.call('pickUpload', folder, folders); loadFiles(true); };
  toolbar.replaceChildren(...(chosen.length ? [
    button('Save a copy', async () => { for (const i of chosen) if (!(await api.call('download', folder, i.name, i.dir))) return; toast('Saved.'); }, { className: 'primary' }),
    chosen.length === 1 && button('Rename', () => ask('Rename', 'New name', chosen[0].name, (v) => api.call('rename', folder, chosen[0].name, v)).then(() => loadFiles())),
    button('Move to trash', async () => { await api.call('remove', folder, chosen.map((i) => i.name)); loadFiles(); }, { className: 'danger' }),
    h('span', { className: 'soft' }, `${chosen.length} selected`),
  ] : [
    button('Add files', upload(false), { className: 'primary' }),
    button('Add a folder', upload(true)),
    button('New folder', () => ask('New folder', 'Name', '', (v) => api.call('mkdir', folder, v)).then(() => loadFiles())),
  ]).filter(Boolean));
}

function ask(title, label, value, submit) {
  return new Promise((done) => {
    const [a, input] = field(label, { value });
    dialog.replaceChildren(h('h1', {}, title), form([a], title, async () => { await submit(input.value.trim()); dialog.close(); }, button('Cancel', () => dialog.close())));
    dialog.addEventListener('close', () => { dialog.replaceChildren(); done(); }, { once: true });
    dialog.showModal(); input.focus(); input.select();
  });
}

async function driveTab() {
  const box = h('div', { className: 'scroll' }, h('div', { className: 'settings', id: 'drive' }));
  main.replaceChildren(box, transferBox);
  await drawDrive();
}

let driveKey = '';
async function drawDrive() {
  const box = document.getElementById('drive');
  if (!box) return;
  const on = view.mounted;
  driveKey = String(on);
  const letters = on ? [] : await act(null, () => api.call('letters')) ?? [];
  const wanted = letters.includes(view.settings.letter) ? view.settings.letter : letters.at(-1);
  const select = h('select', { 'aria-label': 'Drive letter' }, letters.map((l) => h('option', { value: l, selected: l === wanted }, `${l}:`)));
  const auto = h('input', { type: 'checkbox', id: 'auto', checked: view.settings.mountOnUnlock, onchange: () => act(null, () => api.call('setSetting', 'mountOnUnlock', auto.checked)) });
  box.replaceChildren(
    h('section', {}, h('h1', {}, on ? `Khazna is drive ${on}:` : 'Show Khazna as a drive'),
      h('p', { className: 'soft' }, on ? 'Open it in File Explorer and use it like a USB stick. Closing this window keeps the drive on; you can find Khazna next to the clock.' : 'Your files appear in File Explorer under a drive letter while Khazna is unlocked.'),
      h('div', { className: 'row' }, on
        ? [button('Open in File Explorer', () => api.call('openDrive'), { className: 'primary' }), button('Turn off', () => api.call('unmount'))]
        : [select, button('Turn on', () => api.call('mount', select.value), { className: 'primary' })])),
    h('section', {}, h('label', { className: 'check', htmlFor: 'auto' }, auto, h('span', {}, 'Turn the drive on whenever I unlock Khazna'))),
    h('section', {}, h('h2', {}, view.mountMode === 'full' ? 'Full mode' : 'Basic mode'),
      h('p', { className: 'soft' }, view.mountMode === 'full'
        ? 'Uses rclone and WinFsp, so files of any size work. When a program edits a file directly on the drive, a readable copy exists on this computer for about a minute.'
        : 'Uses the network drive built into Windows, which normally refuses files over 50 MB and keeps temporary readable copies of files you open. For large or very private files use the Files page: it has neither limit.')));
}

async function trashTab() {
  const box = h('div', { className: 'scroll' });
  main.replaceChildren(h('div', { className: 'bar' }, h('div', { className: 'crumbs' }, h('strong', {}, 'Trash')),
    h('div', { className: 'row' }, h('span', { className: 'soft grow' }, `Deleted and replaced files stay here for ${view.trashDays} days.`), button('Empty trash', async () => { await api.call('emptyTrash'); if (tab === 'trash') openTab(); }, { className: 'danger' }))), box, transferBox);
  const items = await act(null, () => api.call('trash')) ?? [];
  if (!items.length) { box.append(h('div', { className: 'empty' }, h('h2', {}, 'The trash is empty'))); return; }
  box.append(h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Was at'), h('th', { className: 'c-size' }, 'Size'), h('th', { className: 'c-time' }, 'Deleted'), h('th', { className: 'c-act' }))),
    h('tbody', {}, items.map((i) => h('tr', {}, h('td', { title: i.from }, name(i.from)), h('td', { className: 'c-size num' }, bytes(i.size)), h('td', { className: 'c-time num' }, when(i.time)),
      h('td', { className: 'c-act' }, button('Restore', async () => { const at = await api.call('restore', i.id); toast(`Restored to ${at}`); openTab(); }, { className: 'link' })))))));
}

function settingsTab() {
  const s = view.settings;
  const lock = h('select', { id: 'autolock', onchange: () => act(null, () => api.call('setSetting', 'autoLock', Number(lock.value))) },
    [[5, 'After 5 minutes'], [15, 'After 15 minutes'], [60, 'After 1 hour'], [240, 'After 4 hours'], [0, 'Never']].map(([v, l]) => h('option', { value: v, selected: v === s.autoLock }, l)));
  const remember = h('input', { type: 'checkbox', id: 'remember', checked: s.remember, disabled: !s.canRemember, onchange: () => act(null, () => api.call('setSetting', 'remember', remember.checked)) });
  const hello = h('input', { type: 'checkbox', id: 'hello', checked: s.hello, disabled: !s.hello && !s.canHello, onchange: async () => {
    const on = hello.checked;
    hello.disabled = true;
    try {
      await api.call('setSetting', 'hello', on);
      if (on) remember.checked = false;
      toast(on ? 'Windows Hello is on.' : 'Windows Hello is off.');
    } catch (e) { hello.checked = !on; toast(e.message); } finally { hello.disabled = false; }
  } });
  const log = h('pre', { hidden: true });
  const [a, current] = secret('Current passphrase or recovery code');
  const [b, next] = secret('New passphrase'); const [c, again] = secret('Repeat the new passphrase');
  main.replaceChildren(h('div', { className: 'scroll' }, h('div', { className: 'settings' },
    h('section', {}, h('h2', {}, 'Lock when the computer is idle'), h('p', { className: 'soft' }, 'Running transfers finish first. Locking turns the drive letter off.'), lock),
    h('section', {}, h('label', { className: 'check', htmlFor: 'hello' }, hello, h('span', {}, h('strong', {}, 'Unlock with Windows Hello (fingerprint or PIN)'), h('br'),
      h('span', { className: 'soft' }, 'Your passphrase keeps working. Anyone who knows your Windows PIN can also open Khazna. Only approve a Windows Hello box when you are the one unlocking.')))),
    h('section', {}, h('label', { className: 'check', htmlFor: 'remember' }, remember, h('span', {}, h('strong', {}, 'Unlock automatically on this computer'), h('br'),
      h('span', { className: 'soft' }, 'Convenient, but anyone who can use your Windows account, and any harmful program running in it, can then open your files.')))),
    h('section', {}, h('h2', {}, 'Change passphrase'), form([a, b, c], 'Change passphrase', async () => {
      if (next.value !== again.value) throw new Error('The two new passphrases are different.');
      await api.call('changePassphrase', current.value, next.value);
      for (const i of [current, next, again]) i.value = '';
      toast('Passphrase changed. The recovery code stays the same.');
    })),
    h('section', {}, h('h2', {}, 'Sync and repair'), h('p', { className: 'soft' }, 'Changes are sent by themselves. “Find lost files” searches your channel for files that are missing from the list and puts them in a “Recovered” folder.'),
      h('div', { className: 'row' }, button('Sync now', async () => { await api.call('syncNow'); toast('Up to date.'); }), button('Find lost files', async () => { const n = await api.call('rebuild'); toast(n ? `Recovered ${plural(n, 'file')}.` : 'No lost files found.'); }),
        button('Show log', async () => { log.textContent = await api.call('logs') || 'Nothing logged.'; log.hidden = false; })), log),
    h('section', {}, h('h2', {}, `Signed in as ${view.user}`), h('p', { className: 'soft' }, 'Signing out removes Khazna’s data from this computer. Your encrypted files stay on Telegram.'), button('Sign out', () => api.call('signOut'), { className: 'danger' })))), transferBox);
}

function update() {
  const { stats, sync, online } = view;
  const state = view.notice || (sync.error ? `Not synced: ${sync.error}` : online !== 'connected' ? 'Connecting to Telegram…' : sync.pending ? 'Sending changes…' : 'Up to date');
  status.textContent = `${plural(stats.files, 'file')}, ${bytes(stats.bytes)}\n${state}`;
  status.classList.toggle('bad', !!(view.notice || sync.error));
  recover.hidden = !view.channelGone;
  transferBox.hidden = !view.transfers.length;
  transferBox.replaceChildren(...view.transfers.slice(0, 50).map((t) => h('div', { className: 'item small' },
    h('span', { title: t.error ?? '' }, t.kind === 'up' ? 'Encrypting and sending ' : 'Saving ', name(t.name)),
    t.state === 'failed' ? h('span', { className: 'bad' }, 'Failed') : t.size ? h('progress', { max: 1, value: Math.min(1, t.done / t.size) }) : h('progress'),
    h('span', { className: 'num soft' }, t.state === 'failed' ? button('Clear', () => api.call('clearFailed'), { className: 'link' }) : t.size ? `${bytes(Math.min(t.done, t.size))} of ${bytes(t.size)}` : bytes(t.done)))));
  if (tab === 'files') loadFiles();
  if (tab === 'drive' && driveKey !== String(view.mounted)) drawDrive();
}

// ---------- drawing ----------

function draw(force = false) {
  const l = view.login;
  if (view.phase === 'login' && phoneMode && l?.step === 'qr') view = { ...view, login: null };
  const key = view.phase + JSON.stringify([view.login ?? null, view.phase === 'open' ? null : view.notice]);
  if (force || key !== drawn) {
    drawn = key;
    if (dialog.open) dialog.close();
    if (view.phase === 'open') { tab = 'files'; folder = '/'; root.replaceChildren(shell()); openTab(); return; }
    root.replaceChildren(screens[view.phase]());
    root.querySelector('[autofocus]')?.focus();
    return;
  }
  if (view.phase === 'open') update();
}

window.addEventListener('dragover', (e) => e.preventDefault());
window.addEventListener('drop', (e) => e.preventDefault());
api.onView((v) => { view = v; draw(); });
view = await api.view();
draw();
