// The only bridge between the window and the app. File paths come from real dropped files;
// the page cannot make them up.
const { contextBridge, ipcRenderer, webUtils } = require('electron');

async function call(name, ...args) {
  const r = await ipcRenderer.invoke('call', name, ...args);
  if (r.error !== undefined) throw new Error(r.error);
  return r.value;
}

contextBridge.exposeInMainWorld('khazna', {
  call: (name, ...args) => (name === 'uploadPaths' ? Promise.reject(new Error('Not allowed.')) : call(name, ...args)),
  uploadDropped: (folder, files) => call('uploadPaths', folder, files.map((f) => webUtils.getPathForFile(f)).filter(Boolean)),
  view: () => ipcRenderer.invoke('view'),
  onView: (fn) => { ipcRenderer.on('view', (_e, v) => fn(v)); },
});
