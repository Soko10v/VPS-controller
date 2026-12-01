const { app, BrowserWindow, Menu, session, ipcMain } = require('electron');
const path = require('node:path');
const { start } = require('./server.cjs');

let backend;
if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on('second-instance', () => BrowserWindow.getAllWindows()[0]?.focus());
  app.whenReady().then(async () => {
    backend = await start({ directory: path.join(app.getPath('userData'), 'controller'), local: true });
    const isolated = session.fromPartition('vps-local');
    isolated.setPermissionRequestHandler((_contents, _permission, callback) => callback(false));

    ipcMain.handle('open-remote', (event, address) => {
      const frame = URL.parse(event.senderFrame?.url || '');
      if (frame?.origin !== backend.origin || !['/', '/vpn'].includes(frame.pathname) || typeof address !== 'string') {
        throw new Error('Запрос отклонён.');
      }
      const url = new URL(address);
      if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
        throw new Error('Укажите HTTPS-адрес веб-панели.');
      }
      const remote = session.fromPartition('persist:vps-remote');
      remote.setPermissionRequestHandler((_contents, _permission, callback) => callback(false));
      open(url.origin, url.origin, remote, false);
    });

    function open(address = backend.bootstrap, origin = backend.origin, browserSession = isolated, local = true) {
      const window = new BrowserWindow({
        width: 1200, height: 820, minWidth: 450, minHeight: 580,
        title: 'VPS Controller', backgroundColor: '#111820',
        webPreferences: { session: browserSession, contextIsolation: true, sandbox: true, nodeIntegration: false,
          ...(local ? { preload: path.join(__dirname, 'preload.cjs') } : {}) }
      });
      window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
      function restrictNavigation(event, url) {
        if (new URL(url).origin !== origin) event.preventDefault();
      }
      window.webContents.on('will-navigate', restrictNavigation);
      window.webContents.on('will-redirect', restrictNavigation);
      window.loadURL(address).catch(() => {
        if (!window.isDestroyed()) require('electron').dialog.showMessageBox(window, {
          type: 'error', message: 'Не удалось открыть панель. Проверьте адрес и доступность HTTPS.'
        }).finally(() => { if (!window.isDestroyed()) window.close(); });
      });
    }

    Menu.setApplicationMenu(Menu.buildFromTemplate([
      ...(process.platform === 'darwin' ? [{ role: 'appMenu' }] : []),
      { label: 'Правка', submenu: [{ role: 'undo' }, { role: 'redo' }, { type: 'separator' }, { role: 'cut' }, { role: 'copy' }, { role: 'paste' }, { role: 'selectAll' }] }
    ]));
    open();
    app.on('activate', () => { if (!BrowserWindow.getAllWindows().length) open(); });
  }).catch(error => {
    require('electron').dialog.showErrorBox('VPS Controller', error.message);
    app.quit();
  });
}

app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
app.on('before-quit', () => backend?.listener.close());
