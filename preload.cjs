const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('desktopController', {
  openRemote: address => ipcRenderer.invoke('open-remote', address)
});
