const { contextBridge, ipcRenderer } = require('electron')

contextBridge.exposeInMainWorld('api', {
  // Auth
  loginMal:           () => ipcRenderer.invoke('login-mal'),
  loginAnilist:       () => ipcRenderer.invoke('login-anilist'),
  logout:             () => ipcRenderer.invoke('logout'),
  getAuthStatus:      () => ipcRenderer.invoke('get-auth-status'),

  // Checker
  start:              (opts) => ipcRenderer.invoke('start', opts),
  stop:               ()     => ipcRenderer.invoke('stop'),
  checkNow:           ()     => ipcRenderer.invoke('check-now'),
  getStatus:          ()     => ipcRenderer.invoke('get-status'),

  // List
  getList:            () => ipcRenderer.invoke('get-list'),

  // Config
  getConfig:          () => ipcRenderer.invoke('get-config'),
  saveConfig:         (cfg) => ipcRenderer.invoke('save-config', cfg),

  // Open links
  openMal:            (id)  => ipcRenderer.invoke('open-mal', id),
  openAl:             (id)  => ipcRenderer.invoke('open-al', id),
  openUrl:            (url) => ipcRenderer.invoke('open-url', url),

  // Notifications
  getNotifications:        () => ipcRenderer.invoke('get-notifications'),
  clearNotifications:      () => ipcRenderer.invoke('clear-notifications'),
  markNotificationsSeen:   () => ipcRenderer.invoke('mark-notifications-seen'),
  testNotification:        () => ipcRenderer.invoke('test-notification'),

  // Uninstall
  uninstall:          () => ipcRenderer.invoke('uninstall'),

  // Window controls
  windowMinimize:     () => ipcRenderer.send('window-minimize'),
  windowClose:        () => ipcRenderer.send('window-close'),

  // Events (renderer listens)
  onLog:              (cb) => ipcRenderer.on('log',          (_, m) => cb(m)),
  onStatus:           (cb) => ipcRenderer.on('status',       (_, s) => cb(s)),
  onListUpdate:       (cb) => ipcRenderer.on('list-update',  (_, l) => cb(l)),
  onNotification:     (cb) => ipcRenderer.on('notification', (_, n) => cb(n)),
})
