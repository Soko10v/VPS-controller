const byId = id => document.getElementById(id);
const dialog = byId('add-dialog');
const form = byId('add-form');
const fields = form.elements;
const checking = new Set();
let fingerprint;
let servers = [];
let refreshing = false;

async function api(url, method = 'GET', body) {
  const response = await fetch(url, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined
  });
  const result = await response.json();
  if (!response.ok) throw Object.assign(new Error(result.error), { fingerprint: result.fingerprint, status: response.status });
  return result;
}

async function start() {
  const { authorized, local } = await api('/api/session');
  byId('mode').textContent = local ? 'Локальная панель' : 'Веб-панель';
  byId('remote').hidden = !window.desktopController;
  byId('logout').hidden = local || !authorized;
  byId('settings').hidden = local || !authorized;
  byId('login').hidden = authorized || local;
  byId('dashboard').hidden = !authorized;
  if (authorized) await load();
  else if (local) byId('boot-error').textContent = 'Сессия истекла. Перезапустите приложение.';
}

async function load() {
  servers = await api('/api/servers');
  render();
}

function render() {
  byId('count').textContent = 'Всего: ' + servers.length;
  byId('empty').hidden = servers.length !== 0;
  byId('refresh').disabled = refreshing || !servers.length;
  byId('servers').replaceChildren(...servers.map(server => {
    const card = byId('card').content.cloneNode(true);
    const status = server.status;
    card.querySelector('.name').textContent = server.name;
    card.querySelector('.address').textContent = `${server.username}@${server.host} · порт ${server.port}`;
    const badge = card.querySelector('.status');
    badge.textContent = checking.has(server.id) ? 'Проверяем' : status?.error ? 'Ошибка SSH' : status ? 'SSH доступен' : 'Нет данных';
    if (status && !status.error) badge.classList.add('online');
    card.querySelectorAll('.metrics label').forEach((label, index) => {
      const value = status?.[['cpu', 'memory', 'disk'][index]];
      label.querySelector('strong').textContent = value === undefined ? '—' : value + '%';
      label.querySelector('progress').value = value ?? 0;
    });
    card.querySelector('.checked').textContent = status?.error || (status ? 'Проверено в ' + new Date(status.checkedAt).toLocaleTimeString() : 'Запустите проверку, чтобы получить метрики.');
    const check = card.querySelector('.check');
    check.disabled = checking.has(server.id);
    check.onclick = () => checkServers([server.id]);
    card.querySelector('.ssh-terminal').onclick = () => openTerminal(server);
    card.querySelector('.vpn').onclick = () => openVpn(server);
    card.querySelector('.remove').onclick = async () => {
      if (!confirm('Удалить «' + server.name + '» из панели?')) return;
      try {
        await api('/api/servers/' + server.id, 'DELETE');
        await load();
      } catch (error) {
        dashboardError(error);
      }
    };
    return card;
  }));
}

function dashboardError(error) {
  if (error.status === 401) return start().catch(cause => { byId('boot-error').textContent = cause.message; });
  byId('dashboard-error').textContent = error.message;
}

async function checkServers(ids) {
  byId('dashboard-error').textContent = '';
  for (const id of ids) {
    if (checking.has(id)) continue;
    checking.add(id);
    render();
    try {
      await api('/api/servers/' + id + '/metrics', 'POST');
    } catch (error) {
      if (error.status !== 422) dashboardError(error);
    } finally {
      checking.delete(id);
    }
    try {
      await load();
    } catch (error) {
      dashboardError(error);
      render();
    }
  }
}

function resetTrust() {
  fingerprint = undefined;
  byId('trust').hidden = true;
  byId('save').textContent = 'Проверить подключение';
}

function selectAuth() {
  const key = fields.type.value === 'key';
  byId('password-field').hidden = key;
  fields.sshPassword.disabled = key;
  byId('key-fields').hidden = !key;
  for (const field of [fields.key, fields.keyFile, fields.passphrase]) field.disabled = !key;
  fields.key.required = key;
}

function openAdd() {
  form.reset();
  resetTrust();
  selectAuth();
  byId('add-error').textContent = '';
  dialog.showModal();
}

byId('add').onclick = openAdd;
byId('empty-add').onclick = openAdd;
byId('close').onclick = () => dialog.close();
dialog.addEventListener('close', () => form.reset());
fields.type.onchange = selectAuth;
fields.host.oninput = resetTrust;
fields.port.oninput = resetTrust;
fields.keyFile.onchange = async () => {
  const file = fields.keyFile.files[0];
  if (!file) return;
  if (file.size > 32000) {
    byId('add-error').textContent = 'Файл ключа слишком большой.';
    return;
  }
  try {
    fields.key.value = await file.text();
    byId('add-error').textContent = '';
  } catch {
    byId('add-error').textContent = 'Не удалось прочитать файл ключа.';
  }
};

form.onsubmit = async event => {
  event.preventDefault();
  const values = Object.fromEntries(new FormData(form));
  const save = byId('save');
  save.disabled = true;
  fields.host.readOnly = true;
  fields.port.readOnly = true;
  byId('close').disabled = true;
  byId('add-error').textContent = '';
  dialog.oncancel = cancel => cancel.preventDefault();
  try {
    await api('/api/servers', 'POST', {
      name: values.name, host: values.host.trim(), port: Number(values.port), username: values.username,
      type: values.type, credential: values.type === 'key' ? values.key : values.sshPassword,
      passphrase: values.passphrase, fingerprint
    });
    dialog.close();
    try {
      await load();
    } catch (error) {
      dashboardError(error);
    }
  } catch (error) {
    if (error.fingerprint) {
      fingerprint = error.fingerprint;
      byId('fingerprint').textContent = fingerprint;
      byId('trust').hidden = false;
      save.textContent = 'Подтвердить отпечаток и подключиться';
    } else byId('add-error').textContent = error.message;
  } finally {
    save.disabled = false;
    fields.host.readOnly = false;
    fields.port.readOnly = false;
    byId('close').disabled = false;
    dialog.oncancel = null;
  }
};

byId('refresh').onclick = async () => {
  refreshing = true;
  render();
  try {
    await checkServers(servers.map(server => server.id));
  } finally {
    refreshing = false;
    render();
  }
};

byId('login-form').onsubmit = async event => {
  event.preventDefault();
  const login = event.currentTarget;
  try {
    await api('/api/login', 'POST', { password: login.elements.password.value });
    login.reset();
    await start();
  } catch (error) {
    byId('login-error').textContent = error.message;
  }
};

byId('logout').onclick = async () => {
  try {
    await api('/api/logout', 'POST');
    byId('login-error').textContent = '';
    await start();
  } catch (error) {
    dashboardError(error);
  }
};

const remoteDialog = byId('remote-dialog');
byId('remote').onclick = () => {
  byId('remote-error').textContent = '';
  remoteDialog.showModal();
};
byId('remote-close').onclick = () => remoteDialog.close();
byId('remote-form').onsubmit = async event => {
  event.preventDefault();
  try {
    await window.desktopController.openRemote(event.currentTarget.elements.address.value);
    remoteDialog.close();
  } catch {
    byId('remote-error').textContent = 'Укажите HTTPS-адрес панели без пути, например https://controller.example.com.';
  }
};

start().catch(error => { byId('boot-error').textContent = error.message; });

const vpnDialog = byId('vpn-dialog');
let vpnServer;
let vpnBusy = false;

function vpnRequest(request) {
  return api('/api/servers/' + vpnServer.id + '/vpn', 'POST', request);
}

async function vpnOperation(operation) {
  if (vpnBusy) return;
  vpnBusy = true;
  byId('vpn-error').textContent = '';
  vpnDialog.inert = true;
  try {
    await operation();
  } catch (error) {
    byId('vpn-error').textContent = error.message;
  } finally {
    vpnDialog.inert = false;
    vpnBusy = false;
  }
}

async function refreshVpn() {
  const { instances } = await vpnRequest({ action: 'list' });
  byId('vpn-info').textContent = instances.length ? '' : 'Службы Xray и WireGuard в systemd не найдены.';
  byId('vpn-instances').replaceChildren(...instances.map(instance => {
    const row = byId('vpn-instance').content.cloneNode(true);
    row.querySelector('h3').textContent = instance.protocol + ' · ' + instance.name;
    const badge = row.querySelector('.status');
    const active = instance.state === 'active';
    badge.textContent = { active: 'Работает', inactive: 'Остановлен', failed: 'Ошибка', activating: 'Запускается', deactivating: 'Останавливается' }[instance.state] || 'Неизвестно';
    badge.classList.toggle('online', active);
    const actions = active ? [['stop', 'Остановить'], ['restart', 'Перезапустить']] : [['start', 'Запустить']];
    for (const [action, title] of actions) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'secondary';
      button.textContent = title;
      button.onclick = () => {
        if (action !== 'start' && !confirm(title + ' ' + instance.name + '? Текущие VPN-соединения прервутся.')) return;
        return vpnOperation(async () => {
          await vpnRequest({ action, unit: instance.unit });
          await refreshVpn();
        });
      };
      row.querySelector('.vpn-actions').append(button);
    }
    if (instance.managed) {
      const peers = row.querySelector('.vpn-peers');
      peers.hidden = !instance.peers.length;
      for (const peer of instance.peers) {
        const item = document.createElement('li');
        item.textContent = peer.name + ' · ' + peer.address;
        peers.append(item);
      }
      const form = row.querySelector('.vpn-peer');
      form.hidden = false;
      form.onsubmit = event => {
        event.preventDefault();
        const name = form.elements.name.value.trim();
        return vpnOperation(async () => {
          const { profile, filename } = await vpnRequest({ action: 'peer', unit: instance.unit, name });
          const url = URL.createObjectURL(new Blob([profile], { type: 'application/octet-stream' }));
          const link = document.createElement('a');
          link.href = url;
          link.download = filename;
          document.body.append(link);
          link.click();
          link.remove();
          setTimeout(() => URL.revokeObjectURL(url), 30000);
          await refreshVpn();
          byId('vpn-info').textContent = 'Профиль создан. Импортируйте скачанный .conf в WireGuard.';
        });
      };
    }
    return row;
  }));
}

function openVpn(server) {
  vpnServer = server;
  byId('vpn-title').textContent = 'VPN · ' + server.name;
  byId('vpn-info').textContent = 'Читаем список служб…';
  byId('vpn-instances').replaceChildren();
  vpnDialog.showModal();
  return vpnOperation(refreshVpn);
}

byId('vpn-close').onclick = () => vpnDialog.close();
vpnDialog.oncancel = event => { if (vpnBusy) event.preventDefault(); };
byId('vpn-create').onsubmit = event => {
  event.preventDefault();
  const port = Number(event.currentTarget.elements.port.value);
  return vpnOperation(async () => {
    await vpnRequest({ action: 'create', port });
    await refreshVpn();
    byId('vpn-info').textContent = 'WireGuard запущен. Добавьте профиль для устройства.';
  });
};

const settingsDialog = byId('settings-dialog');
const settingsForm = byId('settings-form');
const settingsSave = byId('settings-save');
const settingsClose = byId('settings-close');
const settingsSuccess = byId('settings-success');
const settingsError = byId('settings-error');
byId('settings').onclick = () => {
  settingsError.textContent = '';
  settingsSuccess.hidden = true;
  settingsDialog.showModal();
};
settingsClose.onclick = () => settingsDialog.close();
settingsDialog.onclose = () => settingsForm.reset();
settingsDialog.oncancel = event => { if (settingsSave.disabled) event.preventDefault(); };
settingsForm.onsubmit = async event => {
  event.preventDefault();
  const { currentPassword, newPassword, confirmPassword } = Object.fromEntries(new FormData(settingsForm));
  settingsError.textContent = '';
  settingsSuccess.hidden = true;
  if (newPassword !== confirmPassword) {
    settingsError.textContent = 'Новые пароли не совпадают.';
    return;
  }
  settingsSave.disabled = true;
  settingsClose.disabled = true;
  try {
    await api('/api/settings/password', 'POST', { currentPassword, newPassword });
    settingsForm.reset();
    settingsSuccess.textContent = 'Пароль изменён. Остальные сессии завершены.';
    settingsSuccess.hidden = false;
  } catch (error) {
    if (error.status === 401) {
      settingsDialog.close();
      dashboardError(error);
    } else settingsError.textContent = error.message;
  } finally {
    settingsSave.disabled = false;
    settingsClose.disabled = false;
  }
};
