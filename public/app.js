const byId = id => document.getElementById(id);
const dialog = byId('add-dialog');
const form = byId('add-form');
const fields = form.elements;
const checking = new Set();
const onVpnPage = location.pathname === '/vpn';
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
  byId('main-nav').hidden = !authorized;
  byId('dashboard').hidden = !authorized || onVpnPage;
  byId('vpn-page').hidden = !authorized || !onVpnPage;
  if (authorized) {
    byId(onVpnPage ? 'nav-vpn' : 'nav-servers').setAttribute('aria-current', 'page');
    await load();
    if (onVpnPage) await loadVpnPage();
  } else {
    clearVpnProfile();
  }
  if (!authorized && local) byId('boot-error').textContent = 'Сессия истекла. Перезапустите приложение.';
}

async function load() {
  servers = await api('/api/servers');
  if (!onVpnPage) render();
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
    card.querySelector('.vpn').onclick = () => location.assign(vpnUrl(server.id));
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

const vpnWorkspace = byId('vpn-workspace');
let vpnServer;
let vpnBusy = false;
let vpnPolling = false;
const trafficSamples = new Map();

function vpnRequest(request) {
  return api('/api/servers/' + vpnServer.id + '/vpn', 'POST', request);
}

async function vpnOperation(operation) {
  if (vpnBusy) return;
  vpnBusy = true;
  byId('vpn-error').textContent = '';
  vpnWorkspace.inert = true;
  vpnWorkspace.setAttribute('aria-busy', 'true');
  byId('vpn-server').disabled = true;
  try {
    await operation();
  } catch (error) {
    if (error.status === 401) dashboardError(error);
    else byId('vpn-error').textContent = error.message;
  } finally {
    vpnWorkspace.inert = false;
    vpnWorkspace.removeAttribute('aria-busy');
    byId('vpn-server').disabled = false;
    vpnBusy = false;
  }
}

async function refreshVpn() {
  const { instances } = await vpnRequest({ action: 'list' });
  byId('vpn-info').textContent = instances.length ? '' : 'Службы Xray и WireGuard в systemd не найдены.';
  byId('vpn-instances').replaceChildren(...instances.map(instance => {
    const row = byId('vpn-instance').content.cloneNode(true);
    const modes = { reality: 'VLESS + REALITY', full: 'весь трафик', split: 'доступ к VPS' };
    const mode = modes[instance.mode];
    row.querySelector('.vpn-section').dataset.unit = instance.unit;
    row.querySelector('h3').textContent = [instance.protocol, mode, instance.name, instance.port].filter(Boolean).join(' · ');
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
    renderVpnSettings(row, instance);
    if (instance.managed) {
      const peers = row.querySelector('.vpn-peers');
      peers.hidden = !instance.peers.length;
      for (const peer of instance.peers) {
        const item = document.createElement('li');
        const label = document.createElement('span');
        label.textContent = [peer.name, peer.address].filter(Boolean).join(' · ');
        const remove = document.createElement('button');
        remove.type = 'button';
        remove.className = 'secondary';
        remove.textContent = 'Отозвать';
        remove.onclick = () => {
          if (!confirm('Отозвать доступ для «' + peer.name + '»?')) return;
          return vpnOperation(async () => {
            await vpnRequest({ action: 'revoke', unit: instance.unit, name: peer.name });
            byId('vpn-issued').hidden = true;
            byId('vpn-uri').value = '';
            await refreshVpn();
          });
        };
        item.append(label, remove);
        peers.append(item);
      }
      const form = row.querySelector('.vpn-peer');
      form.hidden = false;
      form.querySelector('button').textContent = instance.mode === 'reality' ? 'Выдать ссылку VLESS' : 'Создать профиль .conf';
      form.onsubmit = event => {
        event.preventDefault();
        const name = form.elements.name.value.trim();
        return vpnOperation(async () => {
          const { profile, filename, uri } = await vpnRequest({ action: 'peer', unit: instance.unit, name });
          byId('vpn-issued').hidden = !uri;
          byId('vpn-uri').value = uri || '';
          if (uri) {
            await refreshVpn();
            byId('vpn-info').textContent = 'Профиль готов. Скопируйте ссылку в VPN-клиент.';
            return;
          }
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
  renderVpnTraffic(instances);
}

function renderVpnSettings(row, instance) {
  const panel = row.querySelector('.vpn-settings');
  panel.hidden = !instance.editable;
  const settings = row.querySelector('.vpn-inbounds');
  if (instance.editable) {
    const inbounds = instance.protocol === 'WireGuard'
      ? [{ port: instance.port, name: 'UDP-порт' }]
      : instance.inbounds;
    for (const inbound of inbounds) {
      const form = document.createElement('form');
      const label = document.createElement('label');
      label.textContent = inbound.name + (inbound.clients === undefined ? '' : ' · клиентов: ' + inbound.clients);
      const input = document.createElement('input');
      input.type = 'number';
      input.min = 1;
      input.max = 65535;
      input.required = true;
      input.value = inbound.port || '';
      label.append(input);
      const save = document.createElement('button');
      save.className = 'secondary';
      save.textContent = 'Сохранить порт';
      form.append(label, save);
      form.onsubmit = event => {
        event.preventDefault();
        if (!confirm('Изменить порт? Устройства со старым адресом подключения потеряют доступ.')) return;
        return vpnOperation(async () => {
          await vpnRequest({ action: 'configure', unit: instance.unit, inbound: inbound.id, port: Number(input.value) });
          await refreshVpn();
          byId('vpn-info').textContent = 'Порт сохранён. Обновите адрес подключения в клиентах.';
        });
      };
      settings.append(form);
    }
  }
  if (instance.protocol === 'Xray' && instance.editable && !instance.statsEnabled) {
    const enable = document.createElement('button');
    enable.type = 'button';
    enable.className = 'secondary';
    enable.textContent = 'Включить учёт трафика';
    enable.onclick = () => {
      if (!confirm('Для включения учёта действующая служба Xray будет перезапущена. Продолжить?')) return;
      return vpnOperation(async () => {
        await vpnRequest({ action: 'enable-stats', unit: instance.unit });
        await refreshVpn();
      });
    };
    row.querySelector('.vpn-actions').append(enable);
  }
}

function flowBytes(value) {
  const factor = Math.min(4, Math.floor(Math.log(Math.max(1, value)) / Math.log(1024)));
  return (value / 1024 ** factor).toLocaleString('ru-RU', { maximumFractionDigits: factor ? 1 : 0 })
    + ' ' + ['Б', 'КиБ', 'МиБ', 'ГиБ', 'ТиБ'][factor];
}

function renderVpnTraffic(instances) {
  const now = Date.now();
  const byUnit = new Map(instances.map(instance => [instance.unit, instance]));
  const next = new Map();
  for (const row of byId('vpn-instances').children) {
    const instance = byUnit.get(row.dataset.unit);
    if (!instance) continue;
    const block = row.querySelector('.vpn-traffic');
    const note = row.querySelector('.vpn-traffic-note');
    const table = row.querySelector('.vpn-table-wrap');
    block.hidden = !(instance.protocol === 'WireGuard' || instance.statsEnabled);
    const peers = instance.traffic || [];
    table.hidden = peers.length === 0;
    note.textContent = instance.state !== 'active' ? 'Служба остановлена.'
      : !Array.isArray(instance.traffic) ? 'Счётчики недоступны.'
      : peers.length === 0 ? 'Пока нет данных о трафике клиентов.' : 'Счётчики текущего запуска. Скорость обновляется каждые 10 секунд.';
    table.querySelector('tbody').replaceChildren(...peers.map(peer => {
      const key = instance.unit + '/' + peer.id;
      const previous = trafficSamples.get(key);
      const seconds = previous ? (now - previous.time) / 1000 : 0;
      const rxRate = seconds > 0 ? Math.max(0, peer.rx - previous.rx) / seconds : null;
      const txRate = seconds > 0 ? Math.max(0, peer.tx - previous.tx) / seconds : null;
      const activity = peer.lastHandshake !== undefined
        ? (peer.lastHandshake ? 'Рукопожатие ' + new Date(peer.lastHandshake * 1000).toLocaleTimeString() : 'Не было рукопожатия')
        : !previous ? 'Ждём замер' : rxRate || txRate ? 'Есть трафик' : 'Нет нового трафика';
      next.set(key, { time: now, rx: peer.rx, tx: peer.tx });
      const measure = (value, rate) => flowBytes(value) + (rate === null ? '' : ' · ' + flowBytes(rate) + '/с');
      const tr = document.createElement('tr');
      for (const value of [peer.name, activity, measure(peer.rx, rxRate), measure(peer.tx, txRate)]) {
        const cell = tr.insertCell();
        cell.textContent = value;
      }
      return tr;
    }));
  }
  trafficSamples.clear();
  for (const [key, sample] of next) trafficSamples.set(key, sample);
}

async function pollVpnTraffic() {
  if (!vpnServer || vpnBusy || vpnPolling || document.hidden || byId('vpn-page').hidden) return;
  vpnPolling = true;
  try {
    const { instances } = await vpnRequest({ action: 'list' });
    if (!vpnBusy) renderVpnTraffic(instances);
  } catch (error) {
    if (error.status === 401) dashboardError(error);
  } finally {
    vpnPolling = false;
  }
}

if (onVpnPage) setInterval(pollVpnTraffic, 10000);

function vpnUrl(id) {
  return '/vpn?' + new URLSearchParams({ server: id });
}

function clearVpnProfile() {
  byId('vpn-issued').hidden = true;
  byId('vpn-uri').value = '';
}

async function loadVpnPage() {
  const selector = byId('vpn-server');
  selector.replaceChildren(...servers.map(server =>
    new Option(server.name + ' · ' + server.host, server.id)));
  const selected = new URLSearchParams(location.search).get('server');
  vpnServer = servers.find(server => server.id === selected) || servers[0];
  byId('vpn-empty').hidden = !!vpnServer;
  byId('vpn-workspace').hidden = !vpnServer;
  selector.closest('label').hidden = !vpnServer;
  clearVpnProfile();
  if (!vpnServer) return;
  selector.value = vpnServer.id;
  if (selected !== vpnServer.id) history.replaceState(null, '', vpnUrl(vpnServer.id));
  byId('vpn-info').textContent = 'Читаем список служб…';
  await vpnOperation(async () => {
    try {
      await refreshVpn();
    } finally {
      if (byId('vpn-info').textContent === 'Читаем список служб…') byId('vpn-info').textContent = '';
    }
  });
}

byId('vpn-server').onchange = event => location.assign(vpnUrl(event.currentTarget.value));
byId('vpn-refresh').onclick = () => vpnOperation(refreshVpn);
window.addEventListener('pagehide', clearVpnProfile);
byId('vpn-create').onsubmit = event => {
  event.preventDefault();
  const { port, protocol, target, routing } = Object.fromEntries(new FormData(event.currentTarget));
  const mode = protocol === 'wireguard' ? routing : protocol;
  return vpnOperation(async () => {
    await vpnRequest({ action: 'create', port: Number(port), protocol: mode, target });
    await refreshVpn();
    byId('vpn-info').textContent = 'Инстанс запущен. Добавьте профиль для устройства.';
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

const vpnProtocol = byId('vpn-protocol');
function updateVpnForm() {
  const reality = vpnProtocol.value === 'reality';
  const form = byId('vpn-create');
  form.elements.target.disabled = !reality;
  form.elements.routing.disabled = reality;
  byId('vpn-routing-field').hidden = reality;
  byId('vpn-target-field').hidden = !reality;
  byId('vpn-port-label').textContent = reality ? 'TCP-порт' : 'UDP-порт';
  form.elements.port.value = reality ? 11443 : 51820;
  byId('vpn-create-help').textContent = reality
    ? 'Укажите внешний сайт с HTTPS и TLS 1.3. Разрешите входящий TCP-порт.'
    : 'Разрешите входящий UDP-порт на VPS.';
}
vpnProtocol.onchange = updateVpnForm;
updateVpnForm();
byId('vpn-copy').onclick = async () => {
  const field = byId('vpn-uri');
  try {
    await navigator.clipboard.writeText(field.value);
    byId('vpn-info').textContent = 'Ссылка скопирована.';
  } catch {
    field.focus();
    field.select();
  }
};

start().catch(error => { byId('boot-error').textContent = error.message; });
