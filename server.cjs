const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { metrics } = require('./ssh.cjs');
const { manageVpn } = require('./vpn.cjs');
const { attachTerminals } = require('./terminal.cjs');

const assets = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/vpn': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/terminal.js': ['terminal.js', 'text/javascript; charset=utf-8'],
  '/xterm.js': [require.resolve('@xterm/xterm'), 'text/javascript; charset=utf-8'],
  '/xterm-fit.js': [require.resolve('@xterm/addon-fit'), 'text/javascript; charset=utf-8'],
  '/xterm.css': [require.resolve('@xterm/xterm/css/xterm.css'), 'text/css; charset=utf-8']
};
const SESSION_AGE = 12 * 60 * 60 * 1000;

function start({ directory, host = '127.0.0.1', port = 0, origin, password, local = false, connect = metrics, vpn = manageVpn }) {
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const keyFile = path.join(directory, 'storage.key');
  try {
    fs.writeFileSync(keyFile, crypto.randomBytes(32), { flag: 'wx', mode: 0o600 });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  const key = fs.readFileSync(keyFile);
  if (key.length !== 32) throw new Error('Invalid storage key');
  const dataFile = path.join(directory, 'servers.json');
  let servers = fs.existsSync(dataFile) ? JSON.parse(fs.readFileSync(dataFile, 'utf8')) : [];
  const statuses = new Map();
  const running = new Set();
  const hash = value => crypto.createHash('sha256').update(value).digest();
  let sessionKey = crypto.randomBytes(32);
  const localToken = crypto.randomBytes(32).toString('hex');
  let nextLogin = 0;
  let nextPasswordChange = 0;
  const passwordFile = path.join(directory, 'admin-password.json');
  let passwordRecord = !local && fs.existsSync(passwordFile)
    ? JSON.parse(fs.readFileSync(passwordFile, 'utf8'))
    : null;

  function passwordMatches(candidate) {
    if (typeof candidate !== 'string' || candidate.length > 1024) return false;
    if (!passwordRecord) return crypto.timingSafeEqual(hash(password), hash(candidate));
    const { salt, digest } = passwordRecord;
    return crypto.timingSafeEqual(crypto.scryptSync(candidate, salt, 64), Buffer.from(digest, 'hex'));
  }

  function savePassword(value) {
    const salt = crypto.randomBytes(16).toString('hex');
    const record = { salt, digest: crypto.scryptSync(value, salt, 64).toString('hex') };
    const temporary = passwordFile + '.' + crypto.randomUUID();
    try {
      fs.writeFileSync(temporary, JSON.stringify(record), { flag: 'wx', mode: 0o600 });
      fs.renameSync(temporary, passwordFile);
    } finally {
      fs.rmSync(temporary, { force: true });
    }
    passwordRecord = record;
    sessionKey = crypto.randomBytes(32);
  }

  function save(next) {
    const temp = dataFile + '.tmp';
    fs.writeFileSync(temp, JSON.stringify(next), { mode: 0o600 });
    fs.renameSync(temp, dataFile);
    servers = next;
  }

  function seal(secret) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(JSON.stringify(secret)), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64');
  }

  function unseal(secret) {
    const buffer = Buffer.from(secret, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, buffer.subarray(0, 12));
    decipher.setAuthTag(buffer.subarray(12, 28));
    return JSON.parse(Buffer.concat([decipher.update(buffer.subarray(28)), decipher.final()]));
  }

  function signature(value) {
    return crypto.createHmac('sha256', sessionKey).update(value).digest('hex');
  }

  function authorized(cookie) {
    if (!cookie) return false;
    if (local) return crypto.timingSafeEqual(hash(cookie), hash(localToken));
    const [expires, nonce, mac, extra] = cookie.split('.');
    return !extra && !!mac && Number(expires) > Date.now() &&
      crypto.timingSafeEqual(hash(mac), hash(signature(expires + '.' + nonce)));
  }

  const cookieName = local ? 'vps_session' : '__Host-vps_session';

  function sessionCookie(req) {
    return (req.headers.cookie || '').split(/;\s*/).find(item => item.startsWith(cookieName + '='))?.slice(cookieName.length + 1);
  }

  async function handler(req, res) {
    const reply = (code, value) => {
      res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(value));
    };
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    const terminalOrigin = origin?.replace(/^http/, 'ws') || '';
    res.setHeader('Content-Security-Policy', `default-src 'self'; connect-src 'self' ${terminalOrigin}; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`);
    const url = new URL(req.url, 'http://localhost');
    const route = url.pathname;
    const cookie = sessionCookie(req);
    const setCookie = (value, age) => res.setHeader('Set-Cookie',
      `${cookieName}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${local ? '' : '; Secure'}`);

    function issueSession() {
      const value = (Date.now() + SESSION_AGE) + '.' + crypto.randomBytes(16).toString('hex');
      setCookie(value + '.' + signature(value), SESSION_AGE / 1000);
    }

    if (local && req.headers.host !== new URL(origin).host) return reply(403, { error: 'Адрес не разрешён.' });
    if (local && route === '/bootstrap' && req.method === 'GET' &&
        crypto.timingSafeEqual(hash(url.searchParams.get('token') || ''), hash(localToken))) {
      setCookie(localToken, SESSION_AGE / 1000);
      res.writeHead(303, { Location: '/' });
      return res.end();
    }
    if (req.method === 'GET' && Object.hasOwn(assets, route)) {
      const [file, type] = assets[route];
      res.writeHead(200, { 'Content-Type': type });
      return res.end(fs.readFileSync(path.isAbsolute(file) ? file : path.join(__dirname, 'public', file)));
    }
    if (req.method !== 'GET' && req.headers.origin !== origin) return reply(403, { error: 'Источник запроса не разрешён.' });
    if (req.method === 'GET' && route === '/api/session') return reply(200, { authorized: authorized(cookie), local });

    if (req.method === 'POST' && route === '/api/login' && !local) {
      if (Date.now() < nextLogin) return reply(429, { error: 'Подождите секунду и попробуйте снова.' });
      nextLogin = Date.now() + 1000;
      const body = await readBody(req);
      if (!passwordMatches(body.password)) {
        return reply(401, { error: 'Неверный пароль панели.' });
      }
      issueSession();
      return reply(200, {});
    }
    if (!authorized(cookie)) return reply(401, { error: 'Войдите в панель.' });
    if (req.method === 'POST' && route === '/api/settings/password' && !local) {
      const { currentPassword, newPassword } = await readBody(req);
      if (!authorized(cookie)) return reply(401, { error: 'Войдите в панель.' });
      if (typeof newPassword !== 'string' || newPassword.length < 16 || newPassword.length > 1024 ||
          !newPassword.trim() || newPassword === currentPassword) {
        return reply(400, { error: 'Введите новый пароль длиной от 16 до 1024 символов, отличный от текущего.' });
      }
      if (Date.now() < nextPasswordChange) return reply(429, { error: 'Подождите секунду и попробуйте снова.' });
      nextPasswordChange = Date.now() + 1000;
      if (!passwordMatches(currentPassword)) return reply(422, { error: 'Текущий пароль неверен.' });
      savePassword(newPassword);
      closeTerminals(() => true);
      issueSession();
      return reply(200, {});
    }
    if (req.method === 'POST' && route === '/api/logout' && !local) {
      setCookie('', 0);
      closeTerminals(target => target.cookie === cookie);
      return reply(200, {});
    }
    if (req.method === 'GET' && route === '/api/servers') {
      return reply(200, servers.map(({ secret, ...server }) => ({ ...server, status: statuses.get(server.id) })));
    }
    if (req.method === 'POST' && route === '/api/servers') {
      const { server, credentials } = validate(await readBody(req));
      try {
        const status = await connect(server, credentials);
        const id = crypto.randomUUID();
        save([...servers, { ...server, id, secret: seal(credentials) }]);
        statuses.set(id, status);
        return reply(201, { id });
      } catch (error) {
        return reply(422, sshError(error));
      }
    }
    const match = route.match(/^\/api\/servers\/([a-f0-9-]+)(\/metrics|\/vpn)?$/);
    const server = match && servers.find(item => item.id === match[1]);
    if (server && req.method === 'DELETE' && !match[2]) {
      save(servers.filter(item => item.id !== server.id));
      statuses.delete(server.id);
      closeTerminals(target => target.server.id === server.id);
      return reply(200, {});
    }
    if (server && match[2] === '/vpn' && req.method === 'POST') {
      const { action, port, unit, name, protocol, target, inbound } = await readBody(req);
      if (!['list', 'create', 'peer', 'revoke', 'configure', 'enable-stats', 'start', 'stop', 'restart'].includes(action)) {
        return reply(400, { error: 'Неизвестная VPN-операция.' });
      }
      if (action === 'create' && protocol !== undefined && !['reality', 'wireguard', 'split'].includes(protocol)) {
        return reply(400, { error: 'Неизвестный VPN-протокол.' });
      }
      try {
        return reply(200, await vpn(server, unseal(server.secret), { action, port, unit, name, protocol, target, inbound }));
      } catch (error) {
        return reply(422, sshError(error));
      }
    }
    if (server && req.method === 'POST' && match[2] === '/metrics') {
      if (running.has(server.id)) return reply(409, { error: 'Проверка уже запущена.' });
      running.add(server.id);
      try {
        const status = await connect(server, unseal(server.secret));
        if (servers.some(item => item.id === server.id)) statuses.set(server.id, status);
        return reply(200, status);
      } catch (error) {
        if (servers.some(item => item.id === server.id)) statuses.set(server.id, { error: sshError(error).error, checkedAt: new Date().toISOString() });
        return reply(422, sshError(error));
      } finally {
        running.delete(server.id);
      }
    }
    return reply(404, { error: 'Маршрут не найден.' });
  }

  const listener = http.createServer((req, res) => handler(req, res).catch(error => {
    if (res.headersSent) return res.destroy();
    res.writeHead(error.status || 500, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: error.status ? error.message : 'Внутренняя ошибка контроллера.' }));
  }));

  const closeTerminals = attachTerminals(listener, {
    authorized,
    getTarget(req) {
      if (req.headers.origin !== origin || (local && req.headers.host !== new URL(origin).host)) return null;
      const cookie = sessionCookie(req);
      if (!authorized(cookie)) return null;
      const match = req.url.match(/^\/api\/servers\/([a-f0-9-]+)\/terminal$/);
      const server = match && servers.find(item => item.id === match[1]);
      return server ? { cookie, server, credentials: unseal(server.secret) } : null;
    }
  });

  return new Promise((resolve, reject) => {
    listener.once('error', reject);
    listener.listen(port, host, () => {
      if (local) origin = `http://127.0.0.1:${listener.address().port}`;
      resolve({ listener, origin, bootstrap: local ? `${origin}/bootstrap?token=${localToken}` : undefined });
    });
  });
}

function sshError(error) {
  if (error.fingerprint) return { error: error.message, fingerprint: error.fingerprint };
  if (error.code) return { error: 'Проверка SSH или сохранение не удались.' };
  return { error: error.message };
}

async function readBody(req) {
  let chunks = [];
  let size = 0;
  let tooLarge = false;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 65536) {
      tooLarge = true;
      chunks = [];
    }
    if (!tooLarge) chunks.push(chunk);
  }
  if (tooLarge) throw Object.assign(new Error('Запрос слишком большой.'), { status: 413 });
  try {
    const data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!data || Array.isArray(data) || typeof data !== 'object') throw new Error();
    return data;
  } catch {
    throw Object.assign(new Error('Некорректный запрос.'), { status: 400 });
  }
}

function validate(body) {
  const { name, host, username, port, fingerprint, type, credential, passphrase } = body;
  const validText = (value, limit) => typeof value === 'string' && value.trim().length > 0 && value.length <= limit;
  if (!validText(name, 80) || !validText(host, 253) || !/^[a-zA-Z0-9.:-]+$/.test(host) ||
      !validText(username, 64) || !Number.isInteger(port) || port < 1 || port > 65535 ||
      (fingerprint && (typeof fingerprint !== 'string' || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint))) ||
      !['password', 'key'].includes(type) || !validText(credential, 32000) ||
      (passphrase && typeof passphrase !== 'string')) {
    throw Object.assign(new Error('Проверьте поля подключения.'), { status: 400 });
  }
  return {
    server: { name: name.trim(), host, username: username.trim(), port, fingerprint: fingerprint || null },
    credentials: type === 'password' ? { password: credential } : { privateKey: credential, passphrase: passphrase || undefined }
  };
}

module.exports = { start };
