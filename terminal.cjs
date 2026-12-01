const { Client } = require('ssh2');
const { WebSocket, WebSocketServer } = require('ws');
const { connectionOptions } = require('./ssh.cjs');

const MAX_BUFFER = 1024 * 1024;
const MAX_SESSIONS = 8;
const IDLE_TIMEOUT = 15 * 60 * 1000;

function attachTerminals(listener, { getTarget, authorized }) {
  const broker = new WebSocketServer({ noServer: true, clientTracking: false, maxPayload: 65536 });
  const sessions = new Map();

  function closeMatching(predicate) {
    for (const [socket, session] of sessions) {
      if (predicate(session)) socket.close(1008, 'Сессия завершена');
    }
  }

  listener.on('upgrade', (request, socket, head) => {
    try {
      const target = getTarget(request);
      if (!target || sessions.size >= MAX_SESSIONS) {
        socket.end(`HTTP/1.1 ${target ? '503 Service Unavailable' : '403 Forbidden'}\r\nConnection: close\r\n\r\n`);
        return;
      }
      broker.handleUpgrade(request, socket, head, websocket => {
        sessions.set(websocket, target);
        serve(websocket, target, () => authorized(target.cookie), () => sessions.delete(websocket));
      });
    } catch {
      socket.destroy();
    }
  });

  listener.once('close', () => closeMatching(() => true));
  return closeMatching;
}

function serve(socket, { server, credentials }, authorized, onClose) {
  const client = new Client();
  let channel;
  let lastActivity = Date.now();
  let alive = true;
  let rows = 24;
  let cols = 80;
  const timer = setInterval(() => {
    if (!alive || !authorized() || Date.now() - lastActivity > IDLE_TIMEOUT) {
      return socket.terminate();
    }
    alive = false;
    if (socket.readyState === WebSocket.OPEN) socket.ping();
  }, 15000);

  function status(state, message) {
    if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ state, message }));
  }

  function fail(message) {
    status('error', message);
    socket.close(1011);
  }

  function output(data) {
    if (socket.readyState !== WebSocket.OPEN) return;
    if (socket.bufferedAmount > MAX_BUFFER) return fail('Буфер терминала переполнен.');
    socket.send(data);
  }

  socket.on('error', () => socket.terminate());
  socket.on('pong', () => { alive = true; });
  socket.once('close', () => {
    clearInterval(timer);
    onClose();
    client.destroy();
  });
  socket.on('message', (data, binary) => {
    if (!authorized()) return socket.close(1008);
    if (binary) {
      if (!channel || channel.destroyed) return;
      if (channel.writableLength + data.length > MAX_BUFFER) return fail('Буфер терминала переполнен.');
      lastActivity = Date.now();
      channel.write(data);
      return;
    }
    try {
      const size = JSON.parse(data.toString('utf8'));
      if (!Number.isInteger(size.rows) || size.rows < 2 || size.rows > 300 ||
          !Number.isInteger(size.cols) || size.cols < 2 || size.cols > 500) return;
      ({ rows, cols } = size);
      if (channel && !channel.destroyed) channel.setWindow(rows, cols, 0, 0);
    } catch {
      socket.close(1003);
    }
  });

  client.on('error', () => fail('Не удалось подключиться по SSH.'));
  client.on('close', () => socket.close());
  client.on('ready', () => {
    client.shell({ term: 'xterm-256color', rows, cols }, (error, stream) => {
      if (error) return fail('SSH-сервер не открыл терминал.');
      channel = stream;
      channel.on('data', output);
      channel.stderr.on('data', output);
      channel.on('error', () => fail('SSH-сессия завершилась с ошибкой.'));
      channel.on('close', () => socket.close());
      channel.setWindow(rows, cols, 0, 0);
      status('ready');
    });
  });
  try {
    client.connect(connectionOptions(server, credentials,
      () => fail('Отпечаток SSH-сервера изменился. Проверьте ключ хоста.')));
  } catch {
    fail('Проверьте сохранённые данные SSH.');
  }
}

module.exports = { attachTerminals };
