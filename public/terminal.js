const terminalDialog = document.getElementById('terminal-dialog');
const terminalScreen = document.getElementById('terminal-screen');
const terminalStatus = document.getElementById('terminal-status');
let disposeTerminal;

function openTerminal(server) {
  if (terminalDialog.open) return;
  document.getElementById('terminal-title').textContent = 'Терминал · ' + server.name;
  terminalStatus.textContent = 'Подключаемся по SSH…';
  terminalDialog.showModal();

  const terminal = new Terminal({
    cursorBlink: true, fontSize: 14, scrollback: 1000, disableStdin: true,
    theme: { background: '#0e151d', foreground: '#ebf1f7', cursor: '#73e5b3' },
    linkHandler: { activate() {}, allowNonHttpProtocols: false }
  });
  const fit = new FitAddon.FitAddon();
  terminal.loadAddon(fit);
  terminal.open(terminalScreen);

  const endpoint = new URL('/api/servers/' + server.id + '/terminal', location.href);
  endpoint.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const socket = new WebSocket(endpoint);
  socket.binaryType = 'arraybuffer';
  const encoder = new TextEncoder();
  const resize = () => {
    fit.fit();
    if (socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ rows: terminal.rows, cols: terminal.cols }));
    }
  };
  const observer = new ResizeObserver(resize);
  observer.observe(terminalScreen);

  function send(text) {
    if (socket.readyState === WebSocket.OPEN && !terminal.options.disableStdin) socket.send(encoder.encode(text));
  }

  const input = terminal.onData(send);
  const keys = document.getElementById('terminal-keys');
  keys.onclick = event => {
    const key = event.target.closest('button')?.dataset.key;
    const value = { esc: '\x1b', tab: '\t', up: '\x1b[A', down: '\x1b[B', interrupt: '\x03', enter: '\r' }[key];
    if (value) {
      send(value);
      terminal.focus();
    }
  };
  socket.onopen = resize;
  socket.onmessage = event => {
    if (event.data instanceof ArrayBuffer) return terminal.write(new Uint8Array(event.data));
    const message = JSON.parse(event.data);
    if (message.state === 'ready') {
      terminalStatus.textContent = 'Подключено';
      terminal.options.disableStdin = false;
      terminal.focus();
    } else if (message.state === 'error') {
      terminalStatus.textContent = message.message;
    }
  };
  socket.onerror = () => { terminalStatus.textContent = 'Не удалось открыть соединение с панелью.'; };
  socket.onclose = () => {
    terminal.options.disableStdin = true;
    if (terminalStatus.textContent === 'Подключено' || terminalStatus.textContent === 'Подключаемся по SSH…') {
      terminalStatus.textContent = 'SSH-сессия завершена.';
    }
  };

  disposeTerminal = () => {
    observer.disconnect();
    input.dispose();
    keys.onclick = null;
    socket.onopen = socket.onmessage = socket.onerror = socket.onclose = null;
    socket.close();
    terminal.dispose();
  };
}

document.getElementById('terminal-close').onclick = () => terminalDialog.close();
terminalDialog.onclose = () => {
  disposeTerminal?.();
  disposeTerminal = undefined;
};
