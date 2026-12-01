const { createHash } = require('node:crypto');

const METRICS = `
set -eu
read -r _ user nice system idle iowait irq softirq steal _ < /proc/stat
total=$((user+nice+system+idle+iowait+irq+softirq+steal))
active=$((total-idle-iowait))
sleep 1
read -r _ user nice system idle iowait irq softirq steal _ < /proc/stat
next=$((user+nice+system+idle+iowait+irq+softirq+steal))
busy=$((next-idle-iowait-active))
echo "$((100*busy/(next-total)))"
awk '/^MemTotal:/ { total=$2 } /^MemAvailable:/ { available=$2 } END { if(total) printf "%d\\n", 100*(total-available)/total }' /proc/meminfo
df -P / | awk 'NR==2 { sub(/%/, "", $5); print $5 }'
`;

function execute(server, credentials, command, { input, limit = 4096, timeoutMs = 12000 } = {}) {
  const { Client } = require('ssh2');
  return new Promise((resolve, reject) => {
    const client = new Client();
    let settled = false;
    const timeout = setTimeout(() => finish(new Error('Операция SSH заняла слишком много времени.')), timeoutMs);

    function finish(error, result) {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      client.destroy();
      if (error) reject(error);
      else resolve(result);
    }

    client.on('error', () => finish(new Error('Не удалось подключиться по SSH. Проверьте адрес и доступ.')));
    client.on('close', () => finish(new Error('SSH-соединение закрылось до получения ответа.')));
    client.on('ready', () => {
      client.exec(command, (error, stream) => {
        if (error) return finish(new Error('Сервер отклонил команду SSH.'));
        const output = [];
        let size = 0;
        stream.on('error', () => finish(new Error('Не удалось получить ответ SSH.')));
        stream.stderr.resume();
        stream.on('data', chunk => {
          size += chunk.length;
          if (size > limit) return finish(new Error('Слишком большой ответ SSH.'));
          output.push(chunk);
        });
        stream.on('close', code => finish(null, { code, output: Buffer.concat(output).toString('utf8') }));
        stream.end(input);
      });
    });

    try {
      client.connect(connectionOptions(server, credentials, fingerprint => {
        finish(Object.assign(new Error('Сверьте отпечаток SSH-ключа сервера.'), { fingerprint }));
      }));
    } catch {
      finish(new Error('Проверьте формат SSH-ключа и его парольную фразу.'));
    }
  });
}

function connectionOptions(server, credentials, onHostMismatch = () => {}) {
  return {
    ...credentials,
    host: server.host,
    port: server.port,
    username: server.username,
    readyTimeout: 8000,
    hostVerifier(key) {
      const fingerprint = 'SHA256:' + createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
      if (server.fingerprint === fingerprint) return true;
      onHostMismatch(fingerprint);
      return false;
    }
  };
}

async function metrics(server, credentials) {
  const { code, output } = await execute(server, credentials, METRICS);
  const values = output.trim().split(/\s+/).map(Number);
  if (code !== 0 || values.length !== 3 || values.some(value => !Number.isInteger(value) || value < 0 || value > 100)) {
    throw new Error('Не удалось прочитать метрики Linux.');
  }
  return { cpu: values[0], memory: values[1], disk: values[2], checkedAt: new Date().toISOString() };
}

module.exports = { metrics, execute, connectionOptions };
