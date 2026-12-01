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

function metrics(server, credentials) {
  const { Client } = require('ssh2');
  return new Promise((resolve, reject) => {
    const client = new Client();
    let fingerprint;
    let settled = false;
    const timeout = setTimeout(() => finish(new Error('SSH-проверка заняла слишком много времени.')), 12000);

    function finish(error, result) {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      client.destroy();
      if (error) reject(error);
      else resolve(result);
    }

    client.on('error', () => finish(new Error('Не удалось подключиться по SSH. Проверьте адрес и доступ.')));
    client.on('close', () => finish(new Error('SSH-соединение закрылось до получения метрик.')));
    client.on('ready', () => {
      client.exec(METRICS, (error, stream) => {
        if (error) return finish(new Error('Сервер отклонил запрос метрик.'));
        let output = '';
        stream.on('error', () => finish(new Error('Не удалось прочитать метрики.')));
        stream.stderr.resume();
        stream.on('data', chunk => {
          output += chunk.toString();
          if (output.length > 4096) finish(new Error('Слишком большой ответ SSH.'));
        });
        stream.on('close', code => {
          const values = output.trim().split(/\s+/).map(Number);
          if (code !== 0 || values.length !== 3 || values.some(value => !Number.isInteger(value) || value < 0 || value > 100)) {
            return finish(new Error('Не удалось прочитать метрики Linux.'));
          }
          finish(null, { cpu: values[0], memory: values[1], disk: values[2], checkedAt: new Date().toISOString() });
        });
      });
    });

    try {
      client.connect({
        host: server.host,
        port: server.port,
        username: server.username,
        ...credentials,
        readyTimeout: 8000,
        hostVerifier(key) {
          fingerprint = 'SHA256:' + createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
          if (!server.fingerprint || server.fingerprint !== fingerprint) {
            finish(Object.assign(new Error('Сверьте отпечаток SSH-ключа сервера.'), { fingerprint }));
            return false;
          }
          return true;
        }
      });
    } catch {
      finish(new Error('Проверьте формат SSH-ключа и его парольную фразу.'));
    }
  });
}

module.exports = { metrics };
