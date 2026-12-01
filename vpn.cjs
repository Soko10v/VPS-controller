const fs = require('node:fs');
const path = require('node:path');
const { execute } = require('./ssh.cjs');

const program = fs.readFileSync(path.join(__dirname, 'vpn.py'), 'utf8');
const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";

async function manageVpn(server, credentials, request) {
  const { code, output } = await execute(server, credentials, 'python3 -c ' + quote(program), {
    input: JSON.stringify({ ...request, endpoint: server.host }),
    limit: 65536,
    timeoutMs: 30000
  });
  let result;
  try {
    result = JSON.parse(output);
  } catch {
    throw new Error('VPN-операция не выполнена. Проверьте, установлен ли Python 3 и доступен ли systemd.');
  }
  if (result.error) throw new Error(result.error);
  if (code !== 0) throw new Error('VPN-операция не выполнена.');
  return result;
}

module.exports = { manageVpn };
