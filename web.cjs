const path = require('node:path');
const { start } = require('./server.cjs');

async function main() {
  const { VPS_ORIGIN, VPS_ADMIN_PASSWORD, VPS_DATA, VPS_HOST, VPS_PORT } = process.env;
  const url = URL.parse(VPS_ORIGIN || '');
  if (url?.protocol !== 'https:' || url.origin !== VPS_ORIGIN || (VPS_ADMIN_PASSWORD?.length || 0) < 16 ||
      VPS_ADMIN_PASSWORD === 'replace-with-a-long-random-password') {
    throw new Error('Set VPS_ORIGIN to an HTTPS origin and choose a unique VPS_ADMIN_PASSWORD of at least 16 characters.');
  }
  const port = Number(VPS_PORT || 3100);
  await start({
    origin: url.origin,
    password: VPS_ADMIN_PASSWORD,
    directory: VPS_DATA || path.join(__dirname, 'data'),
    host: VPS_HOST || '127.0.0.1',
    port
  });
  console.log(`VPS Controller listens on port ${port}.`);
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
