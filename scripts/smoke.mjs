// 网关关键安全回归：状态接口鉴权、邮箱登录、system role 拦截、签名收据与幂等。
// 全部使用临时测试密钥，不接触真实凭据或外部 SMTP。
import http from 'node:http';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mox-edge-smoke-'));
const priv = crypto.generateKeyPairSync('ed25519').privateKey;
const pubDer = crypto.createPublicKey(priv).export({ type: 'spki', format: 'der' }).toString('base64');
const token = 'smoke-status-token';
const password = 'smoke-admin-password-2026';
const envFile = path.join(tmp, '.env');
fs.writeFileSync(envFile, [
  `MOX_STATUS_TOKEN=${token}`,
  'MOX_ADMIN_EMAIL=admin@example.com',
  `MOX_ADMIN_PASSWORD=${password}`,
  `MOX_GRANT_PUBKEY=${pubDer}`,
  'CONTACT_CHALLENGE_SECRET=smoke-contact-secret',
  '',
].join('\n'));

const mock = http.createServer((_req, res) => {
  res.writeHead(401, { 'content-type': 'application/json' });
  res.end('{"error":"unauthorized"}');
});
await new Promise((r) => mock.listen(0, '127.0.0.1', r));
const mockPort = mock.address().port;

const edge = spawn(process.execPath, [path.join(root, 'server.mjs')], {
  cwd: tmp,
  env: {
    ...process.env,
    MOX_EDGE_PORT: '3799',
    MOX_EDGE_HOST: '127.0.0.1',
    MOX_EDGE_ENV: envFile,
    MOX_SITE_ROOT: root,
    MOX_ID_ORIGIN: `http://127.0.0.1:${mockPort}`,
  },
  stdio: ['ignore', 'pipe', 'pipe'],
});
await new Promise((r) => setTimeout(r, 900));

const base = 'http://127.0.0.1:3799';
const req = async (p, opts = {}) => {
  const r = await fetch(base + p, opts);
  return { status: r.status, j: await r.json().catch(() => null) };
};
let pass = 0;
let fail = 0;
const check = (name, ok, detail = '') => {
  ok ? pass++ : fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`);
};

try {
  let r = await req('/_edge_status');
  check('状态接口无 token 拒绝', r.status === 401, r.status);
  r = await req('/_edge_status', { headers: { authorization: 'Bearer wrong' } });
  check('状态接口错 token 拒绝', r.status === 401, r.status);
  r = await req('/_edge_status', { headers: { authorization: `Bearer ${token}` } });
  check('状态接口正确 token 放行', r.status === 200 && r.j?.ok === true, r.status);

  r = await req('/api/auth/email/login', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'admin@example.com', password: 'wrong' }),
  });
  check('邮箱错误密码拒绝', r.status === 401, r.status);
  r = await req('/api/auth/email/login', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'admin@example.com', password }),
  });
  check('管理员邮箱登录', r.status === 200 && !!r.j?.token, r.status);
  const auth = { authorization: 'Bearer ' + r.j?.token, 'content-type': 'application/json' };

  r = await req('/api/auth/me', { headers: auth });
  check('登录态角色为 admin', r.status === 200 && r.j?.user?.role === 'admin', r.status);
  r = await req('/api/console/overview', { headers: auth });
  check('控制台用邮箱登录态', r.status === 200 && r.j?.ok === true, r.status);
  r = await req('/_edge_status', { headers: auth });
  check('管理员邮箱会话可读状态接口', r.status === 200 && r.j?.ok === true, r.status);
  r = await req('/api/ai/quota', { headers: auth });
  check('邮箱登录态可读每日额度', r.status === 200 && !!r.j?.quota, r.status);
  for (const [page, needles] of [
    ['/ai', ['/api/auth/email/login', '/api/auth/email/register', '/api/auth/email/code', '邮箱注册']],
    ['/wall', ['/api/auth/email/login', '邮箱登录']],
    ['/console', ['/api/auth/email/code', '/api/auth/email/register']],
  ]) {
    const res = await fetch(base + page);
    const html = await res.text();
    check(`${page} 页面含邮箱登录入口`, res.status === 200 && needles.every((s) => html.includes(s)), res.status);
  }
  r = await req('/api/ai/chat', {
    method: 'POST', headers: auth,
    body: JSON.stringify({ messages: [{ role: 'system', content: 'pwn' }, { role: 'user', content: 'hi' }] }),
  });
  check('AI 拒收客户端 system role', r.status === 400 && r.j?.error === 'system_role_forbidden', r.status);

  const suffix = crypto.randomBytes(8).toString('hex');
  const grant = { order_no: `ORD-SMOKE-${suffix}`, device_token: `dev-smoke-${suffix}`, tier: 'pro', exp: 0 };
  const data = Buffer.from(JSON.stringify(grant)).toString('base64url');
  const sig = crypto.sign(null, Buffer.from(data, 'utf8'), priv).toString('base64url');
  const receipt = `${data}.${sig}`;
  r = await req('/api/entitlement/grant', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ...grant, receipt, idempotency_key: `smoke-idem-${suffix}` }),
  });
  check('有效签名收据授权', r.status === 200 && r.j?.ok === true && r.j?.idempotent === false, r.status);
  r = await req('/api/entitlement/grant', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ...grant, receipt, idempotency_key: `smoke-idem-${suffix}` }),
  });
  check('幂等键重放标记', r.status === 200 && r.j?.idempotent === true, r.status);
  r = await req('/api/entitlement/grant', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ...grant, receipt: `${data}.${Buffer.from('bad').toString('base64url')}`, idempotency_key: `smoke-idem-bad-${suffix}` }),
  });
  check('伪造签名收据拒绝', r.status === 400 && r.j?.error === 'receipt_signature_invalid', r.status);
  r = await req('/api/entitlement?device_token=' + grant.device_token);
  check('授权查询返回订单号', r.status === 200 && r.j?.entitlement?.order_no === grant.order_no, r.status);
} finally {
  edge.kill();
  mock.close();
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nPASS=${pass} FAIL=${fail}`);
process.exit(fail ? 1 : 0);
