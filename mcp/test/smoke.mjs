// smoke.mjs — end-to-end test of the WAPAP MCP server over stdio.
// Sends initialize / tools/list / tools/call (scan, hooks, env, doc) against
// the committed vulnerable fixture and asserts the responses.
// Run: npm test   (from the mcp/ directory)   or: node test/smoke.mjs

import { spawn } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SERVER = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'server.js');
const FIXTURE = resolve(dirname(fileURLToPath(import.meta.url)), 'fixture');

let failures = 0;
function check(name, cond, detail = '') {
  if (cond) {
    console.log(`PASS ${name}`);
  } else {
    failures++;
    console.error(`FAIL ${name}${detail ? ' — ' + detail : ''}`);
  }
}

const child = spawn(process.execPath, [SERVER], { stdio: ['pipe', 'pipe', 'inherit'] });
const pending = new Map();
let buffer = '';

child.stdout.setEncoding('utf8');
child.stdout.on('data', (chunk) => {
  buffer += chunk;
  let idx;
  while ((idx = buffer.indexOf('\n')) !== -1) {
    const line = buffer.slice(0, idx).trim();
    buffer = buffer.slice(idx + 1);
    if (!line) continue;
    let msg;
    try { msg = JSON.parse(line); } catch { continue; }
    if (msg.id !== undefined && pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
    }
  }
});

function request(id, method, params) {
  return new Promise((res, rej) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      rej(new Error(`timeout waiting for response to ${method}`));
    }, 30000);
    pending.set(id, (msg) => { clearTimeout(timer); res(msg); });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
}

try {
  const init = await request(1, 'initialize', {
    protocolVersion: '2024-11-05',
    capabilities: {},
    clientInfo: { name: 'wapap-smoke', version: '0.0.0' },
  });
  check('initialize returns protocolVersion', !!init.result?.protocolVersion);
  check('initialize declares tools capability', !!init.result?.capabilities?.tools);
  check('initialize declares resources capability', !!init.result?.capabilities?.resources);

  const tools = await request(2, 'tools/list', {});
  const names = (tools.result?.tools ?? []).map((t) => t.name);
  check('tools/list has 6 tools', names.length === 6, `got: ${names.join(', ')}`);
  for (const expected of ['wapap_scan', 'wapap_find_hooks', 'wapap_plugin_metadata', 'wapap_semgrep', 'wapap_check_environment', 'wapap_load_doc']) {
    check(`tools/list includes ${expected}`, names.includes(expected));
  }

  const scan = await request(3, 'tools/call', {
    name: 'wapap_scan',
    args: { plugin_path: FIXTURE },
  });
  check('scan does not error', scan.result?.isError === false, scan.result?.content?.[0]?.text);
  const scanText = scan.result?.content?.map((c) => c.text).join('\n') ?? '';
  check('scan finds eval sink', /eval/.test(scanText));
  check('scan finds SQL concat', /Direct SQL concatenation|SQL concatenation/.test(scanText));
  check('scan reports leads', /leads/i.test(scanText));
  const scanJson = JSON.parse(scan.result.content[1].text);
  check('scan JSON has files_scanned > 0', scanJson.files_scanned >= 4, String(scanJson.files_scanned));
  check('scan JSON leads non-empty', Array.isArray(scanJson.leads) && scanJson.leads.length > 0);
  const leadSections = new Set(scanJson.leads.map((l) => l.section));
  check('leads include SQL concat section', [...leadSections].some((s) => /SQL concatenation/.test(s)));

  const hooks = await request(4, 'tools/call', { name: 'wapap_find_hooks', args: { plugin_path: FIXTURE } });
  const hooksJson = JSON.parse(hooks.result.content[1].text);
  check('find_hooks counts nopriv actions', hooksJson.summary?.nopriv_actions >= 1, JSON.stringify(hooksJson.summary));
  check('find_hooks lists REST routes', Object.keys(hooksJson.rest_routes ?? {}).length >= 1);

  const env = await request(5, 'tools/call', { name: 'wapap_check_environment', args: {} });
  const envJson = JSON.parse(env.result.content[1].text);
  check('env reports node version', typeof envJson.node === 'string' && envJson.node.startsWith('v'));

  const doc = await request(6, 'tools/call', { name: 'wapap_load_doc', args: { doc: 'triage' } });
  const docJson = JSON.parse(doc.result.content[1].text);
  check('load_doc returns triage gate', /G1/.test(docJson.content ?? ''));

  const bad = await request(7, 'tools/call', { name: 'wapap_scan', args: { plugin_path: '/definitely/not/here' } });
  check('bad path returns isError', bad.result?.isError === true, JSON.stringify(bad.result?.content?.[0]?.text ?? ''));

  const unknown = await request(8, 'tools/call', { name: 'wapap_nope', args: {} });
  check('unknown tool returns isError', unknown.result?.isError === true);

  const resources = await request(9, 'resources/list', {});
  check('resources/list has 6 docs', (resources.result?.resources ?? []).length === 6);

  const resRead = await request(10, 'resources/read', { uri: 'wapap://docs/scope' });
  check('resources/read returns scope doc', /Standard Researcher/.test(resRead.result?.contents?.[0]?.text ?? ''));
} catch (e) {
  failures++;
  console.error('FAIL unexpected error:', e.message);
} finally {
  child.stdin.end();
  child.kill();
}

if (failures > 0) {
  console.error(`\n${failures} check(s) failed`);
  process.exit(1);
}
console.log('\nAll smoke checks passed.');
