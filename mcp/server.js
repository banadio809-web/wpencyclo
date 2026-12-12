#!/usr/bin/env node
// server.js — WAPAP MCP server (zero dependencies, stdio transport).
// Implements the Model Context Protocol subset needed for tool serving:
// initialize, ping, tools/list, tools/call, resources/list, resources/read.
//
// Run: node server.js   (clients launch this; it reads JSON-RPC over stdin)

import { createInterface } from 'node:readline';
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runScan, findHooks, fetchPluginMetadata, SCAN_NAMES, SCAN_DESCRIPTIONS } from './lib/scanners.js';

const SERVER_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PROTOCOL_VERSIONS = ['2024-11-05', '2025-03-26', '2025-06-18'];
const FALLBACK_PROTOCOL_VERSION = '2024-11-05';

const DOCS = {
  triage: { path: 'checklists/triage.md', title: 'Wordfence submittability gate + severity triage', mime: 'text/markdown' },
  scope: { path: 'docs/wordfence-standard-researcher-scope.md', title: 'Wordfence Standard Researcher scope rules', mime: 'text/markdown' },
  'vuln-classes': { path: 'docs/vulnerability-classes.md', title: 'Vulnerability class priority', mime: 'text/markdown' },
  prereqs: { path: 'docs/prerequisites.md', title: 'Prerequisites & tool install', mime: 'text/markdown' },
  reproduction: { path: 'scripts/verification/reproduction-template.md', title: 'PoC reproduction template', mime: 'text/markdown' },
  index: { path: 'docs/encyclopedia-index.md', title: 'Encyclopedia index & tool routing', mime: 'text/markdown' },
};

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

function result(id, value) {
  send({ jsonrpc: '2.0', id, result: value });
}

function error(id, code, message) {
  send({ jsonrpc: '2.0', id, error: { code, message } });
}

function textContent(text) {
  return { content: [{ type: 'text', text }], isError: false };
}

function errorContent(message) {
  return { content: [{ type: 'text', text: message }], isError: true };
}

function resolvePluginPath(p) {
  if (typeof p !== 'string' || !p.trim()) {
    throw new Error('plugin_path must be a non-empty directory path');
  }
  const abs = resolve(p);
  let stat;
  try { stat = statSync(abs); } catch {
    throw new Error(`Path not accessible: ${abs}`);
  }
  if (!stat.isDirectory()) {
    throw new Error(`Not a directory: ${abs}`);
  }
  return abs;
}

function hasBinary(cmd, args) {
  return new Promise((resolveHas) => {
    try {
      const child = spawn(cmd, args, { stdio: 'ignore' });
      child.on('error', () => resolveHas(false));
      child.on('close', (code) => resolveHas(code !== null));
    } catch {
      resolveHas(false);
    }
  });
}

const TOOL_DEFINITIONS = [
  {
    name: 'wapap_scan',
    description:
      'Run WAPAP first-pass security scans (ripgrep-equivalent, native JS) over a WordPress plugin directory. ' +
      'Returns grouped findings plus a Wordfence-oriented lead list: unauthenticated-surface candidates (nopriv AJAX, REST, ' +
      'SQLi/XSS sinks, upload and options writes) to triage through the Wordfence gate (checklists/triage.md). Read-only.',
    inputSchema: {
      type: 'object',
      properties: {
        plugin_path: { type: 'string', description: 'Absolute or relative path to the plugin directory.' },
        scans: {
          type: 'array',
          items: { type: 'string', enum: SCAN_NAMES },
          description: `Subset of scans to run. Default: all (${SCAN_NAMES.join(', ')}).`,
        },
        max_per_section: { type: 'number', description: 'Cap findings per scan. Default 200.' },
      },
      required: ['plugin_path'],
    },
    handler: async (args) => {
      const root = resolvePluginPath(args.plugin_path);
      const data = runScan(root, args.scans, args.max_per_section ?? 200);
      const leadCount = data.leads.length;
      const summary = [
        `WAPAP scan of ${data.root}`,
        `Files scanned: ${data.files_scanned}`,
        ...Object.entries(data.scans).map(([k, v]) => `- ${k}: ${v.total} hits`),
        ``,
        `Wordfence-oriented leads (unauthenticated-surface candidates): ${leadCount}`,
        `Guard signals present (esc_* / nonce / cap checks): ${data.guard_signals_present}`,
        ``,
        `Next: triage each lead through checklists/triage.md (gate G1-G7); see docs/wordfence-standard-researcher-scope.md.`,
      ].join('\n');
      return { summary, data };
    },
  },
  {
    name: 'wapap_find_hooks',
    description:
      'Map the plugin attack surface: add_action/add_filter hooks and register_rest_route routes. ' +
      'Highlights the unauthenticated surface (wp_ajax_nopriv_ handlers, REST routes) that matters most for ' +
      'Wordfence-submittable pre-auth findings. Read-only.',
    inputSchema: {
      type: 'object',
      properties: {
        plugin_path: { type: 'string', description: 'Path to the plugin directory.' },
      },
      required: ['plugin_path'],
    },
    handler: async (args) => {
      const root = resolvePluginPath(args.plugin_path);
      const data = findHooks(root);
      const s = data.summary;
      const summary = [
        `Attack surface of ${data.root} (${data.files_scanned} PHP files)`,
        `- action hooks: ${s.action_hooks}, filter hooks: ${s.filter_hooks}, REST routes: ${s.rest_routes}`,
        `- unauthenticated-relevant: ${s.nopriv_actions} wp_ajax_nopriv_ handler(s), ${s.rest_routes} REST route(s)`,
        ``,
        `Review every nopriv handler for missing capability + nonce; every REST route for a real permission_callback.`,
      ].join('\n');
      return { summary, data };
    },
  },
  {
    name: 'wapap_plugin_metadata',
    description:
      'Look up a plugin on the wordpress.org directory API: active installs, latest version, last updated. ' +
      'Optionally compare against a local copy\'s plugin header version. Feeds the Wordfence triage gate: ' +
      'G1 (in-directory scope), G6 (bug must exist in latest version), and the install-count severity input ' +
      '(>=100k installs escalates priority).',
    inputSchema: {
      type: 'object',
      properties: {
        plugin_slug: { type: 'string', description: 'wordpress.org plugin slug (directory name).' },
        plugin_path: { type: 'string', description: 'Optional local plugin directory to read the Version header from.' },
      },
      required: ['plugin_slug'],
    },
    handler: async (args) => {
      if (typeof args.plugin_slug !== 'string' || !args.plugin_slug.trim()) {
        throw new Error('plugin_slug must be a non-empty string');
      }
      const data = await fetchPluginMetadata(args.plugin_slug.trim(), args.plugin_path ?? null);
      const installs = data.active_installs !== null ? Number(data.active_installs).toLocaleString('en-US') : 'unknown';
      const summary = [
        `${data.name ?? data.slug} (wordpress.org)`,
        `Latest version: ${data.version ?? 'unknown'} | Active installs: ${installs} | Last updated: ${data.last_updated ?? 'unknown'}`,
        data.local_version ? `Local copy: ${data.local_plugin_name} ${data.local_version}${data.version_matches_directory === false ? ' (OUTDATED — retest against ' + data.version + ')' : ' (matches directory)'}` : '',
        data.note ?? '',
        ``,
        `Triage: ${data.triage_notes.severity_input} ${data.triage_notes.gate_g6}`,
      ].filter(Boolean).join('\n');
      return { summary, data };
    },
  },
  {
    name: 'wapap_semgrep',
    description:
      'Run the repo Semgrep ruleset (rules/semgrep/wp-plugin-security.yaml: missing permission_callback, nopriv handlers, ' +
      'taint flows into eval/shell/unserialize/include/SQL/echo/file-write/redirect) against a plugin. ' +
      'Requires semgrep on PATH (pip install semgrep); escalates survivors of the first-pass scan.',
    inputSchema: {
      type: 'object',
      properties: {
        plugin_path: { type: 'string', description: 'Path to the plugin directory.' },
        extra_args: { type: 'array', items: { type: 'string' }, description: 'Extra semgrep CLI arguments.' },
      },
      required: ['plugin_path'],
    },
    handler: async (args) => {
      const root = resolvePluginPath(args.plugin_path);
      if (!(await hasBinary('semgrep', ['--version']))) {
        throw new Error('semgrep not found on PATH. Install with: pip install semgrep');
      }
      const rules = join(SERVER_ROOT, 'rules', 'semgrep', 'wp-plugin-security.yaml');
      const extra = Array.isArray(args.extra_args) ? args.extra_args : [];
      const out = await new Promise((resolveRun, rejectRun) => {
        const child = spawn('semgrep', ['--config', rules, '--json', '--metrics=off', ...extra, root], {
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let stdout = '', stderr = '';
        child.stdout.on('data', (d) => { stdout += d; });
        child.stderr.on('data', (d) => { stderr += d; });
        child.on('error', rejectRun);
        child.on('close', (code) => {
          if (code !== 0 && code !== 1) return rejectRun(new Error(`semgrep exited ${code}: ${stderr.slice(0, 2000)}`));
          resolveRun(stdout);
        });
      });
      let parsed;
      try { parsed = JSON.parse(out); } catch {
        return { summary: `semgrep produced non-JSON output:\n${out.slice(0, 4000)}`, data: { raw: out.slice(0, 20000) } };
      }
      const results = (parsed.results ?? []).map((r) => ({
        rule: r.check_id,
        severity: r.extra?.severity,
        message: (r.extra?.message ?? '').trim().slice(0, 500),
        file: r.path,
        line: r.start?.line,
        text: (r.extra?.lines ?? '').trim().slice(0, 300),
      }));
      const errors = parsed.errors ?? [];
      const data = { total: results.length, errors: errors.length, results, raw_errors: errors.slice(0, 20) };
      const summary = [
        `Semgrep (WAPAP rules) against ${root}: ${results.length} finding(s), ${errors.length} parse error(s)`,
        ...results.slice(0, 50).map((r) => `- [${r.severity ?? '?'}] ${r.rule} ${r.file}:${r.line}`),
        results.length > 50 ? `... and ${results.length - 50} more (see data)` : '',
        ``,
        `Feed ERROR-severity hits into the Wordfence gate; WARNING/INFO need human verification.`,
      ].filter(Boolean).join('\n');
      return { summary, data };
    },
  },
  {
    name: 'wapap_check_environment',
    description: 'Report which backing tools are available (node, ripgrep, php, semgrep) and repo script locations.',
    inputSchema: { type: 'object', properties: {} },
    handler: async () => {
      const [rg, php, semgrep] = await Promise.all([
        hasBinary('rg', ['--version']),
        hasBinary('php', ['-v']),
        hasBinary('semgrep', ['--version']),
      ]);
      const data = {
        node: process.version,
        ripgrep: rg,
        php,
        semgrep,
        shell_scripts: join(SERVER_ROOT, 'scripts', 'discovery'),
        semgrep_rules: join(SERVER_ROOT, 'rules', 'semgrep', 'wp-plugin-security.yaml'),
      };
      const summary = [
        `wapap-mcp environment: node ${process.version}`,
        `ripgrep: ${rg ? 'available (bash scanners work)' : 'missing (bash scanners need it; MCP native scans unaffected)'}`,
        `php ${php ? '>= check available' : 'missing (find-hooks.php needs PHP 8)'}`,
        `semgrep: ${semgrep ? 'available (deep scan works)' : 'missing (pip install semgrep for the escalation layer)'}`,
      ].join('\n');
      return { summary, data };
    },
  },
  {
    name: 'wapap_load_doc',
    description:
      'Load a WAPAP reference document: triage (Wordfence gate), scope (Standard Researcher rules), vuln-classes, prereqs, reproduction (PoC template), index.',
    inputSchema: {
      type: 'object',
      properties: {
        doc: { type: 'string', enum: Object.keys(DOCS), description: 'Which document to load.' },
      },
      required: ['doc'],
    },
    handler: async (args) => {
      const entry = DOCS[args.doc];
      if (!entry) throw new Error(`Unknown doc. Valid: ${Object.keys(DOCS).join(', ')}`);
      const abs = join(SERVER_ROOT, entry.path);
      if (!existsSync(abs)) throw new Error(`Document missing on disk: ${abs}`);
      const text = readFileSync(abs, 'utf8');
      return { summary: `${entry.title} (${entry.path})`, data: { content: text } };
    },
  },
];

const RESOURCE_LIST = Object.entries(DOCS).map(([name, entry]) => ({
  uri: `wapap://docs/${name}`,
  name: entry.title,
  description: entry.path,
  mimeType: entry.mime,
}));

async function dispatchTool(name, args) {
  const tool = TOOL_DEFINITIONS.find((t) => t.name === name);
  if (!tool) throw new Error(`Unknown tool: ${name}`);
  const { summary, data } = await tool.handler(args ?? {});
  return {
    content: [
      { type: 'text', text: summary },
      { type: 'text', text: JSON.stringify(data, null, 2) },
    ],
    isError: false,
  };
}

async function handleMessage(msg) {
  if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return;
  const id = msg.id;
  const isNotification = id === undefined || id === null;

  switch (msg.method) {
    case 'initialize':
      result(id, {
        protocolVersion: PROTOCOL_VERSIONS.includes(msg.params?.protocolVersion)
          ? msg.params.protocolVersion
          : FALLBACK_PROTOCOL_VERSION,
        capabilities: { tools: {}, resources: {} },
        serverInfo: { name: 'wapap-mcp', version: '0.1.0' },
        instructions:
          'WAPAP: Wordfence-aligned WordPress plugin audit toolkit. Start with wapap_find_hooks and wapap_scan on a plugin ' +
          'directory, check wapap_plugin_metadata for installs/latest version, run wapap_semgrep on survivors, and apply the ' +
          'Wordfence gate via wapap_load_doc(triage). Only gate-passing, reproducible findings are submittable.',
      });
      return;
    case 'notifications/initialized':
    case 'notifications/cancelled':
      return;
    case 'ping':
      if (!isNotification) result(id, {});
      return;
    case 'tools/list':
      result(id, { tools: TOOL_DEFINITIONS.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })) });
      return;
    case 'tools/call': {
      const { name, args } = msg.params ?? {};
      try {
        result(id, await dispatchTool(name, args));
      } catch (e) {
        if (isNotification) return;
        result(id, errorContent(`${name}: ${e?.message ?? String(e)}`));
      }
      return;
    }
    case 'resources/list':
      result(id, { resources: RESOURCE_LIST });
      return;
    case 'resources/read': {
      const uri = msg.params?.uri ?? '';
      const name = String(uri).replace('wapap://docs/', '');
      const entry = DOCS[name];
      if (!entry) {
        if (!isNotification) error(id, -32602, `Unknown resource: ${uri}`);
        return;
      }
      const abs = join(SERVER_ROOT, entry.path);
      if (!isNotification) {
        if (existsSync(abs)) {
          result(id, { contents: [{ uri, mimeType: entry.mime, text: readFileSync(abs, 'utf8') }] });
        } else {
          error(id, -32602, `Resource file missing on disk: ${abs}`);
        }
      }
      return;
    }
    default:
      if (!isNotification) error(id, -32601, `Method not found: ${msg.method}`);
  }
}

function main() {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  const queue = [];
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try { msg = JSON.parse(trimmed); } catch {
      send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      return;
    }
    queue.push(handleMessage(msg).catch((e) => {
      if (msg?.id !== undefined && msg?.id !== null) {
        error(msg.id, -32603, `Internal error: ${e?.message ?? String(e)}`);
      }
    }));
  });
  rl.on('close', () => { void Promise.allSettled(queue).then(() => process.exit(0)); });
}

main();
