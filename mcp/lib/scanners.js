// scanners.js — native JS implementations of the WAPAP first-pass scans.
// Mirrors scripts/discovery/rg/*.sh so the MCP server works anywhere Node >= 18
// exists, without bash/ripgrep/PHP. Read-only over the target directory.

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const SKIP_DIRS = new Set(['vendor', 'node_modules', '.git', '.svn']);
const MAX_FILE_BYTES = 2 * 1024 * 1024;

export const SCAN_NAMES = [
  'dangerous_functions',
  'auth_csrf',
  'xss_sqli',
  'crypto_randomness',
  'file_upload',
  'options_storage',
];

export const SCAN_DESCRIPTIONS = {
  dangerous_functions: 'Eval, shell exec, raw SQL, unserialize, variable include, file writes, redirects, superglobal use.',
  auth_csrf: 'Privileged hooks/AJAX/REST surface, capability checks, nonces, sensitive operations.',
  xss_sqli: 'Unescaped echo/print, $wpdb interpolation and concatenation, escaping functions present.',
  crypto_randomness: 'Weak hashes (md5/sha1), weak randomness (rand/mt_rand), hardcoded secret candidates.',
  file_upload: '$_FILES handling, upload overrides, validation gaps, path-traversal candidates.',
  options_storage: 'Unsanitized option writes, stored-XSS candidates from option/meta reads.',
};

// Sections whose findings most often map to pre-auth or low-privilege
// Wordfence-submittable leads when a guard is missing.
const UNAUTH_SURFACE_SECTIONS = new Set([
  'Privileged hooks & AJAX actions (attack surface)',
  'Echo/print of unsanitized data (XSS candidates)',
  'SQL concatenation (SQLi candidates)',
  'wpdb with variable interpolation (SQLi candidates)',
  'Upload handling calls (audit overrides and destination)',
  'Option writes with direct superglobal input (unsanitized storage candidates)',
  'Weak hash functions (verify context: password/token storage is bad, cache keys may be ok)',
  'Weak randomness (rand/mt_rand are predictable; use random_int or wp_rand)',
  'Hardcoded credential candidates (heuristic — verify each)',
  'Uploaded file writes with user-influenced names (path traversal candidates)',
]);

export function collectPhpFiles(root) {
  const out = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(join(dir, entry.name));
      } else if (entry.isFile() && entry.name.endsWith('.php')) {
        const p = join(dir, entry.name);
        let size = 0;
        try { size = statSync(p).size; } catch { continue; }
        if (size > MAX_FILE_BYTES) continue;
        out.push(p);
      }
    }
  };
  walk(root);
  return out;
}

function scanLines(files, root, sections, maxPerSection) {
  const findings = [];
  for (const [section, regexes] of sections) {
    let count = 0;
    for (const file of files) {
      let content;
      try { content = readFileSync(file, 'utf8'); } catch { continue; }
      const lines = content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        for (const re of regexes) {
          if (re.test(lines[i])) {
            findings.push({
              section,
              file: relative(root, file).split(sep).join('/'),
              line: i + 1,
              text: lines[i].trim().slice(0, 300),
              unauth_surface: UNAUTH_SURFACE_SECTIONS.has(section),
            });
            count++;
            break;
          }
        }
        if (maxPerSection && count >= maxPerSection) return findings;
      }
    }
  }
  return findings;
}

function goodSignals(files, root, regexes) {
  const hits = {};
  for (const name of Object.keys(regexes)) {
    hits[name] = 0;
  }
  for (const file of files) {
    let content;
    try { content = readFileSync(file, 'utf8'); } catch { continue; }
    for (const [name, re] of Object.entries(regexes)) {
      const m = content.match(new RegExp(re.source, 'gm' + (re.flags.includes('i') ? 'i' : '')));
      if (m) hits[name] += m.length;
    }
  }
  return hits;
}

const SCANS = {
  dangerous_functions: [
    ['Code Execution (eval/assert/preg_replace /e)', [
      /\b(eval|assert|create_function)\s*\(/,
      /preg_replace\s*\(.+\/e/,
    ]],
    ['Dynamic callbacks with variables', [
      /\b(call_user_func(_array)?|array_map|array_filter|usort|uasort|uksort)\s*\(.*\$/,
    ]],
    ['Unserialize / Object Injection', [
      /\b(unserialize|maybe_unserialize)\s*\(/,
    ]],
    ['Variable File Inclusion', [
      /\b(include|require|include_once|require_once)\s*\(?\s*\$/,
    ]],
    ['File System (write/delete)', [
      /\b(file_put_contents|fwrite|fputs|unlink|rmdir|mkdir|move_uploaded_file|copy|rename)\s*\(/,
    ]],
    ['Shell / Process', [
      /\b(exec|shell_exec|system|passthru|proc_open|popen)\s*\(/,
      /`[^`]*`/,
    ]],
    ['SQL (raw)', [
      /(\$wpdb->(query|get_results|get_var|get_row|get_col)|mysqli?_query|mysql_query)\s*\(/,
    ]],
    ['Extract / Variable Variables', [
      /\bextract\s*\(/,
      /\$\$[a-zA-Z_]/,
    ]],
    ['Open Redirect candidates', [
      /\bwp_redirect\s*\(/,
      /header\s*\(\s*["']Location/,
    ]],
    ['Direct superglobal usage', [
      /\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[/,
    ]],
  ],
  auth_csrf: [
    ['Privileged hooks & AJAX actions (attack surface)', [
      /add_action\s*\(\s*["'](wp_ajax_|admin_post_|admin_init|wp_ajax_nopriv_)/,
      /register_rest_route/,
    ]],
    ['Capability checks (good)', [
      /\b(current_user_can|user_can)\s*\(/,
    ]],
    ['Nonce checks (good)', [
      /wp_verify_nonce|check_admin_referer|check_ajax_referer|wp_create_nonce/,
    ]],
    ['Privilege-sensitive operations (heuristic — verify guards)', [
      /\b(update_option|delete_option|add_option|wp_insert_user|wp_update_user|wp_delete_user|wp_insert_post|wp_delete_post|update_user_meta|delete_user_meta)\s*\(/,
    ]],
  ],
  xss_sqli: [
    ['Echo/print of unsanitized data (XSS candidates)', [
      /echo\s+\$|print\s+\$|<\?=\s*\$/,
      /echo\s+.*\$_(GET|POST|REQUEST|COOKIE)/,
      /\bprintf?\s*\(.*\$_(GET|POST|REQUEST)/,
    ]],
    ['Escaping functions (good — verify per output context)', [
      /\b(esc_html|esc_attr|esc_url|esc_js|esc_textarea|wp_kses|sanitize_text_field|sanitize_email|absint|intval)\b/,
    ]],
    ['wpdb with variable interpolation (SQLi candidates)', [
      /\$wpdb->(query|get_results|get_var|get_row|get_col)\s*\(\s*["'].*\$/,
    ]],
    ['wpdb->prepare (good)', [
      /\$wpdb->prepare\s*\(/,
    ]],
    ['SQL concatenation (SQLi candidates)', [
      /("SELECT|"INSERT|"UPDATE|"DELETE).*\./,
      /["']\s*\.\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)/,
    ]],
  ],
  crypto_randomness: [
    ['Weak hash functions (verify context: password/token storage is bad, cache keys may be ok)', [
      /\b(md5|sha1|crc32)\s*\(/,
    ]],
    ['Weak randomness (rand/mt_rand are predictable; use random_int or wp_rand)', [
      /\b(rand|mt_rand|srand|mt_srand|uniqid|lcg_value)\s*\(/,
    ]],
    ['CSPRNG / timing-safe compare (good)', [
      /\b(random_int|random_bytes|wp_rand|wp_generate_password|wp_generate_uuid4|openssl_random_pseudo_bytes|hash_equals|hash_hmac)\s*\(/,
    ]],
    ['Hardcoded credential candidates (heuristic — verify each)', [
      /\b(api_key|apikey|api_secret|secret|password|passwd|token|access_token)\b\s*=\s*["'][^"']{8,}["']/i,
    ]],
  ],
  file_upload: [
    ['$_FILES usage (trace reachability and validation)', [
      /\$_FILES\s*\[/,
    ]],
    ['Upload handling calls (audit overrides and destination)', [
      /\b(move_uploaded_file|wp_handle_upload|wp_handle_sideload|wp_upload_bits|media_handle_upload)\s*\(/,
    ]],
    ['Custom overrides / mimes arrays (weak allowlists)', [
      /\b(overrides|upload_overrides|mimes)\s*=/,
    ]],
    ['Validation functions (good — must run BEFORE the write)', [
      /\b(wp_check_filetype|wp_check_filetype_and_ext|get_allowed_mime_types|finfo_file|mime_content_type|is_uploaded_file)\s*\(/,
      /current_user_can\s*\(\s*["']upload_files/,
    ]],
    ['Uploaded file writes with user-influenced names (path traversal candidates)', [
      /\b(file_put_contents|fopen|copy|rename)\s*\([^)]*\$_(FILES|GET|POST|REQUEST)/,
    ]],
  ],
  options_storage: [
    ['Option writes with direct superglobal input (unsanitized storage candidates)', [
      /\b(update_option|add_option)\s*\(.*\$_(POST|REQUEST|GET)/,
    ]],
    ['All option writes (verify sanitization + capability + nonce upstream)', [
      /\b(update_option|add_option|delete_option)\s*\(/,
    ]],
    ['Stored-XSS candidates: echo of get_option / meta values', [
      /echo\s+.*get_option|<\?=\s*.*get_option/,
      /echo\s+.*get_(post|user)_meta/,
    ]],
    ['Sanitization on write (good — right function per value type)', [
      /\bsanitize_(text_field|textarea_field|email|key|title|url)\s*\(/,
      /\b(wp_unslash|absint|boolval|wp_kses_post)\s*\(/,
    ]],
  ],
};

export function runScan(root, scanNames, maxPerSection = 200) {
  const files = collectPhpFiles(root);
  const names = (scanNames && scanNames.length) ? scanNames : SCAN_NAMES;
  const unknown = names.filter((n) => !SCANS[n]);
  if (unknown.length) {
    throw new Error(`Unknown scan name(s): ${unknown.join(', ')}. Valid: ${SCAN_NAMES.join(', ')}`);
  }

  const result = { root, files_scanned: files.length, scans: {}, leads: [] };
  for (const name of names) {
    const findings = scanLines(files, root, SCANS[name], maxPerSection);
    const bySection = {};
    for (const f of findings) {
      bySection[f.section] = (bySection[f.section] || 0) + 1;
    }
    result.scans[name] = {
      description: SCAN_DESCRIPTIONS[name],
      total: findings.length,
      by_section: bySection,
      findings,
    };
  }

  // Wordfence-oriented lead list: candidate findings from pre-auth-relevant
  // sections, most valuable first. Every lead still needs the human gate
  // (checklists/triage.md) before it is a finding.
  const leadSections = new Set([...UNAUTH_SURFACE_SECTIONS]);
  const goodSectionNames = new Set([
    'Capability checks (good)', 'Nonce checks (good)', 'Escaping functions (good — verify per output context)',
    'wpdb->prepare (good)', 'CSPRNG / timing-safe compare (good)',
    'Validation functions (good — must run BEFORE the write)',
    'Sanitization on write (good — right function per value type)',
  ]);
  for (const name of names) {
    for (const f of result.scans[name].findings) {
      if (leadSections.has(f.section)) {
        result.leads.push({
          surface_guess: 'unauthenticated/low-privilege candidate',
          section: f.section,
          file: f.file,
          line: f.line,
          evidence: f.text,
        });
      }
    }
  }
  const goodTotal = names.reduce((acc, name) => acc +
    result.scans[name].findings.filter((f) => goodSectionNames.has(f.section)).length, 0);
  result.guard_signals_present = goodTotal;
  result.leads.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
  result.next_step = 'Triage each lead through checklists/triage.md (gate G1-G7) before treating it as a finding.';
  return result;
}

export function findHooks(root) {
  const files = collectPhpFiles(root);
  const re = {
    action: /add_action\s*\(\s*["']([^"']+)["']/g,
    filter: /add_filter\s*\(\s*["']([^"']+)["']/g,
    rest: /register_rest_route\s*\(\s*["']([^"']+)["']\s*,\s*["']([^"']+)["']/g,
  };
  const hooks = { actions: {}, filters: {}, rest_routes: {} };
  for (const file of files) {
    let content;
    try { content = readFileSync(file, 'utf8'); } catch { continue; }
    const rel = relative(root, file).split(sep).join('/');
    for (const m of content.matchAll(re.action)) {
      (hooks.actions[m[1]] ||= []).push(rel);
    }
    for (const m of content.matchAll(re.filter)) {
      (hooks.filters[m[1]] ||= []).push(rel);
    }
    for (const m of content.matchAll(re.rest)) {
      (hooks.rest_routes[`${m[1]} -> ${m[2]}`] ||= []).push(rel);
    }
  }
  const nopriv = Object.keys(hooks.actions).filter((h) => h.startsWith('wp_ajax_nopriv_'));
  return {
    root,
    files_scanned: files.length,
    summary: {
      action_hooks: Object.keys(hooks.actions).length,
      filter_hooks: Object.keys(hooks.filters).length,
      rest_routes: Object.keys(hooks.rest_routes).length,
      nopriv_actions: nopriv.length,
    },
    unauthenticated_surface: {
      nopriv_actions: nopriv,
      rest_routes: Object.keys(hooks.rest_routes),
      note: 'wp_ajax_nopriv_ handlers are reachable unauthenticated; every REST route must be checked for a real permission_callback.',
    },
    actions: hooks.actions,
    filters: hooks.filters,
    rest_routes: hooks.rest_routes,
  };
}

export async function fetchPluginMetadata(slug, pluginPath = null) {
  const url = `https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=${encodeURIComponent(slug)}`;
  const res = await fetch(url, {
    headers: { 'User-Agent': 'wapap-mcp/0.1.0 (Wordfence researcher triage)' },
  });
  if (!res.ok) {
    throw new Error(`wordpress.org API returned HTTP ${res.status}`);
  }
  const data = await res.json();
  if (data?.error) {
    throw new Error(`wordpress.org API: ${typeof data.error === 'string' ? data.error : JSON.stringify(data.error)}`);
  }

  const meta = {
    slug: data.slug ?? slug,
    name: data.name ?? null,
    version: data.version ?? null,
    active_installs: data.active_installs ?? null,
    last_updated: data.last_updated ?? null,
    added: data.added ?? null,
    requires: data.requires ?? null,
    requires_php: data.requires_php ?? null,
    in_wordpress_directory: true,
  };

  if (pluginPath) {
    const local = readPluginHeaderVersion(pluginPath);
    if (local) {
      meta.local_version = local.version;
      meta.local_plugin_name = local.name;
      meta.version_matches_directory = meta.version === null ? null : local.version === meta.version;
      if (meta.version && local.version !== meta.version) {
        meta.note = `Local copy (${local.version}) differs from directory latest (${meta.version}): verify the bug still exists in ${meta.version} (triage gate G6) before submitting.`;
      }
    }
  }

  meta.triage_notes = {
    gate_g1: 'Plugin is in the WordPress.org directory (in scope for the Standard Researcher program).',
    severity_input: meta.active_installs !== null
      ? `Active installs ${meta.active_installs >= 100000 ? '>= 100k → P1/P2 escalation trigger' : 'below 100k → impact-weighted triage'}.`
      : 'Active installs unknown.',
    gate_g6: meta.version ? `Verify the issue against latest directory version ${meta.version}.` : 'Latest version unknown.',
  };
  return meta;
}

function readPluginHeaderVersion(pluginPath) {
  let stat;
  try { stat = statSync(pluginPath); } catch { return null; }
  const candidates = stat.isDirectory()
    ? readdirSync(pluginPath).filter((f) => f.endsWith('.php')).slice(0, 20).map((f) => join(pluginPath, f))
    : [pluginPath];
  for (const file of candidates) {
    let head;
    try { head = readFileSync(file, 'utf8').slice(0, 8192); } catch { continue; }
    const nameMatch = head.match(/^\s*Plugin Name:\s*(.+)$/m);
    const versionMatch = head.match(/^\s*Version:\s*(\S+)/m);
    if (nameMatch && versionMatch) {
      return { name: nameMatch[1].trim(), version: versionMatch[1].trim() };
    }
  }
  return null;
}
