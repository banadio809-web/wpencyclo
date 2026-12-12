# Triage Checklist – Wordfence Submittability Gate

Apply this gate to **every** static hit before escalating to Semgrep/Psalm deep
analysis or lab work. A hit that fails the gate is triaged out; do not spend
lab time on it.

---

## 1. Gate questions (all must be YES to continue)

| # | Question | Why |
|---|----------|-----|
| G1 | Is the plugin in the WordPress.org directory (or a premium variant Wordfence covers)? | Out-of-directory code is outside the standard researcher scope. |
| G2 | Is there a **security impact** (loss of confidentiality, integrity, or availability), not just a code smell? | Wordfence does not accept hygiene findings. |
| G3 | Is the vulnerable code **reachable** from a real request path (front-end, AJAX, REST, cron with attacker influence), not dead code? | Unreachable code is not a vulnerability. |
| G4 | Can you name a **concrete attacker scenario** ("unauthenticated attacker does X → Y")? | Vague "might be exploitable" findings get rejected. |
| G5 | Is the impact **not by design**? (Admin can already do X ≠ vulnerability when only admins reach the code.) | Capability-appropriate behavior is not a flaw. |
| G6 | Does the issue exist in the **latest public version** (check trunk, not just an old copy)? | Already-patched code is not submittable. |
| G7 | Can you reproduce it (statically reasoned PoC now; dynamic PoC before submission)? | Reproducibility is mandatory. |

**Gate pass = G1–G7 all yes.** Record the decision either way in your notes.

## 2. Severity triage (after the gate)

Rank by *privilege required × impact × install count*:

| Priority | Profile | Action |
|----------|---------|--------|
| P1 | Pre-auth RCE / SQLi / arbitrary file upload, ≥100k installs | Drop everything; full Path B pipeline + lab today. |
| P2 | Pre-auth stored XSS, auth-bypass, SQLi; or P1-class bug with <100k installs | Full pipeline + lab. |
| P3 | Subscriber/contributor-level IDOR, SSRF, reflected XSS, CSRF on meaningful state | Pipeline + lab if install count justifies. |
| P4 | Low-impact info disclosure, minor CSRF, low-install noise | Note and queue; escalate only on demand. |

## 3. False-positive checklist (common rg/Semgrep noise)

- [ ] `$_GET`/`$_POST` read but validated/cast (`absint`, whitelist `in_array(..., $allowed, true)`) before use → drop.
- [ ] Output escaped with the **correct context** esc function before the sink → drop (check the *same* variable, not a sibling line).
- [ ] `$wpdb->query` hit is actually `$wpdb->prepare()` with placeholders → drop.
- [ ] `wp_ajax_nopriv_` handler only does reads with no sensitive data → downgrade/queue.
- [ ] REST route hit has a real `permission_callback` (Semgrep may miss dynamic callbacks) → drop.
- [ ] `unserialize` hit only unserializes DB-stored values WordPress itself serialized (no attacker control) → usually drop; verify write path.
- [ ] `file_put_contents` hit writes to a fixed path with fixed content → drop; interesting only if path *or* content is attacker-controlled.
- [ ] Taint rule fired on data already sanitized by a WP function the rule doesn't know → adjust sanitizer list, note in triage.

## 4. Minimum note format per surviving hit

```
FINDING: <rule name / category>
FILE:    path/to/file.php:LINE
SURFACE: <unauthenticated | subscriber | contributor | author | editor | admin | REST | AJAX nopriv>
SINK:    <what dangerous function / operation>
GUARDS:  <nonce? capability? sanitization? — present or missing>
CLASS:   <RCE | SQLi | XSS | LFI | object injection | open redirect | ...>
GATE:    pass/fail (G1–G7)
NEXT:    <lab repro | escalate to Psalm taint | drop>
```

## 5. Escalation triggers

Escalate a surviving hit to the heavy stack when **any** of these hold:
- install count ≥ 100,000, or plugin is a "High Threat" / widely deployed vendor;
- the class is RCE, SQLi, or auth bypass;
- taint flow crosses multiple files/functions and rg-level reasoning is not enough (add Psalm/PHPStan taint);
- you intend to submit to Wordfence (dynamic PoC in the lab is then mandatory).
