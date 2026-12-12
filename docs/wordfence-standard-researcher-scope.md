# Scope Rules – Wordfence Standard Researcher Program

Summary of the boundaries that decide whether a finding is submittable.
Always confirm against the live program rules on wordfence.com before
submitting; this file is working context, not the authoritative policy.

## In scope

- Plugins and themes **listed on WordPress.org** (free directory), including
  abandoned ones.
- Premium/commercial plugins from vendors covered by the program.
- Vulnerabilities with concrete security impact reachable through the plugin's
  public interfaces (pages, admin screens, AJAX, REST, cron, shortcodes).
- Both unauthenticated and authenticated findings (lower privilege = higher value).

## Out of scope (common rejections)

- Code not distributed through WordPress.org (private/beta copies, forks).
- Installations with attacker-controlled `WP_DEBUG`/misconfiguration required.
- Findings requiring social engineering, phishing, or physical access.
- Self-XSS, logout CSRF, and other no-real-impact classes.
- "Admin can do dangerous thing" where the actor already holds `manage_options`.
- Spam/SEO issues without a security boundary crossing.
- Reports where the issue is fixed in trunk (verify the latest version first).

## Researcher obligations

- Do not run automated scanning against wordpress.org infrastructure.
- Test on your own local instance; never against sites you do not own.
- Do not disclose publicly before the coordinated disclosure process completes.
- Provide a working reproduction (steps or PoC) with every submission.

## Process

1. Static discovery → `checklists/triage.md` gate.
2. Dynamic confirmation in the local lab → `scripts/verification/reproduction-template.md`.
3. Submit through the program's submission form with impact, affected versions,
   and PoC.
