# Reproduction Template

Fill one per confirmed finding. A finding without this page filled in is not
ready to submit.

---

## Finding: <short title>

- **Plugin**: <slug> <version> (active installs: <n>)
- **Class**: <RCE | SQLi | XSS | ...>
- **Affected versions**: <x.y.z – latest tested>
- **Required privilege**: <unauthenticated | subscriber | ...>

## Vulnerable code

```php
// path/to/file.php:LINE — quote the minimal sink and the missing guard
```

## Reachability

- Entry point: <admin page | AJAX action `wp_ajax_...` | REST route `/ns/route` | shortcode>
- Guards present/absent: <nonce? capability? sanitization?>
- Who can call it: <anyone | users with X capability>

## Reproduction steps (lab)

1. Local WP version: <n>; plugin installed and activated.
2. Create attacker user (<role>) with WP-CLI: `wp user create attacker attacker@example.com --role=subscriber`
3. Send the request:

```http
POST /wp-admin/admin-ajax.php HTTP/1.1
Host: localhost:8080
Cookie: <attacker session cookies>
Content-Type: application/x-www-form-urlencoded

action=<hook>&_wpnonce=<if required>&<payload params>
```

4. Observed result: <exact output/DB state change>

## Expected (patched) behavior

<What a fixed plugin does instead.>

## Impact statement

<One sentence: "An unauthenticated attacker can <X>, resulting in <Y>.">

## Evidence

- [ ] cURL/httpie transcript attached
- [ ] Screenshot of server state before/after
- [ ] Tested against latest version (trunk) — yes/no
