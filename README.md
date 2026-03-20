# urlcv/email-deliverability-checker

Check SPF, DMARC, MX, DKIM, PTR/rDNS, mail-server blacklist (DNSBL), domain blocklist (DBL), BIMI, TLS-RPT and domain age for any domain to diagnose email delivery and spam issues.

Now also includes an outreach-focused summary with:

- **Sender score (approx)** — a 0-100 score derived from authentication and reputation signals
- **Outreach verdict** — green / amber / red quick status
- **Top fixes** — up to 3 prioritized actions to improve inbox placement faster

**Live tool:** [urlcv.com/tools/email-deliverability-checker](https://urlcv.com/tools/email-deliverability-checker)

Part of **[URLCV](https://urlcv.com)** — the recruitment platform that helps agencies present candidates professionally.

---

## What it checks

- **SPF** — TXT record on the domain (authorised sending servers); also checks `all` mechanism strength (`+all` / `~all` / `-all`)
- **DMARC** — TXT record on `_dmarc.<domain>` (policy for failed auth); flags `p=none` and suggests upgrading to `p=quarantine` or `p=reject`
- **MX** — Mail exchange records (where incoming mail goes)
- **DKIM** — Optional: TXT record for a given selector at `{selector}._domainkey.<domain>`
- **PTR / Reverse DNS** — Checks each MX server IP for a PTR record; many spam filters reject mail from IPs with no rDNS
- **Blacklist (IP)** — Whether the domain's mail server IPs are listed on Spamhaus ZEN (DNSBL)
- **Domain blocklist (DBL)** — Whether the domain itself is listed on `dbl.spamhaus.org`
- **BIMI** — Checks for a `v=BIMI1` record at `default._bimi.<domain>`; a verified logo improves inbox placement and brand trust
- **TLS-RPT** — Checks for a `v=TLSRPTv1` record at `_smtp._tls.<domain>`; lets you receive TLS failure reports
- **Domain age** — Registration date via RDAP; notes if the domain is very new

Results include plain-language issues and recommendations (e.g. fix SPF policy, add DMARC, request delisting, warm up a new domain).

### Outreach score model (approximate)

The sender score is intentionally simple and practical:

- Starts from 100 and applies weighted deductions for risk signals
- Heavier penalties for critical issues (DBL/DNSBL listings, missing DMARC/SPF)
- Medium penalties for DKIM/rDNS gaps
- Small penalty for very new domains (warm-up risk)

It is an operational priority score, not a third-party reputation API score.

---

## Requirements

- PHP **8.2** or higher
- Laravel (for the tool UI and queue); the core checker only uses PHP's `dns_get_record()` and one HTTP request for RDAP

---

## Installation

```bash
composer require urlcv/email-deliverability-checker
```

Register the service provider (auto-discovered when using Laravel) and add the tool class to your `config/tools.php` if you use the URLCV tools hub.

---

## Usage (standalone)

```php
use URLCV\EmailDeliverabilityChecker\EmailDeliverabilityChecker;

$checker = new EmailDeliverabilityChecker();
$domain  = $checker->normalizeDomain('you@example.com'); // => 'example.com'
$result  = $checker->check($domain, 'default');          // optional DKIM selector

// $result contains: domain, spf (with 'policy'), dmarc (with 'policy'),
//                   mx, dkim, ptr, bimi, domain_bl, tls_rpt,
//                   blacklist, domain_age,
//                   sender_score_approx, outreach_verdict, top_fixes, warmup_note,
//                   issues, recommendations
```

---

## Free online tool

Use the tool in your browser (no install):

**[urlcv.com/tools/email-deliverability-checker](https://urlcv.com/tools/email-deliverability-checker)**

---

## License

MIT.
