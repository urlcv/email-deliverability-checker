<?php

declare(strict_types=1);

namespace URLCV\EmailDeliverabilityChecker\Laravel;

use App\Tools\Contracts\ToolInterface;
use URLCV\EmailDeliverabilityChecker\EmailDeliverabilityChecker;

class EmailDeliverabilityCheckerTool implements ToolInterface
{
    public function slug(): string
    {
        return 'email-deliverability-checker';
    }

    public function name(): string
    {
        return 'Email Deliverability Checker';
    }

    public function summary(): string
    {
        return "Diagnose why emails aren't arriving or get flagged as spam: check SPF, DMARC, MX, DKIM, blacklists and domain age.";
    }

    public function descriptionMd(): ?string
    {
        return <<<'MD'
## Email Deliverability Checker

Enter a domain or email address to run checks that commonly affect delivery and spam placement:

- **SPF** — Is your domain authorised to send mail from the right servers? We also check the `all` mechanism strength (`+all`, `~all`, `-all`).
- **DMARC** — Do you have a policy telling receivers what to do with failed authentication? We flag `p=none` (monitor only) and suggest upgrading to `p=quarantine` or `p=reject`.
- **MX** — Where does incoming mail for this domain go?
- **DKIM** — Optional: check that a DKIM selector is published (improves deliverability).
- **PTR / Reverse DNS** — Do your mail server IPs have reverse DNS? Many spam filters reject mail from IPs with no PTR record.
- **Blacklist (IP)** — Are the domain's mail server IPs listed on Spamhaus ZEN? Listings can cause spam filtering.
- **Domain blocklist (DBL)** — Is the domain itself listed on dbl.spamhaus.org?
- **BIMI** — Do you have a Brand Indicators for Message Identification record? Helps show your logo in Gmail and Yahoo.
- **TLS-RPT** — Do you publish a TLS reporting record so you get notified of TLS connection failures?
- **Domain age** — New domains are often treated more cautiously; we show age and suggest warm-up if needed.

### Use cases

- You've changed email address or domain and people aren't getting your emails.
- Emails are going to spam; you want to see if DNS or blacklist is the cause.
- Quick audit before scaling up email volume.
MD;
    }

    public function categories(): array
    {
        return ['productivity'];
    }

    public function tags(): array
    {
        return ['email', 'deliverability', 'spf', 'dmarc', 'dkim', 'dns', 'spam'];
    }

    public function inputSchema(): array
    {
        return [
            'domain_or_email' => [
                'type'        => 'string',
                'label'       => 'Domain or email address',
                'placeholder' => 'example.com or you@example.com',
                'required'    => true,
                'max_length'  => 253,
                'help'        => "We'll check DNS and reputation for this domain.",
            ],
            'dkim_selector' => [
                'type'        => 'string',
                'label'       => 'DKIM selector (optional)',
                'placeholder' => 'e.g. default, google, selector1',
                'required'    => false,
                'max_length'  => 63,
                'help'        => 'If you use DKIM, enter the selector to verify the record exists.',
            ],
        ];
    }

    public function run(array $input): array
    {
        $checker = new EmailDeliverabilityChecker();
        $domain  = $checker->normalizeDomain($input['domain_or_email'] ?? '');
        $selector = trim((string) ($input['dkim_selector'] ?? ''));

        return $checker->check($domain, $selector !== '' ? $selector : null);
    }

    public function mode(): string
    {
        return 'backend';
    }

    public function isAsync(): bool
    {
        return true;
    }

    public function isPublic(): bool
    {
        return true;
    }

    public function frontendView(): ?string
    {
        return null;
    }

    public function rateLimitPerMinute(): int
    {
        return 10;
    }

    public function cacheTtlSeconds(): int
    {
        return 0;
    }

    public function sortWeight(): int
    {
        return 85;
    }
}
