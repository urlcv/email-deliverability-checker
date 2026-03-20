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

        $result = $checker->check($domain, $selector !== '' ? $selector : null);

        return array_merge($result, $this->addOutreachSignals($result));
    }

    public function mode(): string
    {
        return 'sync';
    }

    public function isAsync(): bool
    {
        return false;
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

    /**
     * Add outreach-focused outputs on top of the DNS/reputation checks.
     *
     * The core checker already returns SPF/DMARC/DKIM/MX/PTR and blocklist results.
     * This method converts those into:
     * - an approximate sender score (0-100)
     * - a simple verdict (green/amber/red)
     * - top fixes to do first for outbound outreach
     */
    private function addOutreachSignals(array $result): array
    {
        $domain = (string) ($result['domain'] ?? '');

        $spf = $result['spf'] ?? [];
        $dmarc = $result['dmarc'] ?? [];
        $dkim = $result['dkim'] ?? [];
        $ptr = $result['ptr'] ?? [];
        $mx = $result['mx'] ?? [];
        $blacklist = $result['blacklist'] ?? [];
        $domainBl = $result['domain_bl'] ?? [];
        $domainAge = $result['domain_age'] ?? [];

        $risk = 0;

        // DMARC
        if (!($dmarc['present'] ?? false)) {
            $risk += 35;
        } else {
            $policy = $dmarc['policy'] ?? null;
            if ($policy === 'none') {
                $risk += 20;
            }
        }

        // SPF
        if (!($spf['present'] ?? false)) {
            $risk += 25;
        } else {
            $policy = $spf['policy'] ?? null;
            if ($policy === 'pass') {
                $risk += 20;
            } elseif (in_array($policy, ['softfail', 'neutral', null], true)) {
                $risk += 10;
            }
        }

        // DKIM
        if (($dkim['checked'] ?? false) && !($dkim['found'] ?? false)) {
            $risk += 15;
        }

        // MX presence (basic sanity)
        $hasMx = !empty($mx['hosts']) && is_array($mx['hosts']);
        if (!$hasMx) {
            $risk += 10;
        }

        // Reverse DNS / PTR for sending IPs
        $ptrResults = $ptr['results'] ?? [];
        $missingPtr = 0;
        foreach ($ptrResults as $entry) {
            if (!empty($entry['has_ptr'])) {
                continue;
            }
            $missingPtr++;
        }
        if ($missingPtr > 0) {
            $risk += 12;
        }

        // Spamhaus IP blacklist
        if (!empty($blacklist['listed'])) {
            $risk += 30;
        }

        // Spamhaus domain blocklist
        if (!empty($domainBl['listed'])) {
            $risk += 35;
        }

        // Domain age (warm-up suggestion)
        $warmMonths = $domainAge['months_old'] ?? null;
        $warmKnown = $domainAge['known'] ?? false;
        if ($warmKnown && is_int($warmMonths) && $warmMonths > 0 && $warmMonths < 6) {
            $risk += 10;
        }

        $senderScore = (int) max(0, min(100, round(100 - $risk)));
        $outreachVerdict = $senderScore >= 80 ? 'green' : ($senderScore >= 55 ? 'amber' : 'red');

        $topFixes = $this->buildTopFixes($result, $domain);

        $warmupNote = null;
        if ($warmKnown && is_int($warmMonths) && $warmMonths > 0 && $warmMonths < 6) {
            $warmupNote = sprintf('Domain appears new (about %d months). Consider warming up gradually before scaling outreach.', $warmMonths);
        }

        return [
            'sender_score_approx' => $senderScore,
            'outreach_verdict' => $outreachVerdict,
            'top_fixes' => $topFixes,
            'warmup_note' => $warmupNote,
        ];
    }

    /**
     * Pick up to 3 fixes that matter most for outbound outreach.
     *
     * @return string[]
     */
    private function buildTopFixes(array $result, string $domain): array
    {
        $fixes = [];

        $spf = $result['spf'] ?? [];
        $dmarc = $result['dmarc'] ?? [];
        $dkim = $result['dkim'] ?? [];
        $ptr = $result['ptr'] ?? [];
        $mx = $result['mx'] ?? [];
        $blacklist = $result['blacklist'] ?? [];
        $domainBl = $result['domain_bl'] ?? [];
        $domainAge = $result['domain_age'] ?? [];

        $ptrResults = $ptr['results'] ?? [];
        $missingPtr = 0;
        foreach ($ptrResults as $entry) {
            if (!empty($entry['has_ptr'])) {
                continue;
            }
            $missingPtr++;
        }

        if (!empty($domainBl['listed'])) {
            $fixes[] = 'Your domain is blocklisted (Spamhaus DBL). Request delisting and investigate the cause.';
        }

        if (!empty($blacklist['listed'])) {
            $fixes[] = 'Sending IP(s) are listed on Spamhaus ZEN (DNSBL). Request delisting or fix the underlying cause.';
        }

        if (!($dmarc['present'] ?? false)) {
            $fixes[] = 'Add a DMARC record at _dmarc.' . $domain . ' (recommend p=quarantine or p=reject).';
        } else {
            $policy = $dmarc['policy'] ?? null;
            if ($policy === 'none') {
                $fixes[] = 'Upgrade DMARC from p=none to p=quarantine or p=reject for stronger protection.';
            }
        }

        if (!($spf['present'] ?? false)) {
            $fixes[] = 'Add an SPF (TXT) record for this domain so receivers know which servers are allowed to send.';
        } else {
            $policy = $spf['policy'] ?? null;
            if ($policy === 'pass') {
                $fixes[] = 'Fix SPF: remove +all and use -all (hard fail) to stop unauthorised sending.';
            } elseif (in_array($policy, ['softfail', 'neutral', null], true)) {
                $fixes[] = 'Strengthen SPF by moving toward an explicit fail policy (e.g. -all).';
            }
        }

        if (($dkim['checked'] ?? false) && !($dkim['found'] ?? false)) {
            $sel = (string) ($dkim['selector'] ?? '');
            $suffix = $sel !== '' ? ' (selector: ' . $sel . ')' : '';
            $fixes[] = 'Publish a DKIM record so recipients can verify message signatures.' . $suffix;
        }

        if ($missingPtr > 0) {
            $fixes[] = 'Ensure reverse DNS (PTR) exists for your sending IPs (MX IPs). Many spam filters use rDNS.';
        }

        $warmKnown = $domainAge['known'] ?? false;
        $warmMonths = $domainAge['months_old'] ?? null;
        if ($warmKnown && is_int($warmMonths) && $warmMonths > 0 && $warmMonths < 6) {
            $fixes[] = 'Warm up a new domain gradually before increasing outreach volume.';
        }

        if (empty($mx['hosts'])) {
            $fixes[] = 'Check DNS: ensure the domain has valid MX records.';
        }

        // De-dupe while keeping order, then cut to 3.
        $unique = [];
        foreach ($fixes as $f) {
            if (!in_array($f, $unique, true)) {
                $unique[] = $f;
            }
        }

        return array_slice($unique, 0, 3);
    }
}
