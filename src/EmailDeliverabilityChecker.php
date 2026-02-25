<?php

declare(strict_types=1);

namespace URLCV\EmailDeliverabilityChecker;

final class EmailDeliverabilityChecker
{
    private const DNSBL_ZEN = 'zen.spamhaus.org';
    private const RDAP_TIMEOUT = 5;
    private const NEW_DOMAIN_MONTHS = 6;

    /** Common DKIM selectors to try when user does not provide one */
    private const COMMON_DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'mail', 's1', 'dkim'];

    /**
     * Normalize input to a domain: strip optional email local part and clean.
     */
    public function normalizeDomain(string $input): string
    {
        $s = trim($input);
        if ($s === '') {
            return '';
        }
        if (str_contains($s, '@')) {
            $parts = explode('@', $s, 2);
            $s = trim($parts[1] ?? '');
        }
        return strtolower($s);
    }

    /**
     * Run all checks and return a structured result.
     *
     * @return array<string, mixed>
     */
    public function check(string $domain, ?string $dkimSelector = null): array
    {
        if ($domain === '') {
            return [
                'domain'          => '',
                'error'           => 'Please enter a domain or email address.',
                'issues'          => [],
                'recommendations'  => [],
            ];
        }

        $spf     = $this->checkSpf($domain);
        $dmarc   = $this->checkDmarc($domain);
        $mx      = $this->checkMx($domain);
        $dkim    = $dkimSelector !== null && $dkimSelector !== ''
            ? $this->checkDkim($domain, $dkimSelector)
            : $this->checkDkimCommonSelectors($domain);
        $blacklist = $this->checkBlacklist($mx);
        $domainAge = $this->checkDomainAge($domain);

        $issues = [];
        $recommendations = [];

        if (!$spf['present']) {
            $issues[] = 'SPF record is missing.';
            $recommendations[] = 'Add an SPF (TXT) record so receivers know which servers can send mail for your domain.';
        } elseif (!empty($spf['invalid'])) {
            $issues[] = 'SPF record may be invalid: ' . $spf['invalid'];
        }

        if (!$dmarc['present']) {
            $issues[] = 'DMARC record is missing.';
            $recommendations[] = 'Add a DMARC record at _dmarc.' . $domain . ' to reduce spam placement and protect against spoofing.';
        }

        if (empty($mx['hosts'])) {
            $issues[] = 'No MX records found; mail to this domain may not be deliverable.';
        }

        if ($dkim['checked'] && empty($dkim['found'])) {
            $sel = $dkimSelector ?? ($dkim['selectors_checked'] ?? 'selector');
            $issues[] = 'DKIM record not found' . (isset($dkim['selectors_checked']) ? ' for common selectors.' : ' for selector "' . $sel . '".');
            $recommendations[] = 'Publish a DKIM TXT record (or enter your provider’s selector in the form to check it).';
        }

        foreach ($blacklist['listed'] as $entry) {
            $issues[] = $entry['ip'] . ' (mail server) is listed on ' . $entry['list'] . '.';
            $recommendations[] = 'Request delisting from ' . $entry['list'] . ' or fix the cause of the listing (e.g. compromised server, open relay).';
        }

        if ($domainAge['known'] && $domainAge['months_old'] !== null && $domainAge['months_old'] < self::NEW_DOMAIN_MONTHS) {
            $recommendations[] = 'Domain is relatively new (' . $domainAge['months_old'] . ' months). Many filters treat new domains with caution; consider warming up gradually.';
        }

        $recommendations[] = 'If you use Gmail or Outlook, check Google Postmaster Tools or Microsoft SNDS for reputation.';
        $recommendations[] = 'Avoid purchased lists and sudden volume spikes to protect deliverability.';

        return [
            'domain'         => $domain,
            'spf'            => $spf,
            'dmarc'          => $dmarc,
            'mx'             => $mx,
            'dkim'           => $dkim,
            'blacklist'      => $blacklist,
            'domain_age'     => $domainAge,
            'issues'         => $issues,
            'recommendations' => array_unique($recommendations),
        ];
    }

    /**
     * @return array{present: bool, record: string|null, invalid: string|null}
     */
    private function checkSpf(string $domain): array
    {
        $txt = $this->getTxtRecords($domain);
        foreach ($txt as $r) {
            $v = $r['txt'] ?? '';
            if (str_starts_with($v, 'v=spf1')) {
                return [
                    'present' => true,
                    'record'  => $v,
                    'invalid' => null,
                ];
            }
        }
        return [
            'present' => false,
            'record'  => null,
            'invalid' => null,
        ];
    }

    /**
     * @return array{present: bool, record: string|null}
     */
    private function checkDmarc(string $domain): array
    {
        $host = '_dmarc.' . $domain;
        $txt  = $this->getTxtRecords($host);
        foreach ($txt as $r) {
            $v = $r['txt'] ?? '';
            if (str_starts_with($v, 'v=DMARC1')) {
                return [
                    'present' => true,
                    'record'  => $v,
                ];
            }
        }
        return [
            'present' => false,
            'record'  => null,
        ];
    }

    /**
     * @return array{hosts: list<array{host: string, priority: int}>, error: string|null}
     */
    private function checkMx(string $domain): array
    {
        $records = @dns_get_record($domain, DNS_MX);
        if (!is_array($records) || $records === []) {
            return ['hosts' => [], 'error' => 'Could not retrieve MX records.'];
        }
        $hosts = [];
        foreach ($records as $r) {
            if (isset($r['target'], $r['pri'])) {
                $hosts[] = [
                    'host'     => rtrim($r['target'], '.'),
                    'priority' => (int) $r['pri'],
                ];
            }
        }
        usort($hosts, static fn ($a, $b) => $a['priority'] <=> $b['priority']);
        return ['hosts' => $hosts, 'error' => null];
    }

    /**
     * Check a single DKIM selector.
     *
     * @return array{checked: bool, found: bool, record: string|null, selector?: string}
     */
    private function checkDkim(string $domain, string $selector): array
    {
        $host = $selector . '._domainkey.' . $domain;
        $txt  = $this->getTxtRecords($host);
        foreach ($txt as $r) {
            $v = $r['txt'] ?? '';
            if (str_contains($v, 'v=DKIM1') || str_contains($v, 'p=')) {
                return [
                    'checked'  => true,
                    'found'    => true,
                    'record'   => $v,
                    'selector' => $selector,
                ];
            }
        }
        return [
            'checked'  => true,
            'found'    => false,
            'record'   => null,
            'selector' => $selector,
        ];
    }

    /**
     * When no selector is provided, try common selectors and report the first found or none.
     *
     * @return array{checked: bool, found: bool, record: string|null, selector?: string, selectors_checked?: list<string>}
     */
    private function checkDkimCommonSelectors(string $domain): array
    {
        foreach (self::COMMON_DKIM_SELECTORS as $selector) {
            $result = $this->checkDkim($domain, $selector);
            if ($result['found']) {
                return $result;
            }
        }
        return [
            'checked'          => true,
            'found'            => false,
            'record'           => null,
            'selectors_checked' => self::COMMON_DKIM_SELECTORS,
        ];
    }

    /**
     * @param array{hosts: list<array{host: string}>} $mx
     * @return array{listed: list<array{ip: string, list: string}>, checked: list<string>, error: string|null}
     */
    private function checkBlacklist(array $mx): array
    {
        $ips = [];
        foreach ($mx['hosts'] ?? [] as $h) {
            $host = $h['host'] ?? '';
            if ($host === '') {
                continue;
            }
            $aRecords = @dns_get_record($host, DNS_A);
            if (is_array($aRecords)) {
                foreach ($aRecords as $r) {
                    if (isset($r['ip'])) {
                        $ips[] = $r['ip'];
                    }
                }
            }
        }
        $ips = array_unique($ips);
        $listed = [];
        foreach ($ips as $ip) {
            if ($this->isIpListedOnDnsbl($ip, self::DNSBL_ZEN)) {
                $listed[] = ['ip' => $ip, 'list' => self::DNSBL_ZEN];
            }
        }
        return [
            'listed'  => $listed,
            'checked' => $ips,
            'error'   => $mx['error'] ?? null,
        ];
    }

    private function isIpListedOnDnsbl(string $ip, string $dnsbl): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return false;
        }
        $reversed = implode('.', array_reverse(explode('.', $ip)));
        $query    = $reversed . '.' . $dnsbl;
        $records  = @dns_get_record($query, DNS_A);
        if (!is_array($records)) {
            return false;
        }
        foreach ($records as $r) {
            if (isset($r['ip']) && str_starts_with($r['ip'], '127.0.')) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return array{known: bool, created_at: string|null, months_old: int|null, error: string|null}
     */
    private function checkDomainAge(string $domain): array
    {
        $domain = strtolower($domain);
        $result = $this->fetchDomainAgeFromRdap($domain, 'https://rdap.org/domain/' . $domain);
        if ($result !== null) {
            return $result;
        }
        $result = $this->fetchDomainAgeFromBootstrap($domain);
        if ($result !== null) {
            return $result;
        }
        return [
            'known'      => false,
            'created_at' => null,
            'months_old' => null,
            'error'      => 'Domain age could not be retrieved (optional for deliverability).',
        ];
    }

    /**
     * Try to get domain age from a single RDAP URL. Returns null on failure.
     *
     * @return array{known: bool, created_at: string|null, months_old: int|null, error: string|null}|null
     */
    private function fetchDomainAgeFromRdap(string $domain, string $url): ?array
    {
        $ctx = stream_context_create([
            'http' => [
                'timeout' => self::RDAP_TIMEOUT,
                'header'  => "Accept: application/rdap+json\r\n",
            ],
        ]);
        $raw = @file_get_contents($url, false, $ctx);
        if ($raw === false) {
            return null;
        }
        $data = json_decode($raw, true);
        if (!is_array($data) || !isset($data['events'])) {
            return null;
        }
        $createdAt = null;
        foreach ($data['events'] as $event) {
            if (isset($event['eventAction']) && (string) $event['eventAction'] === 'registration' && isset($event['eventDate'])) {
                $createdAt = $event['eventDate'];
                break;
            }
        }
        if ($createdAt === null) {
            return null;
        }
        try {
            $dt = new \DateTimeImmutable($createdAt);
            $now = new \DateTimeImmutable('now');
            $interval = $now->diff($dt);
            $months = $interval->y * 12 + $interval->m;
            return [
                'known'      => true,
                'created_at' => $createdAt,
                'months_old' => $months,
                'error'      => null,
            ];
        } catch (\Throwable) {
            return ['known' => true, 'created_at' => $createdAt, 'months_old' => null, 'error' => null];
        }
    }

    /**
     * Use IANA RDAP bootstrap to find the TLD's RDAP server and query it.
     *
     * @return array{known: bool, created_at: string|null, months_old: int|null, error: string|null}|null
     */
    private function fetchDomainAgeFromBootstrap(string $domain): ?array
    {
        $labels = array_reverse(explode('.', $domain));
        $tld = $labels[0] ?? '';
        if ($tld === '') {
            return null;
        }
        $ctx = stream_context_create([
            'http' => [
                'timeout' => self::RDAP_TIMEOUT,
                'header'  => "Accept: application/json\r\n",
            ],
        ]);
        $bootstrapRaw = @file_get_contents('https://data.iana.org/rdap/dns.json', false, $ctx);
        if ($bootstrapRaw === false) {
            return null;
        }
        $bootstrap = json_decode($bootstrapRaw, true);
        if (!is_array($bootstrap) || !isset($bootstrap['services'])) {
            return null;
        }
        $baseUrl = null;
        foreach ($bootstrap['services'] as $group) {
            $entries = $group[0] ?? [];
            $urls = $group[1] ?? [];
            foreach ($entries as $entry) {
                $entry = ltrim((string) $entry, '.');
                if (strtolower($entry) === $tld && isset($urls[0])) {
                    $baseUrl = rtrim((string) $urls[0], '/');
                    break 2;
                }
            }
        }
        if ($baseUrl === null) {
            return null;
        }
        $rdapUrl = $baseUrl . '/domain/' . $domain;
        return $this->fetchDomainAgeFromRdap($domain, $rdapUrl);
    }

    /**
     * @return list<array{txt: string}>
     */
    private function getTxtRecords(string $host): array
    {
        $records = @dns_get_record($host, DNS_TXT);
        if (!is_array($records)) {
            return [];
        }
        $out = [];
        foreach ($records as $r) {
            if (isset($r['txt'])) {
                $out[] = ['txt' => $r['txt']];
            }
        }
        return $out;
    }
}
