<?php

declare(strict_types=1);

namespace URLCV\EmailDeliverabilityChecker;

final class EmailDeliverabilityChecker
{
    private const DNSBL_ZEN = 'zen.spamhaus.org';
    private const RDAP_TIMEOUT = 5;
    private const NEW_DOMAIN_MONTHS = 6;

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
        $dkim    = $dkimSelector !== null ? $this->checkDkim($domain, $dkimSelector) : ['checked' => false, 'reason' => 'No selector provided'];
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
            $issues[] = 'DKIM record not found for selector "' . $dkimSelector . '".';
            $recommendations[] = 'Publish a DKIM TXT record for your selector, or fix the selector name.';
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
     * @return array{checked: bool, found: bool, record: string|null, reason?: string}
     */
    private function checkDkim(string $domain, string $selector): array
    {
        $host = $selector . '._domainkey.' . $domain;
        $txt  = $this->getTxtRecords($host);
        foreach ($txt as $r) {
            $v = $r['txt'] ?? '';
            if (str_contains($v, 'v=DKIM1') || str_contains($v, 'p=')) {
                return [
                    'checked' => true,
                    'found'   => true,
                    'record'  => $v,
                ];
            }
        }
        return [
            'checked' => true,
            'found'   => false,
            'record'  => null,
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
        $url = 'https://rdap.org/domain/' . strtolower($domain);
        $ctx = stream_context_create([
            'http' => [
                'timeout' => self::RDAP_TIMEOUT,
                'header'  => "Accept: application/rdap+json\r\n",
            ],
        ]);
        $raw = @file_get_contents($url, false, $ctx);
        if ($raw === false) {
            return ['known' => false, 'created_at' => null, 'months_old' => null, 'error' => 'Could not retrieve domain registration data.'];
        }
        $data = json_decode($raw, true);
        if (!is_array($data) || !isset($data['events'])) {
            return ['known' => false, 'created_at' => null, 'months_old' => null, 'error' => null];
        }
        $createdAt = null;
        foreach ($data['events'] as $event) {
            if (isset($event['eventAction']) && (string) $event['eventAction'] === 'registration' && isset($event['eventDate'])) {
                $createdAt = $event['eventDate'];
                break;
            }
        }
        if ($createdAt === null) {
            return ['known' => false, 'created_at' => null, 'months_old' => null, 'error' => null];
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
