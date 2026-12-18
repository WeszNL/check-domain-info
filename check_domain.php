<?php
/**
 * Domain Information Tool
 *
 * @author Wesley van Rossum
 * @copyright (c) 2024 Sernate Webservices
 * @license MIT License
 */

declare(strict_types=1);

error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');

header('Content-Type: text/html; charset=UTF-8');
header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');

$submitted = $_GET['domain'] ?? $_POST['domain'] ?? null;
$input = is_string($submitted) ? substr($submitted, 0, 2048) : '';
$highlight = $_GET['highlight'] ?? '';
$highlight = is_string($highlight) ? substr($highlight, 0, 100) : '';

function lookupBudgetMs(): int
{
    static $deadline = null;
    $now = hrtime(true);
    $deadline ??= $now + 12_000_000_000;
    return max(0, (int) (($deadline - $now) / 1_000_000));
}

function e(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function canonicalIp(string $value): ?string
{
    return filter_var($value, FILTER_VALIDATE_IP) === false ? null : inet_ntop(inet_pton($value));
}

function asciiName(string $name): string
{
    if (!function_exists('idn_to_ascii')) {
        return preg_match('/^[\x00-\x7f]+$/D', $name) ? strtolower($name) : '';
    }
    return strtolower(idn_to_ascii($name, IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46) ?: '');
}

function normalizeLookup(string $input): ?string
{
    $input = trim($input);
    if ($input === '' || strlen($input) > 2048 || preg_match('/[\x00-\x20\x7f\\\\]/', $input)) {
        return null;
    }
    if ($ip = canonicalIp($input)) {
        return $ip;
    }

    $parts = parse_url(preg_match('~^https?://~i', $input) ? $input : 'https://' . $input);
    if (!isset($parts['host']) || isset($parts['user']) || isset($parts['pass'])) {
        return null;
    }
    $host = $parts['host'];
    if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
        return canonicalIp(substr($host, 1, -1));
    }
    if ($ip = canonicalIp($host)) {
        return $ip;
    }

    $host = rtrim(asciiName($host), '.');
    $label = '[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?';
    $tld = '(?:[a-z]{2,63}|xn--[a-z0-9-]{1,58}[a-z0-9])';
    return strlen($host) <= 253 && preg_match("/^(?:$label\\.)+$tld$/D", $host) ? $host : null;
}

function isPublicIp(string $ip): bool
{
    $hasGlobalFilter = defined('FILTER_FLAG_GLOBAL_RANGE');
    $flags = $hasGlobalFilter
        ? FILTER_FLAG_GLOBAL_RANGE
        : FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE;
    if (!filter_var($ip, FILTER_VALIDATE_IP, $flags)) {
        return false;
    }
    $bytes = inet_pton($ip);
    if (strlen($bytes) === 4) {
        if (!$hasGlobalFilter) {
            // Conservatively exclude additional special-use ranges for passive lookups on older PHP.
            if (preg_match('/^(?:100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|192\.(?:0\.(?:0|2)|88\.99)\.|198\.(?:18|19|51\.100)\.|203\.0\.113\.)/', $ip)) {
                return false;
            }
        }
        return ord($bytes[0]) < 224;
    }
    // Only global unicast. Exclude 6to4 and IANA's special assignments in 2001::/23.
    return (ord($bytes[0]) & 0xe0) === 0x20
        && !str_starts_with($bytes, "\x20\x02")
        && !str_starts_with($bytes, "\x20\x01\x0d\xb8")
        && !(str_starts_with($bytes, "\x20\x01") && ord($bytes[2]) < 2)
        && !(str_starts_with($bytes, "\x3f\xff") && ord($bytes[2]) < 16);
}

function registeredDomain(string $domain): ?string
{
    $path = getenv('PUBLIC_SUFFIX_LIST') ?: '/usr/share/publicsuffix/public_suffix_list.dat';
    $lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if ($lines === false) {
        return null;
    }

    $labels = explode('.', $domain);
    $last = count($labels) - 1;
    $suffixes = [];
    for ($index = $last; $index >= 0; --$index) {
        $suffixes[implode('.', array_slice($labels, $index))] = count($labels) - $index;
    }
    $length = 1;
    foreach ($lines as $rule) {
        if (str_starts_with($rule, '// ===END ICANN DOMAINS===')) {
            break;
        }
        if (str_starts_with($rule, '//')) {
            continue;
        }
        $wildcard = str_starts_with($rule, '*.');
        $exception = str_starts_with($rule, '!');
        $suffix = asciiName($wildcard ? substr($rule, 2) : ltrim($rule, '!'));
        if (!isset($suffixes[$suffix])) {
            continue;
        }
        if ($exception) {
            $length = $suffixes[$suffix] - 1;
            break;
        }
        if (!$wildcard || $suffixes[$suffix] < count($labels)) {
            $length = max($length, $suffixes[$suffix] + (int) $wildcard);
        }
    }
    return count($labels) > $length ? implode('.', array_slice($labels, -($length + 1))) : null;
}

function dnsRecords(string $name, int $types): ?array
{
    static $cache = [];
    $name = strtolower(rtrim($name, '.'));
    if (!array_key_exists($types, $cache[$name] ?? [])) {
        $result = lookupBudgetMs() > 0 ? @dns_get_record($name . '.', $types) : false;
        $cache[$name][$types] = $result === false ? null : $result;
    }
    return $cache[$name][$types];
}

function addressRecords(string $name, ?array $records): array
{
    $addresses = [];
    $seen = [];
    for ($hop = 0; $hop < 8 && !isset($seen[$name]); ++$hop) {
        $seen[$name] = true;
        $alias = null;
        foreach ($records ?? [] as $record) {
            if (strtolower(rtrim($record['host'], '.')) !== $name) {
                continue;
            }
            $ip = canonicalIp($record['ip'] ?? $record['ipv6'] ?? '');
            if ($ip !== null) {
                $addresses[$ip] = (int) $record['ttl'];
            }
            if ($record['type'] === 'CNAME') {
                $alias = strtolower(rtrim($record['target'], '.'));
            }
        }
        if ($addresses !== [] || $alias === null || normalizeLookup($alias) !== $alias || canonicalIp($alias) !== null) {
            break;
        }
        $name = $alias;
        $records = dnsRecords($name, DNS_A | DNS_AAAA | DNS_CNAME);
    }
    return $addresses;
}

function reverseIpLabels(string $ip): string
{
    return str_contains($ip, ':')
        ? implode('.', array_reverse(str_split(bin2hex(inet_pton($ip)))))
        : implode('.', array_reverse(explode('.', $ip)));
}

function ptrRecords(string $ip): ?array
{
    $zone = str_contains($ip, ':') ? 'ip6.arpa' : 'in-addr.arpa';
    $records = dnsRecords(reverseIpLabels($ip) . '.' . $zone, DNS_PTR);
    return $records === null ? null : array_values(array_unique(array_column($records, 'target')));
}

function validBgpPrefix(string $prefix): bool
{
    if (!preg_match('~^([0-9a-f:.]+)/([0-9]{1,3})$~iD', $prefix, $parts)) {
        return false;
    }
    return canonicalIp($parts[1]) !== null && (int) $parts[2] <= (str_contains($parts[1], ':') ? 128 : 32);
}

function cymruRouting(string $ip): array
{
    if (!isPublicIp($ip)) {
        return [];
    }
    $zone = str_contains($ip, ':') ? 'origin6.asn.cymru.com' : 'origin.asn.cymru.com';
    $name = reverseIpLabels($ip) . '.' . $zone;
    $routes = [];
    foreach (dnsRecords($name, DNS_TXT) ?? [] as $record) {
        if ($record['type'] !== 'TXT' || strtolower(rtrim($record['host'], '.')) !== $name) {
            continue;
        }
        [$asns, $prefix] = array_pad(explode('|', txtValue($record), 3), 2, '');
        $prefix = trim($prefix);
        $asns = preg_split('/\s+/', trim($asns));
        if (!validBgpPrefix($prefix) || array_filter($asns, static fn (string $asn): bool => preg_match('/^[0-9]+$/D', $asn) === 1) !== $asns) {
            continue;
        }
        $routes[$prefix] = array_unique(array_merge($routes[$prefix] ?? [], $asns));
    }
    // Keep origin ASNs together with the most specific prefix they announce.
    uksort($routes, static fn (string $left, string $right): int =>
        (int) substr(strrchr($right, '/'), 1) <=> (int) substr(strrchr($left, '/'), 1)
    );
    $prefix = array_key_first($routes);
    return $prefix === null ? [] : ['prefix' => $prefix, 'asns' => $routes[$prefix]];
}

function fetchJson(array $urls, array $headers = [], array &$failures = []): array
{
    $failures = [];
    if (!$urls) {
        return [];
    }
    if (!function_exists('curl_multi_init')) {
        $failures = array_fill_keys(array_keys($urls), 'unavailable');
        error_log('Domain lookup: PHP cURL extension unavailable');
        return [];
    }
    $timeout = min(3500, lookupBudgetMs());
    if ($timeout === 0) {
        $failures = array_fill_keys(array_keys($urls), 'timeout');
        return [];
    }
    $multi = curl_multi_init();
    $requests = [];
    foreach ($urls as $key => $url) {
        $request = new stdClass();
        $request->body = '';
        $request->key = $key;
        $request->host = parse_url($url, PHP_URL_HOST);
        $request->handle = curl_init($url);
        curl_setopt_array($request->handle, [
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT_MS => min(1800, $timeout),
            CURLOPT_TIMEOUT_MS => $timeout,
            CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use ($request): int {
                if (strlen($request->body) + strlen($chunk) > 262144) {
                    return 0;
                }
                $request->body .= $chunk;
                return strlen($chunk);
            },
        ]);
        $requests[spl_object_id($request->handle)] = $request;
        $failures[$key] = 'unavailable';
        curl_multi_add_handle($multi, $request->handle);
    }

    $results = [];
    do {
        $status = curl_multi_exec($multi, $running);
        while ($message = curl_multi_info_read($multi)) {
            $handle = $message['handle'];
            $request = $requests[spl_object_id($handle)];
            $httpCode = curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
            if ($message['result'] === CURLE_OPERATION_TIMEDOUT) {
                $failures[$request->key] = 'timeout';
            }
            if ($message['result'] !== CURLE_OK || $httpCode !== 200) {
                error_log("Domain lookup: {$request->host}, curl={$message['result']}, HTTP=$httpCode");
                continue;
            }
            $json = json_decode($request->body, true);
            if (is_array($json)) {
                $results[$request->key] = $json;
                unset($failures[$request->key]);
            } else {
                error_log("Domain lookup: invalid JSON from {$request->host}");
            }
        }
        if ($running && $status === CURLM_OK && curl_multi_select($multi, 0.2) === -1) {
            usleep(1000);
        }
    } while ($running && $status === CURLM_OK);

    foreach ($requests as $request) {
        curl_multi_remove_handle($multi, $request->handle);
        unset($request->handle);
    }
    return $results;
}

function ipData(array $ips, bool $extended = false): array
{
    $urls = [];
    foreach (array_filter($ips, 'isPublicIp') as $ip) {
        $encoded = rawurlencode($ip);
        $urls["$ip|geo"] = 'https://ipwho.is/' . $encoded . '?fields=success,country,country_code,city,connection';
        if ($extended) {
            $urls["$ip|routing"] = 'https://stat.ripe.net/data/network-info/data.json?resource=' . $encoded;
            $urls["$ip|whois"] = 'https://stat.ripe.net/data/whois/data.json?resource=' . $encoded;
        }
    }

    $results = [];
    $failures = [];
    foreach (fetchJson($urls, [], $failures) as $key => $json) {
        [$ip, $type] = explode('|', $key, 2);
        if ($type === 'geo' && ($json['success'] ?? false) === true) {
            $results[$ip][$type] = $json;
        } elseif (($json['status'] ?? '') === 'ok' && is_array($json['data'] ?? null)) {
            $results[$ip][$type] = $json['data'];
        }
    }
    foreach ($failures as $key => $failure) {
        [$ip, $type] = explode('|', $key, 2);
        $results[$ip]['failures'][$type] = $failure;
    }
    return $results;
}

function ipLocation(array $geo): string
{
    $code = $geo['country_code'] ?? '';
    $flag = preg_match('/^[A-Z]{2}$/D', $code)
        ? html_entity_decode(sprintf('&#%d;&#%d;', 0x1f1e6 + ord($code[0]) - 65, 0x1f1e6 + ord($code[1]) - 65), ENT_QUOTES, 'UTF-8') . ' '
        : '';
    $country = $geo['country'] ?? $code;
    $city = $geo['city'] ?? '';
    $codeLabel = $code !== '' && $code !== $country ? " ($code)" : '';
    return $country !== '' ? $flag . $country . $codeLabel . ($city !== '' ? ' · ' . $city : '') : '';
}

function tlsCertificate(string $name, string $ip, bool $verify): array
{
    if (!defined('FILTER_FLAG_GLOBAL_RANGE') || !function_exists('openssl_x509_parse')) {
        return ['unsupported' => true];
    }
    // Use this same numeric destination for the verified and diagnostic handshakes.
    if (!isPublicIp($ip) || str_contains($name, '_')) {
        return [];
    }
    $endpoint = str_contains($ip, ':') ? "[$ip]" : $ip;
    $context = stream_context_create(['ssl' => [
        'capture_peer_cert' => true,
        'peer_name' => $name,
        'verify_peer' => $verify,
        'verify_peer_name' => $verify,
        'disable_compression' => true,
    ]]);
    $timeout = min(1500, lookupBudgetMs());
    if ($timeout === 0) {
        return ['timedOut' => true];
    }
    $connectDeadline = hrtime(true) + $timeout * 1_000_000;
    $socket = @stream_socket_client("tcp://$endpoint:443", $errno, $error, $timeout / 1000, STREAM_CLIENT_CONNECT, $context);
    if ($socket === false) {
        return ['timedOut' => hrtime(true) >= $connectDeadline
            || (defined('SOCKET_ETIMEDOUT') && $errno === SOCKET_ETIMEDOUT)];
    }

    // Bound the handshake independently of the TCP connect timeout.
    stream_set_blocking($socket, false);
    $deadline = hrtime(true) + min(1500, lookupBudgetMs()) * 1_000_000;
    do {
        if (hrtime(true) >= $deadline) {
            $encrypted = 0;
            break;
        }
        $encrypted = @stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
        if ($encrypted !== 0 || hrtime(true) >= $deadline) {
            break;
        }
        $read = [$socket];
        $write = $except = null;
        @stream_select($read, $write, $except, 0, 50000);
    } while (hrtime(true) < $deadline);

    $cert = stream_context_get_options($socket)['ssl']['peer_certificate'] ?? null;
    fclose($socket);
    if ($encrypted !== true || $cert === null) {
        return ['connected' => true, 'timedOut' => $encrypted === 0];
    }

    $data = openssl_x509_parse($cert);
    if ($data === false) {
        return ['connected' => true];
    }
    return [
        'connected' => true,
        'verified' => $verify,
        'issuer' => $data['issuer']['O'] ?? $data['issuer']['CN'] ?? [],
        'subject' => $data['subject']['CN'] ?? [],
        'san' => $data['extensions']['subjectAltName'] ?? '',
        'from' => $data['validFrom_time_t'] ?? null,
        'until' => $data['validTo_time_t'] ?? null,
        'fingerprint' => openssl_x509_fingerprint($cert, 'sha256'),
    ];
}

function txtValue(array $record): string
{
    return isset($record['entries']) ? implode('', $record['entries']) : ($record['txt'] ?? '');
}

function findTxt(string $name, ?array $records): ?array
{
    $seen = [];
    for ($hop = 0; $hop < 8 && !isset($seen[$name]); ++$hop) {
        if ($records === null) {
            return null;
        }
        $seen[$name] = true;
        $owned = array_filter($records, static fn (array $record): bool =>
            strtolower(rtrim($record['host'], '.')) === $name
        );
        $txt = array_filter($owned, static fn (array $record): bool => $record['type'] === 'TXT');
        if ($txt) {
            return $txt;
        }
        $alias = strtolower(rtrim(array_column($owned, 'target', 'type')['CNAME'] ?? '', '.'));
        if ($alias === '' || normalizeLookup($alias) !== $alias || canonicalIp($alias) !== null) {
            return [];
        }
        $name = $alias;
        $records = dnsRecords($name, DNS_TXT | DNS_CNAME);
    }
    return null;
}

function describeTxt(string $txt): array
{
    if (preg_match('/^v=spf1(?:\\s|$)/i', $txt)) {
        return ['SPF', array_slice(preg_split('/\\s+/', trim($txt)), 1)];
    }
    if (preg_match('/^v=(DMARC1|DKIM1|TLSRPTv1|STSv1|BIMI1)(?:\\s*;|\\s*$)/i', $txt, $match)) {
        $types = ['DMARC1' => 'DMARC', 'DKIM1' => 'DKIM', 'TLSRPTV1' => 'TLS-RPT', 'STSV1' => 'MTA-STS', 'BIMI1' => 'BIMI'];
        return [$types[strtoupper($match[1])], array_values(array_filter(array_map('trim', explode(';', $txt)), 'strlen'))];
    }
    if (preg_match('/^([a-z0-9_.-]*(?:verification|verify|validation|challenge)[a-z0-9_.-]*)=/i', $txt)) {
        return ['Verification', []];
    }
    return ['TXT', []];
}

function publicDnsComparison(string $name): array
{
    $resolvers = [
        'Cloudflare' => 'https://cloudflare-dns.com/dns-query',
        'Google' => 'https://dns.google/resolve',
    ];
    $types = ['A' => 1, 'AAAA' => 28, 'TXT' => 16];
    $urls = [];
    foreach ($types as $type => $code) {
        foreach ($resolvers as $resolver => $endpoint) {
            $urls["$type|$resolver"] = $endpoint . '?' . http_build_query(['name' => $name, 'type' => $code]);
        }
    }

    $failures = [];
    $responses = fetchJson($urls, ['Accept: application/dns-json'], $failures);
    $comparison = [];
    foreach ($types as $type => $code) {
        foreach ($resolvers as $resolver => $endpoint) {
            $response = $responses["$type|$resolver"] ?? [];
            $status = $response['Status'] ?? null;
            $values = [];
            if ($status === 0 && empty($response['TC'])) {
                foreach ($response['Answer'] ?? [] as $answer) {
                    if (($answer['type'] ?? null) !== $code || !is_string($answer['data'] ?? null)) {
                        continue;
                    }
                    $data = $answer['data'];
                    $value = $type === 'TXT'
                        ? ($resolver === 'Cloudflare' ? decodeQuotedDnsTxt($data) : $data)
                        : canonicalIp($data);
                    if ($value !== null) {
                        $values[] = $value;
                    }
                }
            } elseif (!empty($response['TC'])) {
                $status = null;
            }
            $values = array_values(array_unique($values));
            sort($values, SORT_STRING);
            $comparison[$type][$resolver] = [
                'status' => $status,
                'values' => $values,
                'timedOut' => ($failures["$type|$resolver"] ?? '') === 'timeout',
            ];
        }
    }
    return $comparison;
}

function decodeQuotedDnsTxt(string $data): string
{
    // Cloudflare wraps each character-string in quotes. Join chunks and decode DNS escapes.
    preg_match_all('~"((?:[^"\\\\]|\\\\.)*)"~s', $data, $chunks);
    if (!$chunks[1]) {
        return $data;
    }
    return preg_replace_callback('~\\\\([0-9]{3}|.)~s', static fn (array $match): string =>
        strlen($match[1]) === 3 ? chr((int) $match[1]) : $match[1],
        implode('', $chunks[1])
    );
}

function lookupUrl(string $target): string
{
    global $highlight;
    return '?' . http_build_query(['domain' => $target] + ($highlight === '' ? [] : ['highlight' => $highlight]));
}

function marked(string $value): string
{
    global $highlight;
    if ($highlight === '') {
        return e($value);
    }
    $parts = preg_split('/(' . preg_quote($highlight, '/') . ')/i', $value, -1, PREG_SPLIT_DELIM_CAPTURE);
    return implode('', array_map(
        static fn (int $index, string $part): string => $index % 2 ? '<mark>' . e($part) . '</mark>' : e($part),
        array_keys($parts),
        $parts
    ));
}

function showIp(string $ip): void
{
    if (!isPublicIp($ip)) {
        echo '<strong>' . marked($ip) . '</strong>';
        return;
    }
    echo '<a href="' . e(lookupUrl($ip)) . '">' . marked($ip) . '</a>';
}

function showTxt(string $name, ?array $records, string $heading): void
{
    echo '<h2>' . e($heading) . ' for ' . e($name) . ':</h2>';
    $records = findTxt($name, $records);
    if ($records === null) {
        echo '<p class="muted">TXT lookup failed.</p>';
        return;
    }
    if (!$records) {
        echo '<p class="muted">No TXT records found for this name.</p>';
        return;
    }
    echo '<ul>';
    foreach ($records as $record) {
        $txt = txtValue($record);
        [$type, $fields] = describeTxt($txt);
        echo '<li><strong>' . e($type) . ':</strong> ' . marked($txt);
        if (strtolower(rtrim($record['host'], '.')) !== $name) {
            echo ' <small class="muted">via ' . e($record['host']) . '</small>';
        }
        echo ' <small class="muted">TTL ' . e($record['ttl']) . ' s</small>';
        if ($fields) {
            echo '<details><summary>Parsed ' . e($type) . ' fields</summary><ul class="parts">';
            foreach ($fields as $field) {
                echo '<li>' . marked($field) . '</li>';
            }
            echo '</ul></details>';
        }
        echo '</li>';
    }
    echo '</ul>';
}

function showDomainAddresses(?array $records, array $addresses, array $metadata): void
{
    ?>
    <div class="addresses">
        <?php if (!$addresses): ?>
            <p class="muted">No A or AAAA addresses found.</p>
        <?php endif; ?>
        <?php foreach ($addresses as $ip => $ttl):
            $geo = $metadata[$ip]['geo'] ?? [];
            $asn = $geo['connection']['asn'] ?? null;
            $location = ipLocation($geo);
            ?>
            <div class="address">
                <span>Resolved <?= str_contains($ip, ':') ? 'IPv6' : 'IPv4' ?> Address:</span>
                <?php showIp($ip); ?>
                <small class="muted">TTL <?= e($ttl) ?> s</small>
                <?php if ($asn): ?><span>AS<?= e($asn) ?> <?= marked($geo['connection']['org'] ?? '') ?></span><?php endif; ?>
                <?php if ($location !== ''): ?><span><?= e($location) ?></span><?php endif; ?>
                <?php if (!isPublicIp($ip)): ?><span class="muted">Non-public address</span>
                <?php elseif (!$geo): ?><span class="muted"><?= ($metadata[$ip]['failures']['geo'] ?? '') === 'timeout'
                    ? 'ASN and location lookup timed out' : 'ASN and location unavailable' ?></span><?php endif; ?>
            </div>
        <?php endforeach; ?>
    </div>
    <?php if ($records === null): ?><p class="muted">The DNS resolver returned an error.</p><?php endif; ?>
    <?php
}

function showDomainRecords(string $name, ?array $records, ?string $root = null, ?array $rootRecords = null): void
{
    $owned = [];
    foreach ($records ?? [] as $record) {
        if (strtolower(rtrim($record['host'], '.')) === $name) {
            $owned[$record['type']][] = $record;
        }
    }

    echo '<h2>Mail Servers (MX) for ' . e($name) . ':</h2>';
    if (empty($owned['MX'])) {
        echo '<p class="muted">No MX records found for this name.</p>';
    } else {
        echo '<ul>';
        foreach ($owned['MX'] as $record) {
            echo '<li><strong>Mail Exchanger:</strong> ' . marked($record['target'] ?: '.')
                . ' (Priority: ' . e($record['pri']) . ') <small class="muted">TTL ' . e($record['ttl']) . ' s</small></li>';
        }
        echo '</ul>';
    }

    $nameServers = $owned['NS'] ?? [];
    $nsSource = $name;
    if (!$nameServers && $root !== null && $root !== $name) {
        $nameServers = array_filter($rootRecords ?? [], static fn (array $record): bool =>
            $record['type'] === 'NS' && strtolower(rtrim($record['host'], '.')) === $root
        );
        if ($nameServers) {
            $nsSource = $root;
        }
    }
    echo '<h2>Name Servers (NS) for ' . e($name)
        . ($nsSource !== $name ? ' (using registered domain ' . e($nsSource) . ')' : '') . ':</h2>';
    if (!$nameServers) {
        echo '<p class="muted">No NS records found for this name.</p>';
    } else {
        echo '<ul>';
        foreach ($nameServers as $record) {
            echo '<li><strong>Name Server:</strong> ' . marked($record['target'])
                . ' <small class="muted">TTL ' . e($record['ttl']) . ' s</small></li>';
        }
        echo '</ul>';
    }

    showTxt($name, $records, 'TXT Records (SPF and other TXT)');
    if (!str_contains($name, '_')) {
        $dmarc = '_dmarc.' . $name;
        if (strlen($dmarc) <= 253) {
            showTxt($dmarc, dnsRecords($dmarc, DNS_TXT | DNS_CNAME), 'DMARC Records');
        }
    }

    ?>
    <details>
        <summary>Additional DNS records (CNAME, CAA, SOA)</summary>
        <div class="detail-body">
        <?php
        $found = false;
        foreach (['CNAME', 'CAA', 'SOA'] as $type) {
            foreach ($owned[$type] ?? [] as $record) {
                $value = match ($type) {
                    'CNAME' => $record['target'],
                    'CAA' => $record['flags'] . ' ' . $record['tag'] . ' ' . $record['value'],
                    'SOA' => $record['mname'] . ' · ' . $record['rname'] . ' · serial ' . $record['serial']
                        . ' · refresh ' . $record['refresh'] . ' · retry ' . $record['retry']
                        . ' · expire ' . $record['expire'] . ' · minimum TTL ' . $record['minimum-ttl'],
                };
                $found = true;
                echo '<p><strong>' . e($type) . ':</strong> ' . marked($value)
                    . ' <small class="muted">TTL ' . e($record['ttl']) . ' s</small></p>';
            }
        }
        if (!$found) {
            echo '<p class="muted">No CNAME, CAA or SOA records found for this name.</p>';
        }
        ?>
        </div>
    </details>
    <?php
}

function tlsWarnings(array $tls): array
{
    $warnings = [];
    if (($tls['verified'] ?? null) === false) {
        $warnings[] = 'TLS certificate verification failed.';
    }

    $now = time();
    $until = $tls['until'] ?? null;
    $from = $tls['from'] ?? null;
    if ($until !== null && $until <= $now) {
        $warnings[] = 'TLS certificate has expired.';
    } elseif ($from !== null && $from > $now) {
        $warnings[] = 'TLS certificate is not yet valid.';
    } elseif ($until !== null && $until - $now <= 14 * 86400) {
        $warnings[] = 'TLS certificate expires within 14 days.';
    }
    return $warnings;
}

function showWarnings(array $warnings): void
{
    if (!$warnings) {
        return;
    }
    echo '<ul class="notices" aria-label="Warnings">';
    foreach ($warnings as $warning) {
        echo '<li>' . e($warning) . '</li>';
    }
    echo '</ul>';
}

function showTls(string $name, ?string $ip, array $tls): void
{
    $status = match ($tls['verified'] ?? null) {
        true => 'Verified',
        false => 'Verification failed',
        null => !empty($tls['timedOut']) ? 'Timeout' : ($ip === null ? 'No public IP' : 'Unavailable'),
    };
    ?>
    <h2>SSL Certificate Information for <?= e($name) ?>:</h2>
    <?php
    echo '<p><strong>Status:</strong> ' . e($status) . '</p>';
    if ($ip === null) {
        echo '<p class="muted">No public IP address for a TLS check.</p>';
    } else {
        echo '<p><strong>Endpoint:</strong> ' . e(str_contains($ip, ':') ? "[$ip]:443" : "$ip:443") . '</p>';
        if (!isset($tls['verified'])) {
            echo !empty($tls['unsupported'])
                ? '<p class="muted">TLS checks require PHP 8.2 or newer and OpenSSL.</p>'
                : (!empty($tls['timedOut'])
                ? '<p class="muted">The TLS connection timed out.</p>'
                : '<p class="muted">No TLS certificate retrieved.</p>');
        } else {
            echo $tls['verified']
                ? '<p class="good">Certificate verified for this hostname.</p>'
                : '<p class="warning">TLS verification failed. The presented certificate is shown below.</p>';
            $fields = [
                'Issuer' => implode(', ', (array) $tls['issuer']),
                'Common name' => implode(', ', (array) $tls['subject']),
                'Subject alternative names' => $tls['san'],
                'Valid from' => $tls['from'] === null ? '' : gmdate('Y-m-d H:i:s', $tls['from']) . ' UTC',
                'Valid until' => $tls['until'] === null ? '' : gmdate('Y-m-d H:i:s', $tls['until']) . ' UTC',
                'SHA-256' => $tls['fingerprint'],
            ];
            showFields($fields);
        }
    }
}

function showFields(array $fields): void
{
    echo '<ul>';
    foreach ($fields as $label => $value) {
        if ($value !== '' && $value !== null && $value !== false) {
            echo '<li><strong>' . e($label) . ':</strong> ' . marked((string) $value) . '</li>';
        }
    }
    echo '</ul>';
}

function showIpDetails(string $ip): void
{
    if (!isPublicIp($ip)) {
        echo '<p>This address is outside the public IP ranges supported by the tool.</p>';
        return;
    }

    $metadata = ipData([$ip], true)[$ip] ?? [];
    $geo = $metadata['geo'] ?? [];
    $routing = $metadata['routing'] ?? [];
    $routingSource = 'RIPEstat';
    if (empty($routing['prefix']) || empty($routing['asns'])) {
        $fallback = cymruRouting($ip);
        if ($fallback) {
            $routing = $fallback;
            $routingSource = 'Team Cymru';
        }
    }
    $asns = array_map(static fn ($asn): string => 'AS' . $asn, $routing['asns'] ?? []);
    $ptrs = ptrRecords($ip);
    $ptrChecks = [];
    $warnings = [];
    foreach (array_slice($ptrs ?? [], 0, 3) as $ptr) {
        $host = strtolower(rtrim($ptr, '.'));
        if (normalizeLookup($host) !== $host || canonicalIp($host) !== null) {
            continue;
        }
        $forward = dnsRecords($host, DNS_A | DNS_AAAA | DNS_CNAME);
        $matches = $forward === null ? null : isset(addressRecords($host, $forward)[$ip]);
        $ptrChecks[$ptr] = match ($matches) {
            null => 'Forward DNS lookup failed',
            true => 'A/AAAA resolves back to this IP',
            false => 'A/AAAA does not resolve back to this IP',
        };
        if ($matches === false) {
            $warnings[] = "PTR $ptr does not resolve back to this IP via A/AAAA.";
        }
    }
    showWarnings($warnings);
    showFields([
        'Type' => str_contains($ip, ':') ? 'IPv6' : 'IPv4',
        'Location (approximate)' => ipLocation($geo) ?: (($metadata['failures']['geo'] ?? '') === 'timeout'
            ? 'IPWhois timed out' : 'Unavailable via IPWhois'),
        'ASN according to IPWhois' => empty($geo['connection']['asn']) ? '' : 'AS' . $geo['connection']['asn'],
        'Organization' => $geo['connection']['org'] ?? '',
        'Provider' => $geo['connection']['isp'] ?? '',
        'BGP prefix' => $routing['prefix'] ?? (($metadata['failures']['routing'] ?? '') === 'timeout'
            ? 'RIPEstat timed out. No route available via Team Cymru.' : 'Unavailable'),
        'BGP origin ASN' => implode(', ', $asns),
        'BGP source' => isset($routing['prefix']) ? $routingSource : '',
    ]);
    $encodedIp = rawurlencode($ip);
    $links = [
        'IPinfo' => 'https://ipinfo.io/' . $encodedIp,
        'RIPEstat' => 'https://stat.ripe.net/resource/' . $encodedIp,
        'RDAP registration' => 'https://rdap.org/ip/' . $ip,
    ];
    $prefix = $routing['prefix'] ?? '';
    if (validBgpPrefix($prefix)) {
        $links['BGP prefix on Hurricane Electric'] = 'https://bgp.he.net/net/' . $prefix;
    }
    // With no routing result, the provider ASN remains useful as a manual lookup.
    foreach (($routing['asns'] ?? []) ?: [$geo['connection']['asn'] ?? ''] as $asn) {
        if (preg_match('/^[0-9]+$/D', (string) $asn)) {
            $links["AS$asn on bgp.tools"] = 'https://bgp.tools/as/' . $asn;
        }
    }
    ?>
    <details>
        <summary>External sources</summary>
        <div class="detail-body">
            <ul class="source-links">
                <?php foreach ($links as $label => $url): ?>
                    <li><a href="<?= e($url) ?>" rel="noreferrer"><?= e($label) ?></a></li>
                <?php endforeach; ?>
            </ul>
        </div>
    </details>
    <details open>
        <summary>Reverse DNS (PTR)</summary>
        <div class="detail-body">
            <?php if (!$ptrs): ?><p class="muted"><?= $ptrs === null ? 'PTR lookup failed.' : 'No PTR record found.' ?></p><?php endif; ?>
            <?php foreach ($ptrs ?? [] as $ptr):
                $host = strtolower(rtrim($ptr, '.'));
                $validHost = normalizeLookup($host) === $host && canonicalIp($host) === null;
                ?>
                <p>
                    <?php if ($validHost): ?><a href="<?= e(lookupUrl($host)) ?>"><?= marked($ptr) ?></a>
                    <?php else: ?><code><?= marked($ptr) ?></code><?php endif; ?>
                    <?php if (isset($ptrChecks[$ptr])): ?>
                        <small class="muted"><?= e($ptrChecks[$ptr]) ?></small>
                    <?php endif; ?>
                </p>
            <?php endforeach; ?>
        </div>
    </details>
    <details>
        <summary>WHOIS / network registration</summary>
        <div class="detail-body">
            <?php
            $found = false;
            $allowed = ['inetnum', 'inet6num', 'netrange', 'cidr', 'network', 'netname', 'descr', 'country',
                'organization', 'org-name', 'orgname', 'status', 'source', 'origin', 'originas', 'route', 'route6',
                'abuse-mailbox', 'orgabuseemail'];
            foreach ($metadata['whois']['records'] ?? [] as $group) {
                $fields = [];
                foreach ($group as $field) {
                    $key = strtolower($field['key'] ?? '');
                    if (in_array($key, $allowed, true)) {
                        $fields[$key][] = $field['value'];
                    }
                }
                if ($fields) {
                    $found = true;
                    echo '<div class="record">';
                    showFields(array_map(static fn (array $values): string => implode(' · ', array_unique($values)), $fields));
                    echo '</div>';
                }
            }
            if (!$found) {
                echo ($metadata['failures']['whois'] ?? '') === 'timeout'
                    ? '<p class="muted">RIPEstat network registration lookup timed out.</p>'
                    : '<p class="muted">No network registration available via RIPEstat.</p>';
            }
            ?>
        </div>
    </details>
    <?php
}

function showDnsComparison(string $name, bool $requested): void
{
    global $highlight;
    ?>
    <details<?= $requested ? ' open' : '' ?> id="dns-comparison">
        <summary>Compare DNS resolvers</summary>
        <div class="detail-body">
            <?php if (!$requested): ?>
                <p>Query A, AAAA and TXT records using Cloudflare and Google.</p>
                <form method="get" action="#dns-comparison">
                    <input type="hidden" name="domain" value="<?= e($name) ?>">
                    <?php if ($highlight !== ''): ?><input type="hidden" name="highlight" value="<?= e($highlight) ?>"><?php endif; ?>
                    <button type="submit" name="compare" value="1">Compare DNS</button>
                </form>
            <?php else: ?>
                <p class="muted">The comparison uses record values, ignoring order and TTL.</p>
                <?php foreach (publicDnsComparison($name) as $type => $answers):
                    [$cloudflare, $google] = array_values($answers);
                    $comparable = in_array($cloudflare['status'], [0, 3], true) && in_array($google['status'], [0, 3], true);
                    $verdict = !$comparable ? 'Incomplete' : ($cloudflare === $google ? 'Match' : 'Different');
                    ?>
                    <div class="record">
                        <h4><?= e($type) ?> <small class="<?= $verdict === 'Different' ? 'warning' : 'muted' ?>"><?= e($verdict) ?></small></h4>
                        <div class="resolver-grid">
                            <?php foreach ($answers as $resolver => $answer): ?>
                                <div>
                                    <strong><?= e($resolver) ?></strong>
                                    <?php if ($answer['values']): ?>
                                        <ul class="source-links">
                                            <?php foreach ($answer['values'] as $value): ?>
                                                <li><code><?= marked($value) ?></code></li>
                                            <?php endforeach; ?>
                                        </ul>
                                    <?php else: ?>
                                        <p class="muted"><?= e($answer['timedOut'] ? 'Timeout' : match ($answer['status']) {
                                            0 => 'No records',
                                            2 => 'SERVFAIL',
                                            3 => 'NXDOMAIN',
                                            5 => 'REFUSED',
                                            null => 'No usable response',
                                            default => 'DNS error (' . $answer['status'] . ')',
                                        }) ?></p>
                                    <?php endif; ?>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    </div>
                <?php endforeach; ?>
            <?php endif; ?>
        </div>
    </details>
    <?php
}

function showDomainResults(string $name, bool $compare): void
{
    $types = DNS_A | DNS_AAAA | DNS_CNAME | DNS_NS | DNS_MX | DNS_SOA | DNS_CAA | DNS_TXT;
    $records = dnsRecords($name, $types);
    $addresses = addressRecords($name, $records);
    $root = registeredDomain($name);
    $rootRecords = $root !== null && $root !== $name ? dnsRecords($root, $types) : null;
    $rootAddresses = $root !== null && $root !== $name ? addressRecords($root, $rootRecords) : [];
    $allIps = array_keys($addresses + $rootAddresses);
    $public = array_values(array_filter($allIps, 'isPublicIp'));
    $metadata = ipData(array_slice($public, 0, 8));

    $firstIp = array_values(array_filter(array_keys($addresses), 'isPublicIp'))[0] ?? null;
    $tls = [];
    $checkTls = !str_contains($name, '_');
    if ($checkTls && $firstIp !== null) {
        $tls = tlsCertificate($name, $firstIp, true);
        if (isset($tls['connected']) && !isset($tls['verified']) && empty($tls['timedOut'])) {
            $tls = tlsCertificate($name, $firstIp, false);
        }
    }

    $warnings = tlsWarnings($tls);
    $spfCount = 0;
    foreach (findTxt($name, $records) ?? [] as $record) {
        if (describeTxt(txtValue($record))[0] === 'SPF') {
            ++$spfCount;
        }
    }
    if ($spfCount > 1) {
        $warnings[] = "Multiple SPF records found for $name.";
    }
    showWarnings($warnings);
    showDomainAddresses($records, $addresses, $metadata);
    if ($firstIp !== null) {
        $ptrs = ptrRecords($firstIp);
        if ($ptrs) {
            echo '<p>Resolved Hostname: ' . marked(implode(', ', $ptrs)) . '</p>';
        } else {
            echo '<p class="muted">Resolved Hostname not available.</p>';
        }
    }
    if ($root === $name && strlen($name) <= 249) {
        $www = 'www.' . $name;
        $wwwIps = array_keys(addressRecords($www, dnsRecords($www, DNS_A | DNS_AAAA | DNS_CNAME)));
        echo '<p>Addresses for <a href="' . e(lookupUrl($www)) . '">' . e($www) . '</a>: ';
        if ($wwwIps) {
            foreach ($wwwIps as $index => $ip) {
                if ($index > 0) {
                    echo ', ';
                }
                showIp($ip);
            }
            echo '</p><p>' . (array_diff($wwwIps, array_keys($addresses)) || array_diff(array_keys($addresses), $wwwIps)
                ? 'The www and non-www address lists differ.' : 'Both www and non-www have the same addresses.') . '</p>';
        } else {
            echo 'No A or AAAA addresses found.</p>';
        }
    }
    if ($checkTls) {
        showTls($name, $firstIp, $tls);
    }
    showDomainRecords($name, $records, $root, $rootRecords);
    showDnsComparison($name, $compare);
    if ($root !== null && $root !== $name) {
        ?>
        <details>
            <summary>Registered domain <span><?= e($root) ?></span></summary>
            <div class="detail-body">
                <?php
                showDomainAddresses($rootRecords, $rootAddresses, $metadata);
                showDomainRecords($root, $rootRecords);
                ?>
                <p><a href="<?= e(lookupUrl($root)) ?>">Open full lookup for <?= e($root) ?></a></p>
            </div>
        </details>
        <?php
    }
    if (count($public) > 8) {
        echo '<p class="muted">ASN and location are looked up for up to eight addresses. Open an IP address for the full lookup.</p>';
    }
}
$name = null;
$results = '';
$lookupError = null;
$budgetReached = false;
if ($submitted !== null) {
    lookupBudgetMs();
    ob_start();
    try {
        $name = is_string($submitted) && strlen($submitted) <= 2048 ? normalizeLookup($input) : null;
        if ($name === null) {
            http_response_code(400);
        } elseif (canonicalIp($name) !== null) {
            showIpDetails($name);
        } else {
            showDomainResults($name, ($_GET['compare'] ?? null) === '1');
        }
        $results = ob_get_clean();
        $budgetReached = lookupBudgetMs() === 0;
    } catch (Throwable $exception) {
        ob_end_clean();
        http_response_code(500);
        $lookupError = bin2hex(random_bytes(6));
        error_log(sprintf('Domain lookup [%s]: %s (%s) at %s:%d', $lookupError, get_class($exception),
            json_encode(substr($exception->getMessage(), 0, 1000), JSON_INVALID_UTF8_SUBSTITUTE),
            $exception->getFile(), $exception->getLine()));
    }
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Domain Information Tool</title>
    <style>
        body { font-family: Arial, sans-serif; background: #fff; }
        input, button { font-family: inherit; }
        code { font-family: inherit; font-size: inherit; }
        h1 { color: #333; }
        form { margin-bottom: 20px; }
        label { display: block; font-weight: bold; margin-bottom: 5px; }
        input[type="text"] {
            width: 100%;
            max-width: 400px;
            padding: 10px;
            border: 1px solid #ccc;
            border-radius: 5px;
        }
        button[type="submit"] {
            background-color: #007BFF;
            color: #fff;
            border: none;
            padding: 12px 18px;
            border-radius: 5px;
            cursor: pointer;
        }
        hr { margin-top: 20px; }
        ul { list-style-type: none; padding: 0; }
        ul li { margin-bottom: 5px; }
        strong { color: #007BFF; }
        a { color: #007BFF; }
        :focus-visible { outline: 2px solid #007BFF; outline-offset: 3px; }
        .row { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
        .panel { overflow-wrap: anywhere; }
        .address { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 8px; margin-bottom: 8px; }
        .addresses { margin-bottom: 15px; }
        .muted, footer { color: #555; }
        details { margin: 12px 0; }
        summary { font-weight: bold; color: #007BFF; cursor: pointer; padding: 5px 0; }
        summary span { color: #555; font-weight: normal; }
        .detail-body { padding-left: 18px; }
        .record { margin: 10px 0; }
        .record + .record { border-top: 1px solid #ddd; padding-top: 10px; }
        .record p { margin: 5px 0; }
        .parts { list-style-type: disc; padding-left: 20px; }
        .source-links { padding-left: 20px; list-style-type: disc; }
        .resolver-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 15px; }
        .notices, .warning { color: red; font-weight: bold; }
        .good { color: #196246; }
        footer { margin-top: 20px; font-size: .85em; }
        @media (max-width: 540px) {
            .row { flex-direction: column; align-items: stretch; }
            input[type="text"] { box-sizing: border-box; max-width: none; }
            .resolver-grid { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>
<main>
    <h1>Domain Information Tool</h1>
    <form class="search" method="get">
        <label for="domain">Enter Domain Name or IP Address (example: domain.com):</label>
        <div class="row">
            <input id="domain" name="domain" type="text" value="<?= e($input) ?>" placeholder="example.com or 1.1.1.1"
                   maxlength="2048" required spellcheck="false" autocapitalize="none" autocomplete="off" inputmode="url">
            <?php if ($highlight !== ''): ?><input type="hidden" name="highlight" value="<?= e($highlight) ?>"><?php endif; ?>
            <button type="submit">Lookup</button>
        </div>
    </form>
    <hr>
    <?php if ($submitted !== null): ?>
        <section class="panel" aria-label="Search results">
            <?php if ($lookupError !== null): ?>
                <p class="warning" role="alert">Lookup failed. Reference <?= e($lookupError) ?>.</p>
            <?php elseif ($name === null): ?>
                <p class="warning" role="alert">Enter a valid domain, HTTP(S) URL, IPv4 or IPv6 address.</p>
            <?php else: ?>
                <h2>Results for: <?= e($name) ?></h2>
                <?php if ($budgetReached): ?>
                    <p class="warning" role="status">The time limit was reached. Some results may be missing.</p>
                <?php endif; ?>
                <?= $results ?>
            <?php endif; ?>
        </section>
        <?php if ($name !== null && $lookupError === null): ?>
            <footer>
                IP location and provider via <a href="https://ipwhois.io/">IPWhois</a>.
                BGP and network registration via <a href="https://stat.ripe.net/">RIPEstat</a>.
            </footer>
        <?php endif; ?>
    <?php endif; ?>
</main>
</body>
</html>
