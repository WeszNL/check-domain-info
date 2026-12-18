# Domain Information Tool

A PHP tool for looking up domains, subdomains and public IPv4 and IPv6 addresses. The entire application is contained in `check_domain.php`.

- **Domain or URL** — A and AAAA records with TTL, ASN, organization and country flag, plus PTR for the first public address, TLS certificate information, MX, NS, TXT, SPF and DMARC are displayed directly. Expand additional DNS records for CNAME, SOA and CAA.
- **Subdomain** — the same DNS and TXT information for the entered name, with an expandable section for the registered domain according to the ICANN section of the Public Suffix List, for example `example.co.uk`.
- **IP address** — reverse DNS (PTR), forward DNS verification for up to three PTR names, ASN, provider, approximate location, BGP prefix, origin ASN(s) and selected WHOIS network registration details. IP addresses and valid PTR names are clickable.
- **External sources** — direct links to IPinfo, RIPEstat and RDAP from public IP results. When a prefix or ASN is available, links to Hurricane Electric BGP Toolkit or bgp.tools are also shown.
- **TXT** — DNS character strings are joined per record. Raw values are displayed directly, with expandable parsed fields for structured records. Look up a known DKIM selector, such as `selector._domainkey.example.com`, to view its TXT records.
- **Compare DNS** — expand **Compare DNS resolvers** to compare A, AAAA and TXT records from Cloudflare and Google. The comparison ignores TTL and record order. Unavailable resolvers are reported separately.
- **Warnings** — expired or soon-to-expire TLS certificates, certificate verification failures, multiple SPF records and PTR names that do not resolve back to the IP appear near the top of the results.

## Running locally

Use a supported PHP version with cURL, Intl and OpenSSL. On Debian and Ubuntu, the packages `php-cli php-curl php-intl publicsuffix` provide the required components. Composer is unnecessary. Basic DNS and IP lookups can still work without cURL or Intl for ASCII domain names. On PHP 8.1, the public-address check uses conservative special-purpose address exclusions in addition to the available PHP filters. TLS checks require OpenSSL.

```bash
php -S 127.0.0.1:8000
```

Open [check_domain.php](http://127.0.0.1:8000/check_domain.php). Existing links using `?domain=example.com` continue to work.

The tool reads `/usr/share/publicsuffix/public_suffix_list.dat` by default. On other systems, set `PUBLIC_SUFFIX_LIST` to the path of a local copy of the [official Public Suffix List](https://publicsuffix.org/list/). Registered-domain lookups and www comparisons require this file. Keep it up to date.

## Data and security

- The tool uses the server's DNS resolver. Public IP addresses are sent to [IPWhois](https://ipwhois.io/documentation) for ASN and approximate location. IP lookups also query [RIPEstat](https://stat.ripe.net/docs/data-api/ripestat-data-api) for BGP and WHOIS. DNS results remain visible if an external API fails.
- If RIPEstat provides no usable route, the tool looks up the prefix and origin ASN(s) using DNS through [Team Cymru](https://www.team-cymru.com/ip-asn-mapping). The result identifies the BGP source. The external RDAP link provides access to the responsible registry.
- The queried name is sent to [Cloudflare](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/) and [Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh/json) when the DNS comparison is started.
- Domain lookups retrieve ASN and location for up to eight addresses. TLS checks one public address, identifies the tested address and verifies the certificate against the original hostname and the server's trusted CAs. If verification fails, the tool attempts to retrieve the presented certificate separately for diagnosis.
- For shared or public use, place the tool behind a proxy with authentication or rate limiting and block outbound access to internal and sensitive networks, including internally used public address ranges. Use a public DNS resolver if visitors should only see public DNS responses. The development server is intended for local use.

## Errors and timeouts

HTTPS requests have up to 1.8 seconds to connect and 3.5 seconds in total. The TLS check on port 443 allows up to 1.5 seconds each for the connection and handshake per attempt. A TLS timeout skips the diagnostic attempt. When a service times out, available results remain visible where possible.

The lookup has a 12-second budget for starting new network operations. An ongoing system DNS request follows the server's resolver settings and may take longer. With PHP-FPM, for example, set `request_terminate_timeout = 20s` in the application pool for a hard limit. [PHP-FPM configuration](https://www.php.net/manual/en/install.fpm.configuration.php)

Invalid input returns HTTP 400. Unexpected application errors return HTTP 500 with a reference included in the PHP error log. Technical details are logged on the server. Configure `display_errors = Off` and `log_errors = On` on the server as well, so PHP startup errors outside the application are logged.
