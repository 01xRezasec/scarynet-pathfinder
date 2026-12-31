# Seed-based discovery input

PathFinder accepts heterogeneous starting points instead of requiring a root organization domain.

## Supported seed types

- Domain or subdomain: `example.com`, `dev.example.com`
- IP address: IPv4 or IPv6
- CIDR network: IPv4 or IPv6 prefix
- ASN: `AS64500`
- Absolute HTTP(S) URL: host is extracted; URL path is not treated as a separate asset
- Organization label: retained as an unverified label only

## Normalize and scope-check seeds

Create a text file with one seed per line. Blank lines and lines beginning with `#` are ignored.

Create a scope JSON file containing only ranges and domains explicitly approved for the engagement. Example:

```json
{
  "organization": "Example Corporation",
  "approved_domains": ["example.com"],
  "approved_ips": ["203.0.113.10"],
  "approved_cidrs": ["198.51.100.0/24"],
  "approved_asns": ["AS64500"]
}
```

Run:

```sh
pathfinder seed-normalize --input seeds.txt --scope scope.json --output normalized-seeds.json
```

The command classifies, normalizes, deduplicates, and checks each seed against the explicit scope. It does not perform DNS queries, network requests, scanning, or asset discovery yet.

## Important scope behavior

- A subdomain is covered only by an explicitly approved parent domain using a DNS-label boundary. `example.com.attacker.net` is not covered by `example.com`.
- An IP is covered only by an exact approved IP or an approved CIDR.
- A CIDR seed must be fully contained by an approved CIDR.
- An ASN must be explicitly listed.
- A URL is checked using its hostname, against approved domains or IP ranges.
- An organization name never authorizes discovery by itself. It must be linked to verified domains or network ranges and added to the scope.
- Third-party hosting, vendor infrastructure, and inferred relationships must remain separately identified until ownership is verified.

Only items marked `eligible-for-approved-passive-collection` may be passed to a future passive collector. This status is a scope check, not proof of ownership or permission beyond the supplied engagement authorization.
