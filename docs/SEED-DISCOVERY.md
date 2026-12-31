# Passive discovery and graph import

## Collect approved public exposure observations

PathFinder accepts heterogeneous seed inputs, but this collector queries only domain and URL seeds that passed the explicit approved-domain scope check.

```sh
pathfinder passive-discover --input seeds.txt --scope scope.json --output passive-inventory.json
```

The collector queries public Certificate Transparency records and resolves only names actually returned by that source through DNS. It does not assume the apex domain was observed when the CT response contains only subdomains. It does not scan ports, probe services, authenticate, exploit, or connect to discovered hosts. CT presence is evidence that a name appeared in a certificate, not proof that the organization owns or controls the hostname or its resolved infrastructure. Hosting providers and other third parties must be reviewed separately.

## Import observations into the graph

Inspect `passive-inventory.json`. Select an observed hostname as the graph entry point and an observed hostname or resolved IP as the objective. IDs are deterministic:

- Hostname: `hostname/example.com`
- IPv4: `ip/v4-c000020a` (hex-encoded address bytes)
- IPv6: `ip/v6-...` (hex-encoded address bytes)

```sh
pathfinder import-passive --input passive-inventory.json --entry-point hostname/example.com --objective ip/v4-c000020a --output engagement.json
pathfinder analyze --input engagement.json --format html --output report.html
```

The passive inventory records its exact approved domain list. Graph import rejects hostnames outside that recorded scope, and the imported graph preserves source, timestamp, collector, confidence, and evidence references. The inventory also warns when the collector reaches its per-domain name cap so a partial result is not mistaken for complete coverage. Hostname-to-IP DNS edges are structural and excluded from attack-path traversal. Passive CT/DNS data alone therefore cannot produce an attack path. A path requires separately collected, evidence-backed access or control relationships explicitly marked path-eligible.

## Scope and limitations

- Only explicitly approved domain/URL seeds are queried; IP, CIDR, ASN, and organization labels are not expanded by this collector.
- Organization names do not authorize discovery by themselves.
- Observed names and resolved addresses are not ownership proof.
- Out-of-scope and third-party assets must not be treated as in-scope targets.
- The output is a passive exposure inventory, not a complete organizational asset inventory.
