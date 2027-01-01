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

## Passive network discovery (IP, CIDR and ASN)

Network seeds use a separate collector so a network-only engagement does not need a domain seed:

```sh
pathfinder network-discover --input network-seeds.txt --scope scope.json --output network-inventory.json
```

The collector processes only IP, CIDR and ASN seeds that exactly match the approved scope policy. IP and CIDR seeds receive public RDAP registration context. Approved ASN seeds are looked up against public announced-prefix data. The collector does not enumerate addresses inside a CIDR, scan ports, probe services, or connect to discovered networks.

ASN-announced prefixes are marked `correlated-third-party-review-required`, not approved targets. An ASN can announce space used by customers, subsidiaries, hosting providers, or other third parties; routing announcements are not proof of organizational ownership or authorization. Review each prefix and add it to the explicit approved CIDR scope before any further collection. RDAP registration data is also contextual evidence, not ownership proof.

The output is a separate network inventory JSON document. It preserves the approved seed list, source, observation time, confidence, disposition and registration attributes. Public-source failures are recorded as warnings; they do not silently expand scope.


## Combined domain and network graph

Domain observations and approved network context can be imported into one engagement graph:

```sh
pathfinder import-passive --input passive-inventory.json --network network-inventory.json --entry-point hostname/example.com --objective network/prefix/HEX_ID --output engagement.json
pathfinder analyze --input engagement.json --format html --output report.html
```

Use an objective ID actually present in the combined graph. Approved IP/CIDR/ASN seeds are represented as separate graph assets. RDAP registration fields are attached as evidence to the matching approved IP or CIDR seed. ASN-announced prefixes are represented as external, review-required assets connected to their ASN by a structural relationship. These links describe public routing data only and are never traversable attack-path transitions. A correlated prefix must be independently reviewed and explicitly approved before any further collection.
