interface DnsRecord {
	/**
	 * Type of the DNS record (e.g. "A", "AAAA", "NS", "CNAME", "MX", etc.)
	 */
	type: string;
	/**
	 * Key of the DNS record (e.g. "chat.best.muppet.").
	 */
	key: string;
	/**
	 * Value of the DNS record (e.g. "100.110.120.21").
	 */
	value: string;
}

interface ZoneNode {
	/**
	 * Name of the zone (e.g. "best.muppet.").
	 */
	zone: string;
	/**
	 * Nameserver for the zone (e.g. "ns1.best.muppet.").
	 */
	dns: string;
	/**
	 * List of IP addresses for the zone (e.g. ["100.110.120.21", "fd37:3877:3444::15"]).
	 */
	ips: string[];
	/**
	 * The IP address that responded to the query for this zone (if any).
	 */
    responding_ip?: string
	/**
	 * Name of the primary nameserver for the zone (if any).
	 */
    soa_mname?: string
	/**
	 * Serial number of the zone's SOA record (if any).
	 */
    soa_serial?: number
	/**
	 * List of DNS records for the zone (e.g. [{type: "A", key: "chat.best.muppet", value: "100.110.120.21"}]).
	 */
	records?: DnsRecord[];
	/**
	 * List of subzones for the zone (e.g. "friendly.best.muppet.")
	 */
	subzones?: ZoneNode[];
	/**
	 * Capability of the zone regarding DNS transfers. It can be 'none' (no transfer capability), 'soa' (can provide SOA record), or 'axfr' (can perform AXFR transfer).
	 */
	capability: 'none' | 'soa' | 'axfr';
}

interface NetworkDataFile {
	/**
	 * Root zone of the network data file.
	 */
	dns: ZoneNode;
	/**
	 * Mapping of IP addresses to MAC addresses for any IP found in the network zone (if resolvable).
	 */
	macs: Record<string, string>;
}