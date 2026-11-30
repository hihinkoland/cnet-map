// @ts-check

/**
 * @typedef {Object} ZoneMeta
 * @property {string} zone
 * @property {number} depth
 * @property {boolean} axfrSucceeded
 * @property {string | null} respondingIp
 * @property {string | null} soaMname
 * @property {number | null} soaSerial
 * @property {number} recordCount
 */

/**
 * @typedef {Object} DeviceNode
 * @property {string} id
 * @property {string} label
 * @property {Array<string>} primaryZones
 * @property {string | null} mac
 * @property {Set<string>} ips
 * @property {Set<string>} hostnames
 * @property {Set<string>} ptrHostnames
 * @property {Map<string, ZoneMeta>} adminZones
 * @property {string} color
 * @property {number} [x]
 * @property {number} [y]
 * @property {boolean} supportsAXFR
 * @property {boolean} reacheable
 */

/**
 * @typedef {import('./types/force-graph').LinkObject<DeviceNode> & {
 *   kind: 'delegation' | 'member',
 *   reacheable: boolean,
 *   authoritative: boolean
 * }} DeviceLink
 */

/**
 * @template T
 * @typedef {Object} DeviceInfoConfig
 * @property {T} ROOT
 * @property {T} TLD2
 * @property {T} TLD3
 * @property {T} TLD4_PLUS
 * @property {T} DEVICE
 * @property {T} UNREACHABLE
 */

/** @type {DeviceInfoConfig<string>} */
const COLORS = {
	ROOT: '#ff2222',       // Red
	TLD2: '#c4a114',       // Yellow
	TLD3: '#22c55e',       // Green
	TLD4_PLUS: '#14b8a6',  // Turquoise
	DEVICE: '#a855f7',     // Purple
	UNREACHABLE: '#757575' // Gray
};

/** @type {DeviceInfoConfig<number>} */
const SIZES = {
	ROOT: 7,
	TLD2: 5.5,
	TLD3: 4,
	TLD4_PLUS: 3.5,
	DEVICE: 3,
	UNREACHABLE: 2.5
};

/** @type {DeviceInfoConfig<number>} */
const LINK_LENGTH = {
	ROOT: 3,
	TLD2: 1.5,
	TLD3: 0.75,
	TLD4_PLUS: 0.75,
	DEVICE: 4.0,
	UNREACHABLE: 4.0
};
const CROSS_REGISTRAR_DELEGATION_MULTIPLIER = 7.0; // Increase distance for cross-registrar delegations

/** @type {DeviceInfoConfig<number>} */
const PARTICLE_SPEED = {
	ROOT: 0.002,
	TLD2: 0.0015,
	TLD3: 0.001,
	TLD4_PLUS: 0.001,
	DEVICE: 0.0005,
	UNREACHABLE: 0.0005
};

const LABEL_XLARGE_SCALE = 4.0;
const LABEL_NORMAL_SCALE = 3.0;
const LABEL_COMPACT_SCALE = 1.4;
const LABEL_HIDE_SCALE = 0.7;
const DEFAULT_SCALE = 2.0;

/** @param {string} name */
function normFqdn(name) {
	return String(name || '').trim().replace(/\.+$/, '').toLowerCase();
}

/** @param {string} ip */
function normIp(ip) {
	return String(ip || '').trim().toLowerCase();
}

/**
 * Convert an in-addr.arpa or ip6.arpa PTR owner name back into a normalized IP string.
 * @param {string} ptrKey
 * @returns {string | null}
 */
function ptrKeyToIp(ptrKey) {
	const clean = normFqdn(ptrKey);
	if (clean.endsWith('.in-addr.arpa')) {
		const octets = clean.slice(0, -'.in-addr.arpa'.length).split('.');
		if (octets.length === 4) return octets.reverse().join('.');
	} else if (clean.endsWith('.ip6.arpa')) {
		const nibbles = clean.slice(0, -'.ip6.arpa'.length).split('.').reverse();
		if (nibbles.length === 32) {
			const groups = [];
			for (let i = 0; i < 32; i += 4) {
				groups.push(nibbles.slice(i, i + 4).join(''));
			}
			try {
				return new URL(`http://[${groups.join(':')}]`).hostname.slice(1, -1);
			} catch {
				return groups.join(':');
			}
		}
	}
	return null;
}

/**
 * @template T
 * @param {DeviceNode} dev
 * @param {DeviceInfoConfig<T>} cdata
 * @returns {T}
 */
function computeNodeProperty(dev, cdata) {
	if (!dev.mac) return cdata.UNREACHABLE;
	if (dev.adminZones.size === 0) return cdata.DEVICE;

	// Highest authority (smallest depth: 1 = root, 2 = 2LD, 3 = 3LD, 4+ = 4LD+)
	const minDepth = Math.min(...[...dev.adminZones.values()].map(z => z.depth));
	if (minDepth === 1) return cdata.ROOT;
	if (minDepth === 2) return cdata.TLD2;
	if (minDepth === 3) return cdata.TLD3;
	return cdata.TLD4_PLUS;
}

/**
 * @param {DeviceLink} link 
 * @returns {boolean?} True if the link is a delegation that crosses registrar boundaries (i.e., the target zone is not a subdomain of the source zone)
 */
function doesLinkCrossRegistrar(link) {
	if (link.source && typeof link.source === 'object' && link.target && typeof link.target === 'object') {
		const sourceZones = link.source.primaryZones || [link.source.label];
		const targetZones = link.target.primaryZones || [link.target.label];

		for (const sourceZone of sourceZones) {
			for (const targetZone of targetZones) {
				if (targetZone.endsWith(`.${sourceZone}`)) {
					return false;
				}
			}
		}
		return true;
	} else {
		return null;
	}
}

/**
 * @template T
 * @param {DeviceLink} link
 * @param {T} defaultValue
 * @param {DeviceInfoConfig<T>} compdata
 * @param {boolean} [confirmDelegation=false] Whether to confirm that the link is a delegation before computing the property
 * @param {((valu: T) => T)?} [modifyUnreacheableDelegate=null] Optional function to modify the value for unreachable delegation links
 * @returns {T}
 */
function computeLinkProperty(link, defaultValue, compdata, confirmDelegation = false, modifyUnreacheableDelegate = null) {
	const targetReacheable = link.target && typeof link.target === 'object' ? link.target.reacheable : true;
	if (link.kind === 'delegation' && link.source && typeof link.source === 'object') {
		if (confirmDelegation && (doesLinkCrossRegistrar(link) === true || !link.authoritative)) {
			return defaultValue; // Cross-registrar delegation, use default value
		}

		const valu = computeNodeProperty(link.source, compdata);
		if (!(link.reacheable && targetReacheable) && modifyUnreacheableDelegate) {
			return modifyUnreacheableDelegate(valu);
		} else {
			return valu;
		}
	} else if (link.kind === 'member') {
		if (link.reacheable && targetReacheable) {
			return compdata.DEVICE;
		} else {
			return compdata.UNREACHABLE;
		}
	}
	return defaultValue;
}

const getLinkDistanceFunc = (/** @type {number} */ baseDistance) => (/** @type {DeviceLink} */ link) => {
	let multiplier = computeLinkProperty(link, LINK_LENGTH.DEVICE, LINK_LENGTH);

	if (
		link.kind === 'delegation' &&
		link.source && typeof link.source === 'object' &&
		link.target && typeof link.target === 'object'
	) {
		const doesCrossRegistrar = doesLinkCrossRegistrar(link);

		// Double distance if this delegation crosses into a different parent registrar
		if (doesCrossRegistrar === true) {
			console.log(`Delegation from ${link.source.label} to ${link.target.label} crosses registrar boundary!`);
			multiplier *= CROSS_REGISTRAR_DELEGATION_MULTIPLIER; // Increase distance for cross-registrar delegations
		}
	}

	return baseDistance * multiplier;
};

/**
 * Draws a superellipse squircle centered at (cx, cy).
 * @param {CanvasRenderingContext2D} ctx
 * @param {number} cx
 * @param {number} cy
 * @param {number} r Half-width / radius
 * @param {number} [n=4] Squircle exponent (2 = circle, 4 = classic squircle, higher = squarer)
 * @param {number} [steps=32] Polygon segments
 */
function drawSquircle(ctx, cx, cy, r, n = 4, steps = 32) {
	const exp = 2 / n;
	for (let i = 0; i <= steps; i++) {
		const t = (i / steps) * 2 * Math.PI;
		const cos = Math.cos(t);
		const sin = Math.sin(t);
		const x = cx + r * Math.sign(cos) * Math.pow(Math.abs(cos), exp);
		const y = cy + r * Math.sign(sin) * Math.pow(Math.abs(sin), exp);
		if (i === 0) ctx.moveTo(x, y);
		else ctx.lineTo(x, y);
	}
	ctx.closePath();
}

/**
 * Rank zones on a device to determine which one it prefers.
 * Zones with AXFR/SOA data are preferred over zones without records,
 * but zones without records still remain valid fallback candidates.
 * @param {DeviceNode} dev
 * @returns {Array<ZoneMeta>}
 */
function getPreferredZones(dev, filterInactiveIfPossible = true) {
	const zones = [...dev.adminZones.values()];
	if (zones.length === 0) return [];

	const ptrList = [...dev.ptrHostnames];

	zones.sort((a, b) => {
		// 1. Highest authority (shallowest depth)
		if (a.depth !== b.depth) return a.depth - b.depth;

		// 2. Prefer zones that actually returned records / SOA over ones that did not
		const aHasData = a.axfrSucceeded || Boolean(a.soaMname);
		const bHasData = b.axfrSucceeded || Boolean(b.soaMname);
		if (aHasData !== bHasData) return aHasData ? -1 : 1;

		// 3. Self-consistent SOA mname (e.g., soa_mname = ns1.guy.pro.muppet -> prefers guy.pro.muppet)
		const aMnameMatches = a.soaMname ? (a.soaMname === a.zone || a.soaMname.endsWith(`.${a.zone}`)) : false;
		const bMnameMatches = b.soaMname ? (b.soaMname === b.zone || b.soaMname.endsWith(`.${b.zone}`)) : false;
		if (aMnameMatches !== bMnameMatches) return aMnameMatches ? -1 : 1;

		// 4. PTR hostname suffix matches zone
		const aPtrMatches = ptrList.some(p => p === a.zone || p.endsWith(`.${a.zone}`));
		const bPtrMatches = ptrList.some(p => p === b.zone || p.endsWith(`.${b.zone}`));
		if (aPtrMatches !== bPtrMatches) return aPtrMatches ? -1 : 1;

		// 5. Higher SOA serial (more actively maintained)
		const aSerial = a.soaSerial ?? -1;
		const bSerial = b.soaSerial ?? -1;
		if (aSerial !== bSerial) return bSerial - aSerial;

		// 6. More records configured
		if (a.recordCount !== b.recordCount) return b.recordCount - a.recordCount;

		// 7. Shortest zone name, then lexicographical
		if (a.zone.length !== b.zone.length) return a.zone.length - b.zone.length;
		return a.zone.localeCompare(b.zone);
	});

	if (filterInactiveIfPossible && zones.some(z => Boolean(z.soaMname))) {
		return zones.filter(z => Boolean(z.soaMname));
	}

	return zones;
}

/**
 * Pick best non-zone hostname: deprioritize ns1.* ns2.*, then shortest name.
 * @param {Iterable<string>} hostnames
 * @returns {string | null}
 */
function getPreferredHostname(hostnames) {
	const list = [...hostnames];
	if (list.length === 0) return null;

	list.sort((a, b) => {
		const aIsNs = /^ns\d*\./.test(a);
		const bIsNs = /^ns\d*\./.test(b);
		if (aIsNs !== bIsNs) return aIsNs ? 1 : -1;
		if (a.length !== b.length) return a.length - b.length;
		return a.localeCompare(b);
	});

	return list[0];
}

/** @param {NetworkDataFile} raw */
function buildGraph(raw) {
	/** @type {Map<string, string>} */
	const ipToMac = new Map();
	for (const [ip, mac] of Object.entries(raw.macs || {})) {
		if (mac) ipToMac.set(normIp(ip), mac.trim().toLowerCase());
	}

	/** @type {Map<string, DeviceNode>} */
	const devicesById = new Map();
	/** @type {Map<string, string>} */
	const hostnameToDeviceId = new Map();
	/** @type {Map<string, string>} */
	const ipToDeviceId = new Map();
	/** @type {Array<{ sourceZone: string, targetNsHost: string, targetZone: string }>} */
	const rawDelegations = [];
	/** @type {Array<{ zoneName: string, host: string, ip: string }>} */
	const hostIpLinks = [];
	/** @type {Array<{ ip: string, targetHost: string }>} */
	const ptrRecords = [];

	/**
	 * @param {string | null} mac
	 * @param {string} fallbackKey
	 * @returns {DeviceNode}
	 */
	function getOrCreateDevice(mac, fallbackKey) {
		const id = mac ? `mac:${mac}` : `unreach:${fallbackKey}`;
		let dev = devicesById.get(id);
		if (!dev) {
			dev = {
				id,
				label: fallbackKey,
				primaryZones: [],
				mac,
				ips: new Set(),
				hostnames: new Set(),
				ptrHostnames: new Set(),
				adminZones: new Map(),
				color: COLORS.UNREACHABLE,
				supportsAXFR: false,
				reacheable: Boolean(mac)
			};
			devicesById.set(id, dev);
		}
		return dev;
	}

	/**
	 * @param {ZoneNode} zoneNode
	 * @param {number} depth
	 */
	function traverseZone(zoneNode, depth) {
		if (!zoneNode) return;
		const zoneName = normFqdn(zoneNode.zone);
		const nsHost = normFqdn(zoneNode.dns);
		const respondingIp = zoneNode.responding_ip ? normIp(zoneNode.responding_ip) : null;
		const zoneIps = (zoneNode.ips || []).map(normIp).filter(Boolean);
		const zoneCapability = zoneNode.capability || 'none';
		const axfrSucceeded = zoneCapability === 'axfr';

		// Prefer the IP that actually answered when resolving the device's MAC
		const orderedIps = respondingIp
			? [respondingIp, ...zoneIps.filter(ip => ip !== respondingIp)]
			: zoneIps;

		const foundMac = orderedIps.map(ip => ipToMac.get(ip)).find(Boolean) || null;
		const nsDev = getOrCreateDevice(foundMac, nsHost || orderedIps[0] || zoneName);
		nsDev.supportsAXFR ||= axfrSucceeded;

		if (nsHost) {
			nsDev.hostnames.add(nsHost);
			hostnameToDeviceId.set(nsHost, nsDev.id);
		}
		for (const ip of orderedIps) {
			nsDev.ips.add(ip);
			ipToDeviceId.set(ip, nsDev.id);
		}

		// Always register the zone in adminZones (preserving original colors/links),
		// but don't overwrite an entry that already has records/SOA with one that doesn't.
		const existingMeta = nsDev.adminZones.get(zoneName);
		const incomingMeta = {
			zone: zoneName,
			depth,
			axfrSucceeded,
			respondingIp,
			soaMname: zoneNode.soa_mname ? normFqdn(zoneNode.soa_mname) : null,
			soaSerial: typeof zoneNode.soa_serial === 'number' ? zoneNode.soa_serial : null,
			recordCount: zoneNode.records?.length ?? 0
		};

		if (!existingMeta || (!existingMeta.axfrSucceeded && incomingMeta.axfrSucceeded) || depth < existingMeta.depth) {
			nsDev.adminZones.set(zoneName, incomingMeta);
		}

		// Scan DNS records inside this zone
		for (const rec of zoneNode.records || []) {
			const rtype = String(rec.type || '').toUpperCase();
			const key = normFqdn(rec.key);
			const val = String(rec.value || '').trim();

			if (rtype === 'A' || rtype === 'AAAA') {
				const ip = normIp(val);
				hostIpLinks.push({ zoneName, host: key, ip });
			} else if (rtype === 'NS' && key !== zoneName) {
				rawDelegations.push({
					sourceZone: zoneName,
					targetNsHost: normFqdn(val),
					targetZone: key
				});
			} else if (rtype === 'PTR') {
				const ptrIp = ptrKeyToIp(key);
				if (ptrIp) {
					ptrRecords.push({ ip: ptrIp, targetHost: normFqdn(val) });
				}
			}
		}

		for (const child of zoneNode.subzones || []) {
			traverseZone(child, depth + 1);
		}
	}

	traverseZone(raw.dns, 1);

	// Second pass: register non-NS hosts from A/AAAA records & deduplicate by MAC
	for (const { host, ip } of hostIpLinks) {
		const mac = ipToMac.get(ip) || null;
		const existingId = (mac && `mac:${mac}`) || ipToDeviceId.get(ip) || hostnameToDeviceId.get(host);
		const dev = existingId && devicesById.has(existingId)
			? /** @type {DeviceNode} */ (devicesById.get(existingId))
			: getOrCreateDevice(mac, host || ip);

		if (host) {
			dev.hostnames.add(host);
			if (!hostnameToDeviceId.has(host)) hostnameToDeviceId.set(host, dev.id);
		}
		if (ip) {
			dev.ips.add(ip);
			if (!ipToDeviceId.has(ip)) ipToDeviceId.set(ip, dev.id);
		}
	}

	// Attach PTR reverse hostnames to matching devices
	for (const { ip, targetHost } of ptrRecords) {
		const mac = ipToMac.get(ip);
		const devId = (mac && `mac:${mac}`) || ipToDeviceId.get(ip);
		const dev = devId ? devicesById.get(devId) : undefined;
		if (dev && targetHost) {
			dev.ptrHostnames.add(targetHost);
			dev.hostnames.add(targetHost);
		}
	}

	// Finalize primaryZone, labels, and colors
	for (const dev of devicesById.values()) {
		const preferredZoneMeta = getPreferredZones(dev);
		dev.primaryZones = preferredZoneMeta.map(z => z.zone);

		const preferredHost = getPreferredHostname(dev.hostnames);
		dev.label = dev.primaryZones[0] || preferredHost || [...dev.ips][0] || dev.id;
		dev.color = computeNodeProperty(dev, COLORS);
	}

	// Map each zone name to its DeviceNode ID
	/** @type {Map<string, string>} */
	const zoneToDeviceId = new Map();
	for (const dev of devicesById.values()) {
		for (const z of dev.adminZones.keys()) {
			zoneToDeviceId.set(z, dev.id);
		}
	}

	// Build links
	/** @type {Map<string, { source: string, target: string, kind: 'delegation' | 'member', reacheable: boolean, authoritative: boolean }>} */
	const linkMap = new Map();

	for (const del of rawDelegations) {
		const srcId = zoneToDeviceId.get(del.sourceZone);
		const dstId = zoneToDeviceId.get(del.targetZone) || hostnameToDeviceId.get(del.targetNsHost);
		if (srcId && dstId && srcId !== dstId) {
			const dstDev = devicesById.get(dstId);
			const zoneMeta = dstDev?.adminZones.get(del.targetZone);
			const isAuthoritative = Boolean(
				zoneMeta && (zoneMeta.axfrSucceeded || zoneMeta.soaMname || zoneMeta.soaSerial !== null)
			);

			const edgeKey = `${srcId}->${dstId}`;
			const prev = linkMap.get(edgeKey);
			linkMap.set(edgeKey, {
				source: srcId,
				target: dstId,
				kind: 'delegation',
				reacheable: Boolean(dstDev?.reacheable),
				// If multiple zones are delegated between the same two servers, treat as authoritative if any succeeded
				authoritative: (prev?.authoritative ?? false) || isAuthoritative
			});
		}
	}

	for (const { zoneName, host, ip } of hostIpLinks) {
		const nsId = zoneToDeviceId.get(zoneName);
		const devId = ipToDeviceId.get(ip) || hostnameToDeviceId.get(host);
		if (nsId && devId && nsId !== devId) {
			const edgeKey = `${nsId}->${devId}`;
			if (!linkMap.has(edgeKey)) {
				linkMap.set(edgeKey, { source: nsId, target: devId, kind: 'member', reacheable: Boolean(ipToDeviceId.get(ip) || hostnameToDeviceId.get(host)), authoritative: true });
			}
		}
	}

	return {
		nodes: [...devicesById.values()],
		links: [...linkMap.values()]
	};
}

function drawNodeLabel(/** @type {CanvasRenderingContext2D} */ ctx, /** @type {string} */ label, /** @type {number} */ x, /** @type {number} */ y, /** @type {number} */ globalScale) {
	if (globalScale <= LABEL_HIDE_SCALE) return;
	const bold = globalScale >= LABEL_NORMAL_SCALE;
	const compact = globalScale <= LABEL_COMPACT_SCALE;
	const xLarge = globalScale >= LABEL_XLARGE_SCALE;
	ctx.font = `${(compact ? 8 : (xLarge ? 18 : 12)) / globalScale}px Sans-Serif`;
	ctx.textAlign = 'center';
	ctx.textBaseline = 'top';
	ctx.fillStyle = compact ? 'rgba(220,221,222,0.75)' : '#dcddde';
	if (bold) ctx.font = `bold ${ctx.font}`;
	ctx.shadowBlur = 3;
	ctx.shadowColor = 'rgba(0,0,0,1)';
	ctx.fillText(label, x, y);
}

/**
 * @param {HTMLElement} container
 * @param {string} title
 * @param {string[]} items
 */
function appendSection(container, title, items) {
	const row = document.createElement('div');
	row.className = 'info-row';
	const lbl = document.createElement('div');
	lbl.className = 'info-label';
	lbl.textContent = title;
	row.appendChild(lbl);

	if (items.length === 1) {
		const val = document.createElement('div');
		val.className = 'info-val';
		val.textContent = items[0];
		row.appendChild(val);
	} else {
		const ul = document.createElement('ul');
		for (const item of items) {
			const li = document.createElement('li');
			li.textContent = item;
			ul.appendChild(li);
		}
		row.appendChild(ul);
	}
	container.appendChild(row);
}

fetch('./afxr_muppet.json')
	.then(res => {
		if (!res.ok) throw new Error(`HTTP ${res.status}`);
		return res.json();
	})
	.then((/** @type {NetworkDataFile} */ raw) => {
		const { nodes, links } = buildGraph(raw);

		const nodeInfo = /** @type {HTMLElement} */ (document.getElementById('node-info'));
		const nodeInfoName = /** @type {HTMLElement} */ (document.getElementById('node-info-name'));
		const nodeInfoBody = /** @type {HTMLElement} */ (document.getElementById('node-info-body'));
		const graphCoordinates = /** @type {HTMLElement} */ (document.getElementById('graph-coordinates'));

		const repelInput = /** @type {HTMLInputElement} */ (document.getElementById('repel'));
		const linkStrengthInput = /** @type {HTMLInputElement} */ (document.getElementById('linkStrength'));
		const distanceInput = /** @type {HTMLInputElement} */ (document.getElementById('dist'));
		const centerInput = /** @type {HTMLInputElement} */ (document.getElementById('center'));

		function showNodeInfo(/** @type {DeviceNode | null} */ node) {
			if (!node) {
				nodeInfo.hidden = true;
				return;
			}

			nodeInfoName.textContent = node.label;
			nodeInfoBody.replaceChildren();

			if (node.adminZones.size > 0) {
				const zones = [...node.adminZones.values()]
					.sort((a, b) => (node.primaryZones.includes(a.zone) ? -1 : node.primaryZones.includes(b.zone) ? 1 : a.depth - b.depth))
					.map(z => {
						const star = node.primaryZones.includes(z.zone) ? '★ ' : '';
						const meta = [
							`L${z.depth}`,
							z.axfrSucceeded ? `${z.recordCount} rec` : 'no AXFR',
							z.soaSerial !== null ? `serial ${z.soaSerial}` : null,
							z.soaMname ? `mname ${z.soaMname}` : null
						].filter(Boolean).join(', ');
						return `${star}${z.zone}. (${meta})`;
					});
				appendSection(nodeInfoBody, 'Admin of Zone(s)', zones);
			} else {
				appendSection(nodeInfoBody, 'Role', ['Host / Client Device']);
			}

			appendSection(nodeInfoBody, 'MAC Address', [node.mac || 'Unreachable (No MAC)']);

			if (node.ptrHostnames.size > 0) {
				appendSection(nodeInfoBody, 'Reverse PTR', [...node.ptrHostnames]);
			}
			if (node.hostnames.size > 0) {
				appendSection(nodeInfoBody, 'Hostnames', [...node.hostnames]);
			}
			if (node.ips.size > 0) {
				const sortedIps = [...node.ips].sort((a, b) => {
					const aV6 = a.includes(':');
					const bV6 = b.includes(':');
					if (aV6 !== bV6) return aV6 ? 1 : -1;
					return a.localeCompare(b);
				});
				appendSection(nodeInfoBody, `IP Addresses (${sortedIps.length})`, sortedIps);
			}

			nodeInfo.hidden = false;
		}

		const el = /** @type {HTMLElement} */ (document.getElementById('graph'));

		/** @type {ForceGraph<DeviceNode, DeviceLink>} */
		const Graph = new (/** @type {new (el: HTMLElement) => ForceGraph<DeviceNode, DeviceLink>} */ (ForceGraph))(el)
			.graphData({ nodes, links })
			.backgroundColor('#1e1e1e')
			.nodeId('id')
			.nodeVal((node) => computeNodeProperty(node, SIZES) / 2)
			.linkColor(link => computeLinkProperty(link, 'rgba(220,221,222,0.85)', COLORS, true))
			.linkWidth(link => (1.4 ** computeLinkProperty(link, 1, SIZES, true, (x) => x/8)) / 3)
			.linkDirectionalArrowLength(link => link.kind === 'delegation' ? 5 : 3)
			.linkDirectionalArrowRelPos(1)
			.linkDirectionalParticles(link => link.kind === 'delegation' ? 1 : 0)
			.linkDirectionalParticleSpeed(link => computeLinkProperty(link, 0, PARTICLE_SPEED))
			.nodeCanvasObject((node, ctx, globalScale) => {
				const x = node.x || 0;
				const y = node.y || 0;
				const radius = computeNodeProperty(node, SIZES);

				ctx.beginPath();
				if (node.supportsAXFR) {
					// Slight +8% scale keeps perceived visual area roughly equal to a circle of the same radius
					drawSquircle(ctx, x, y, radius * 1.08);
				} else {
					ctx.arc(x, y, radius, 0, 2 * Math.PI, false);
				}

				ctx.fillStyle = node.color;
				ctx.fill();
				drawNodeLabel(ctx, node.label, x, y + radius + 4, globalScale);
			})
			.onNodeHover(showNodeInfo)
			.onNodeClick(showNodeInfo)
			.onBackgroundClick(() => showNodeInfo(null));

		Graph.zoom(DEFAULT_SCALE, 0);

		Graph.d3Force('charge')?.strength(-Number(repelInput.value));
		Graph.d3Force('link')?.strength(Number(linkStrengthInput.value));
		Graph.d3Force('link')?.distance(getLinkDistanceFunc(Number(distanceInput.value)));
		Graph.d3Force('x', d3.forceX(0).strength(Number(centerInput.value)));
		Graph.d3Force('y', d3.forceY(0).strength(Number(centerInput.value)));

		const graphCanvas = /** @type {HTMLCanvasElement} */ (document.querySelector('#graph canvas'));
		/** @type {{ x: number, y: number } | null} */
		let pointerPosition = null;
		const updateGraphCoordinates = () => {
			if (!pointerPosition) return;
			const bounds = graphCanvas.getBoundingClientRect();
			const center = Graph.centerAt();
			const scale = Graph.zoom();
			const x = center.x + (pointerPosition.x - bounds.left - bounds.width / 2) / scale;
			const y = center.y + (pointerPosition.y - bounds.top - bounds.height / 2) / scale;
			graphCoordinates.textContent = `x: ${x.toFixed(1)}  y: ${y.toFixed(1)}  scale: ${scale.toFixed(2)}`;
		};

		graphCanvas.addEventListener('pointermove', event => {
			pointerPosition = { x: event.clientX, y: event.clientY };
			graphCoordinates.hidden = false;
			updateGraphCoordinates();
		});
		graphCanvas.addEventListener('pointerleave', () => {
			pointerPosition = null;
			graphCoordinates.hidden = true;
		});
		Graph.onZoom(updateGraphCoordinates);

		repelInput.addEventListener('input', e => {
			const val = Number(/** @type {HTMLInputElement} */(e.target).value);
			/** @type {HTMLElement} */ (document.getElementById('repelVal')).textContent = `-${val}`;
			Graph.d3Force('charge')?.strength(-val);
			Graph.d3ReheatSimulation();
		});

		linkStrengthInput.addEventListener('input', e => {
			const val = Number(/** @type {HTMLInputElement} */(e.target).value);
			/** @type {HTMLElement} */ (document.getElementById('linkStrengthVal')).textContent = String(val);
			Graph.d3Force('link')?.strength(val);
			Graph.d3ReheatSimulation();
		});

		distanceInput.addEventListener('input', e => {
			const val = Number(/** @type {HTMLInputElement} */(e.target).value);
			/** @type {HTMLElement} */ (document.getElementById('distVal')).textContent = String(val);
			Graph.d3Force('link')?.distance(getLinkDistanceFunc(val));
			Graph.d3ReheatSimulation();
		});

		centerInput.addEventListener('input', e => {
			const val = Number(/** @type {HTMLInputElement} */(e.target).value);
			/** @type {HTMLElement} */ (document.getElementById('centerVal')).textContent = String(val);
			Graph.d3Force('x', d3.forceX(0).strength(val));
			Graph.d3Force('y', d3.forceY(0).strength(val));
			Graph.d3ReheatSimulation();
		});
	})
	.catch(err => {
		console.error('Failed to load afxr_muppet.json:', err);
	});

// handle small-ish screens
(() => {
	const isSmallScreen = window.matchMedia('(max-width: 900px)').matches;
	if (!isSmallScreen) return;

	/** @type {NodeListOf<HTMLDetailsElement>} */
	const detailsToHide = document.querySelectorAll('details.default-hide-when-small');
	for (const summary of detailsToHide) {
		summary.open = false;
	}

	const isTinyScreen = window.matchMedia('(max-width: 550px)').matches;
	if (!isTinyScreen) return;
	
	/** @type {NodeListOf<HTMLDetailsElement>} */
	const tinyDetailsToHide = document.querySelectorAll('details.default-hide-when-tiny');
	for (const summary of tinyDetailsToHide) {
		summary.open = false;
	}
})();