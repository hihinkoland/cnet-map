// @ts-check

/**
 * @typedef {Object} DeviceNode
 * @property {string} id
 * @property {string} label
 * @property {string | null} mac
 * @property {Set<string>} ips
 * @property {Set<string>} hostnames
 * @property {Map<string, number>} adminZones
 * @property {string} color
 * @property {number} [x]
 * @property {number} [y]
 */

/**
 * @typedef {import('./types/force-graph').LinkObject<DeviceNode> & {
 *   kind: 'delegation' | 'member'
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
	TLD2: '#facc15',       // Yellow
	TLD3: '#22c55e',       // Green
	TLD4_PLUS: '#14b8a6',  // Turquoise
	DEVICE: '#a855f7',     // Purple
	UNREACHABLE: '#757575' // Gray
};

// these values need modifier multipliers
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
	DEVICE: 1.0,
	UNREACHABLE: 1.0
};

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
 * @template T
 * @param {DeviceNode} dev
 * @param {DeviceInfoConfig<T>} cdata
 * @returns {T}
 */
function computeNodeProperty(dev, cdata) {
	if (!dev.mac) return cdata.UNREACHABLE;
	if (dev.adminZones.size === 0) return cdata.DEVICE;

	// Highest authority (smallest depth: 1 = root, 2 = 2LD, 3 = 3LD, 4+ = 4LD+)
	const minDepth = Math.min(...dev.adminZones.values());
	if (minDepth === 1) return cdata.ROOT;
	if (minDepth === 2) return cdata.TLD2;
	if (minDepth === 3) return cdata.TLD3;
	return cdata.TLD4_PLUS;
}

/**
 * @template T
 * @param {DeviceLink} link
 * @param {T} defaultValue
 * @param {DeviceInfoConfig<T>} compdata
 * @returns {T}
 */
function computeLinkProperty(link, defaultValue, compdata) {
	// Use source node's color for delegations, and a lighter gray for member links
	if (link.kind === 'delegation' && link.source && typeof link.source === 'object') {
		return computeNodeProperty(link.source, compdata);
	} else {
		return defaultValue;
	}
}

const getLinkDistanceFunc = (/** @type {number} */ baseDistance) => (/** @type {DeviceLink} */ link) => {
	let multiplier = computeLinkProperty(link, 1, LINK_LENGTH);

	console.log('link', link, 'baseDistance', baseDistance, 'multiplier', multiplier);

	// check if origin zone is this zones primary zone, if not, double the distance
	if (link.source && typeof link.source === 'object' && link.target && typeof link.target === 'object') {
		const sourceNode = link.source;
		const targetNode = link.target;

		if (targetNode.label.endsWith(sourceNode.label)) {
			multiplier *= 1;
		}
	}

	return baseDistance * multiplier;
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
				mac,
				ips: new Set(),
				hostnames: new Set(),
				adminZones: new Map(),
				color: COLORS.UNREACHABLE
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
		const zoneIps = (zoneNode.ips || []).map(normIp).filter(Boolean);

		// Determine MAC for this zone's authoritative nameserver
		const foundMac = zoneIps.map(ip => ipToMac.get(ip)).find(Boolean) || null;
		const nsDev = getOrCreateDevice(foundMac, nsHost || zoneIps[0] || zoneName);

		if (nsHost) {
			nsDev.hostnames.add(nsHost);
			hostnameToDeviceId.set(nsHost, nsDev.id);
		}
		for (const ip of zoneIps) {
			nsDev.ips.add(ip);
			ipToDeviceId.set(ip, nsDev.id);
		}
		nsDev.adminZones.set(zoneName, depth);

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
		// If this IP or hostname already belongs to an NS device, attach to it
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

	// Finalize labels and colors
	for (const dev of devicesById.values()) {
		// 1. If this device administers zones, use its highest-authority (shallowest) zone name
		const primaryZone = [...dev.adminZones.entries()]
			.sort((a, b) => a[1] - b[1] || a[0].length - b[0].length)[0]?.[0];

		// 2. Otherwise pick the shortest hostname (deprioritizing ns1.* only on ties)
		const sortedHosts = [...dev.hostnames].sort((a, b) => {
			if (a.length !== b.length) return a.length - b.length;
			const aIsNs1 = a.startsWith('ns1.');
			const bIsNs1 = b.startsWith('ns1.');
			if (aIsNs1 !== bIsNs1) return aIsNs1 ? 1 : -1;
			return a.localeCompare(b);
		});

		dev.label = primaryZone || sortedHosts[0] || [...dev.ips][0] || dev.id;
		dev.color = computeNodeProperty(dev, COLORS);
	}

	// Map each zone name to its authoritative DeviceNode ID
	/** @type {Map<string, string>} */
	const zoneToDeviceId = new Map();
	for (const dev of devicesById.values()) {
		for (const z of dev.adminZones.keys()) {
			zoneToDeviceId.set(z, dev.id);
		}
	}

	// Build links:
	// 1) Parent zone NS -> Child zone NS (delegations)
	// 2) Zone NS -> Member devices within that zone
	/** @type {Map<string, { source: string, target: string, kind: 'delegation' | 'member' }>} */
	const linkMap = new Map();

	for (const del of rawDelegations) {
		const srcId = zoneToDeviceId.get(del.sourceZone);
		const dstId = zoneToDeviceId.get(del.targetZone) || hostnameToDeviceId.get(del.targetNsHost);
		if (srcId && dstId && srcId !== dstId) {
			linkMap.set(`${srcId}->${dstId}`, { source: srcId, target: dstId, kind: 'delegation' });
		}
	}

	for (const { zoneName, host, ip } of hostIpLinks) {
		const nsId = zoneToDeviceId.get(zoneName);
		const devId = ipToDeviceId.get(ip) || hostnameToDeviceId.get(host);
		if (nsId && devId && nsId !== devId) {
			const edgeKey = `${nsId}->${devId}`;
			if (!linkMap.has(edgeKey)) {
				linkMap.set(edgeKey, { source: nsId, target: devId, kind: 'member' });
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
	const compact = globalScale <= LABEL_COMPACT_SCALE;
	ctx.font = `${(compact ? 8 : 12) / globalScale}px Sans-Serif`;
	ctx.textAlign = 'center';
	ctx.textBaseline = 'top';
	ctx.fillStyle = compact ? 'rgba(220,221,222,0.75)' : '#dcddde';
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
				const zones = [...node.adminZones.entries()]
					.sort((a, b) => a[1] - b[1])
					.map(([z, depth]) => `${z}. (L${depth})`);
				appendSection(nodeInfoBody, 'Admin of Zone(s)', zones);
			} else {
				appendSection(nodeInfoBody, 'Role', ['Host / Client Device']);
			}

			appendSection(nodeInfoBody, 'MAC Address', [node.mac || 'Unreachable (No MAC)']);

			if (node.hostnames.size > 0) {
				appendSection(nodeInfoBody, 'Hostnames', [...node.hostnames]);
			}
			if (node.ips.size > 0) {
				appendSection(nodeInfoBody, 'IP Addresses', [...node.ips]);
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
			.linkColor(link => computeLinkProperty(link, 'rgba(220,221,222,0.45)', COLORS))
			.linkDirectionalArrowLength(link => link.kind === 'delegation' ? 5 : 3)
			.linkDirectionalArrowRelPos(1)
			.linkDirectionalParticles(link => link.kind === 'delegation' ? 1 : 0)
			.linkDirectionalParticleSpeed(0.0015)
			.nodeCanvasObject((node, ctx, globalScale) => {
				const radius = computeNodeProperty(node, SIZES);
				ctx.beginPath();
				ctx.arc(node.x || 0, node.y || 0, radius, 0, 2 * Math.PI, false);
				ctx.fillStyle = node.color;
				ctx.fill();
				drawNodeLabel(ctx, node.label, node.x || 0, (node.y || 0) + radius + 4, globalScale);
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