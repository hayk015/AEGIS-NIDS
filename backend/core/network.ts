import os from 'node:os';

/**
 * Canonical 5-tuple flow key.
 * Always sorts (ip, port) endpoint pairs together so an IP is never paired with the other host's port.
 */
export function canonicalFlowKey(
  srcIp: string,
  srcPort: number,
  dstIp: string,
  dstPort: number,
  protocol: string | number
): string {
  const a: [string, number] = [String(srcIp).trim(), Number(srcPort || 0)];
  const b: [string, number] = [String(dstIp).trim(), Number(dstPort || 0)];
  const aKey = `${a[0]}:${a[1]}`;
  const bKey = `${b[0]}:${b[1]}`;
  const [first, second] = aKey <= bKey ? [a, b] : [b, a];
  const proto = String(protocol).toUpperCase() === 'UDP' || Number(protocol) === 17 ? 'UDP' : 'TCP';
  return `${first[0]}:${first[1]}<->${second[0]}:${second[1]}|${proto}`;
}

export function getNetworkInterfacesInfo() {
  const ifaces = os.networkInterfaces();
  const allInterfaces: Array<Record<string, unknown>> = [];
  let activeWifi: Record<string, unknown> | null = null;

  for (const [name, entries] of Object.entries(ifaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family === 'IPv4') {
        const item = {
          name,
          interface: name,
          ipv4: entry.address,
          ip: entry.address,
          netmask: entry.netmask,
          mac: entry.mac,
          internal: entry.internal,
          speed_mbps: entry.internal ? 10000 : 1000,
        };
        allInterfaces.push(item);
        if (!entry.internal && !activeWifi) {
          activeWifi = item;
        }
      }
    }
  }

  if (!activeWifi) {
    activeWifi = allInterfaces[0] || {
      name: 'eth0',
      interface: 'eth0',
      ipv4: '127.0.0.1',
      ip: '127.0.0.1',
      netmask: '255.255.255.0',
      mac: '00:00:00:00:00:00',
      speed_mbps: 1000,
    };
  }

  return { active_wifi: activeWifi, all_interfaces: allInterfaces };
}
