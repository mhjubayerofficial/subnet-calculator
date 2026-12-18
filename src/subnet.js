// Subnet Calculator — defensive/educational IPv4 CIDR maths.
// Pure functions, no network access: nothing is scanned or looked up.

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/** Parse a dotted-quad IPv4 string into an unsigned 32-bit integer. */
export function parseIpv4(ip) {
  if (typeof ip !== "string") throw new TypeError("IP address must be a string");
  const match = IPV4_RE.exec(ip.trim());
  if (!match) throw new RangeError(`Invalid IPv4 address: ${ip}`);
  let value = 0;
  for (let i = 1; i <= 4; i++) {
    const octet = match[i];
    // Reject leading zeros ("010") — other tools may read them as octal.
    if (octet.length > 1 && octet.startsWith("0")) {
      throw new RangeError(`Invalid IPv4 address (leading zero): ${ip}`);
    }
    const n = Number(octet);
    if (n > 255) throw new RangeError(`Invalid IPv4 address (octet > 255): ${ip}`);
    value = value * 256 + n;
  }
  return value >>> 0;
}

/** Format an unsigned 32-bit integer as a dotted-quad IPv4 string. */
export function formatIpv4(value) {
  const v = value >>> 0;
  return [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].join(".");
}

/** Netmask integer for a prefix length 0–32. */
export function prefixToMask(prefix) {
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new RangeError(`Invalid prefix length: ${prefix} (expected 0–32)`);
  }
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

/** Prefix length for a dotted netmask; rejects non-contiguous masks. */
export function maskToPrefix(mask) {
  const value = typeof mask === "string" ? parseIpv4(mask) : mask >>> 0;
  let prefix = 0;
  let seenZero = false;
  for (let bit = 31; bit >= 0; bit--) {
    if ((value >>> bit) & 1) {
      if (seenZero) throw new RangeError(`Non-contiguous netmask: ${formatIpv4(value)}`);
      prefix++;
    } else {
      seenZero = true;
    }
  }
  return prefix;
}

// Special-purpose ranges (RFC 6890 / IANA registry), most specific first.
const SPECIAL_RANGES = [
  ["0.0.0.0/8", "software", "'This host on this network' (RFC 1122) — not a real source address"],
  ["10.0.0.0/8", "private", "Private network (RFC 1918) — internal only, not routed on the internet"],
  ["100.64.0.0/10", "shared-address-space", "CGNAT shared address space (RFC 6598) — carrier-grade NAT, not a public host"],
  ["127.0.0.0/8", "loopback", "Loopback (RFC 1122) — traffic to your own machine"],
  ["169.254.0.0/16", "link-local", "Link-local (RFC 3927) — often means DHCP failed and the device self-assigned an address"],
  ["172.16.0.0/12", "private", "Private network (RFC 1918) — internal only, not routed on the internet"],
  ["192.0.2.0/24", "documentation", "TEST-NET-1 documentation range (RFC 5737) — safe example data, never a real host"],
  ["192.88.99.0/24", "reserved", "Former 6to4 relay anycast (deprecated, RFC 7526)"],
  ["192.168.0.0/16", "private", "Private network (RFC 1918) — internal only, not routed on the internet"],
  ["198.51.100.0/24", "documentation", "TEST-NET-2 documentation range (RFC 5737) — safe example data, never a real host"],
  ["198.18.0.0/15", "benchmarking", "Benchmarking range (RFC 2544)"],
  ["203.0.113.0/24", "documentation", "TEST-NET-3 documentation range (RFC 5737) — safe example data, never a real host"],
  ["224.0.0.0/4", "multicast", "Multicast (RFC 5771) — one-to-many group traffic, not a single host"],
  ["240.0.0.0/4", "reserved", "Reserved for future use (RFC 1112)"],
  ["255.255.255.255/32", "broadcast", "Limited broadcast — every host on the local network"],
].map(([cidr, type, note]) => {
  const [ip, prefix] = cidr.split("/");
  const mask = prefixToMask(Number(prefix));
  return { network: (parseIpv4(ip) & mask) >>> 0, mask, type, note };
});

/** Classify an IPv4 address: private, loopback, documentation, public, … */
export function classifyIpv4(ip) {
  const value = typeof ip === "string" ? parseIpv4(ip) : ip >>> 0;
  for (const range of SPECIAL_RANGES) {
    if (((value & range.mask) >>> 0) === range.network) {
      return { type: range.type, isPublic: false, note: range.note };
    }
  }
  return { type: "public", isPublic: true, note: "Public address — routable on the internet" };
}

/**
 * Full subnet breakdown for "a.b.c.d/prefix" (a dotted netmask like
 * "a.b.c.d/255.255.255.0" is also accepted).
 */
export function calculateSubnet(cidr) {
  if (typeof cidr !== "string") throw new TypeError("CIDR must be a string");
  const parts = cidr.trim().split("/");
  if (parts.length !== 2) throw new RangeError(`Expected CIDR notation like 192.168.1.0/24, got: ${cidr}`);
  const ip = parseIpv4(parts[0]);
  const prefix = /^\d{1,2}$/.test(parts[1].trim())
    ? Number(parts[1])
    : maskToPrefix(parts[1].trim());
  const mask = prefixToMask(prefix); // also validates prefix range
  const wildcard = (~mask) >>> 0;
  const network = (ip & mask) >>> 0;
  const broadcast = (network | wildcard) >>> 0;
  const totalAddresses = 2 ** (32 - prefix);
  // /31 point-to-point links use both addresses (RFC 3021); /32 is one host.
  const usableHosts = prefix >= 31 ? totalAddresses : totalAddresses - 2;
  const firstUsable = prefix >= 31 ? network : network + 1;
  const lastUsable = prefix >= 31 ? broadcast : broadcast - 1;

  return {
    input: cidr.trim(),
    ip: formatIpv4(ip),
    prefix,
    cidr: `${formatIpv4(network)}/${prefix}`,
    netmask: formatIpv4(mask),
    wildcardMask: formatIpv4(wildcard),
    networkAddress: formatIpv4(network),
    broadcastAddress: formatIpv4(broadcast),
    firstUsable: formatIpv4(firstUsable),
    lastUsable: formatIpv4(lastUsable),
    totalAddresses,
    usableHosts,
    hostBits: 32 - prefix,
    ipIsNetworkAddress: ip === network,
    ipIsBroadcastAddress: ip === broadcast && prefix < 31,
    classification: classifyIpv4(ip),
  };
}

/** Is `ip` inside the subnet `cidr`? Handy when reading firewall rules. */
export function ipInSubnet(ip, cidr) {
  const value = parseIpv4(ip);
  const { networkAddress, prefix } = calculateSubnet(cidr);
  const mask = prefixToMask(prefix);
  return ((value & mask) >>> 0) === parseIpv4(networkAddress);
}

/**
 * Split a subnet into smaller subnets of `newPrefix` length.
 * Capped so a /8 → /24 typo cannot allocate millions of rows.
 */
export function splitSubnet(cidr, newPrefix, { limit = 256 } = {}) {
  const base = calculateSubnet(cidr);
  if (!Number.isInteger(newPrefix) || newPrefix <= base.prefix || newPrefix > 32) {
    throw new RangeError(`New prefix must be between ${base.prefix + 1} and 32, got: ${newPrefix}`);
  }
  const count = 2 ** (newPrefix - base.prefix);
  if (count > limit) {
    throw new RangeError(`Splitting ${base.cidr} into /${newPrefix} gives ${count} subnets (limit ${limit})`);
  }
  const size = 2 ** (32 - newPrefix);
  const start = parseIpv4(base.networkAddress);
  return Array.from({ length: count }, (_, i) =>
    calculateSubnet(`${formatIpv4((start + i * size) >>> 0)}/${newPrefix}`),
  );
}
