# Subnet Calculator

A small, educational JavaScript IPv4 subnet calculator — the CIDR maths every
network/security student needs, with the "is this address even public?" check
that matters when you read logs and firewall rules.

Built in public by [MH Jubayer](https://github.com/mhjubayerofficial) while
studying Computer Network and Protocol Technology and building a career in
cybersecurity.

## What it does

- **Subnet breakdown** — network, broadcast, netmask, wildcard mask, usable
  range, total addresses and usable hosts for any `a.b.c.d/prefix`
  (dotted netmasks like `/255.255.255.0` work too)
- **Address classification** — private (RFC 1918), loopback, link-local,
  CGNAT shared space, multicast, documentation/TEST-NET, or public, with a
  plain-English note for each. Useful when a log shows a "source IP" that
  could never be a real internet host
- **Membership check** — `ipInSubnet(ip, cidr)` for reading firewall rules
- **Subnet splitting** — carve a network into smaller subnets, with a safety
  cap so a typo can't generate millions of rows
- Correct edge cases: `/31` point-to-point links (RFC 3021), `/32` single
  host, `/0`, non-contiguous mask rejection, leading-zero rejection

## Privacy & ethics

- Runs **100% offline** in your browser or Node — nothing is uploaded
- It only does maths on addresses you type. It never scans, pings, or looks
  up anyone's network

## Browser demo

Open `index.html` locally (or the GitHub Pages demo once published), type a
CIDR like `192.168.1.10/24`, and calculate.

## Usage

```js
import { calculateSubnet, classifyIpv4, ipInSubnet, splitSubnet } from "./src/subnet.js";

calculateSubnet("192.168.1.10/24");
// { cidr: "192.168.1.0/24", broadcastAddress: "192.168.1.255",
//   usableHosts: 254, classification: { type: "private", ... }, ... }

classifyIpv4("203.0.113.10").type;          // "documentation"
ipInSubnet("192.168.1.50", "192.168.1.0/24"); // true
splitSubnet("192.168.1.0/24", 26).length;    // 4
```

## Run the tests

```bash
npm test
```

## Roadmap

- [x] CIDR breakdown + classification + splitting, tested
- [ ] Browser demo on GitHub Pages
- [ ] IPv6 basics (prefix, expansion/compression)
- [ ] "Explain this firewall rule" mode

## License

MIT
