import { test } from "node:test";
import assert from "node:assert/strict";
import {
  parseIpv4,
  formatIpv4,
  prefixToMask,
  maskToPrefix,
  classifyIpv4,
  calculateSubnet,
  ipInSubnet,
  splitSubnet,
} from "../src/subnet.js";

test("parse/format round-trips", () => {
  assert.equal(formatIpv4(parseIpv4("192.168.1.1")), "192.168.1.1");
  assert.equal(parseIpv4("0.0.0.0"), 0);
  assert.equal(parseIpv4("255.255.255.255"), 0xffffffff);
});

test("rejects malformed IPs", () => {
  for (const bad of ["256.0.0.1", "192.168.1", "192.168.1.1.1", "a.b.c.d", "010.0.0.1", "", "192.168.-1.1"]) {
    assert.throws(() => parseIpv4(bad), RangeError, bad);
  }
});

test("prefix <-> mask", () => {
  assert.equal(formatIpv4(prefixToMask(24)), "255.255.255.0");
  assert.equal(formatIpv4(prefixToMask(0)), "0.0.0.0");
  assert.equal(formatIpv4(prefixToMask(32)), "255.255.255.255");
  assert.equal(maskToPrefix("255.255.240.0"), 20);
  assert.throws(() => prefixToMask(33), RangeError);
  assert.throws(() => prefixToMask(-1), RangeError);
  assert.throws(() => maskToPrefix("255.0.255.0"), RangeError); // non-contiguous
});

test("/24 home network", () => {
  const r = calculateSubnet("192.168.1.10/24");
  assert.equal(r.cidr, "192.168.1.0/24");
  assert.equal(r.netmask, "255.255.255.0");
  assert.equal(r.wildcardMask, "0.0.0.255");
  assert.equal(r.broadcastAddress, "192.168.1.255");
  assert.equal(r.firstUsable, "192.168.1.1");
  assert.equal(r.lastUsable, "192.168.1.254");
  assert.equal(r.totalAddresses, 256);
  assert.equal(r.usableHosts, 254);
  assert.equal(r.classification.type, "private");
});

test("/16 and /8 host counts", () => {
  assert.equal(calculateSubnet("172.16.5.4/16").usableHosts, 65534);
  assert.equal(calculateSubnet("10.0.0.1/8").usableHosts, 16777214);
  assert.equal(calculateSubnet("10.0.0.1/8").broadcastAddress, "10.255.255.255");
});

test("non-octet boundary /20", () => {
  const r = calculateSubnet("192.168.35.7/20");
  assert.equal(r.networkAddress, "192.168.32.0");
  assert.equal(r.broadcastAddress, "192.168.47.255");
  assert.equal(r.netmask, "255.255.240.0");
});

test("/31 point-to-point and /32 single host (RFC 3021)", () => {
  const p2p = calculateSubnet("203.0.113.0/31");
  assert.equal(p2p.totalAddresses, 2);
  assert.equal(p2p.usableHosts, 2);
  assert.equal(p2p.firstUsable, "203.0.113.0");
  assert.equal(p2p.lastUsable, "203.0.113.1");
  const host = calculateSubnet("203.0.113.9/32");
  assert.equal(host.usableHosts, 1);
  assert.equal(host.networkAddress, "203.0.113.9");
  assert.equal(host.broadcastAddress, "203.0.113.9");
});

test("/0 covers everything", () => {
  const r = calculateSubnet("8.8.8.8/0");
  assert.equal(r.networkAddress, "0.0.0.0");
  assert.equal(r.broadcastAddress, "255.255.255.255");
  assert.equal(r.totalAddresses, 4294967296);
});

test("accepts dotted netmask form", () => {
  assert.equal(calculateSubnet("192.168.1.10/255.255.255.0").prefix, 24);
  assert.throws(() => calculateSubnet("192.168.1.10/255.0.255.0"), RangeError);
});

test("rejects bad CIDR input", () => {
  for (const bad of ["192.168.1.0", "192.168.1.0/33", "192.168.1.0/-1", "/24", "192.168.1.0/abc"]) {
    assert.throws(() => calculateSubnet(bad), RangeError, bad);
  }
});

test("flags network/broadcast addresses given as host IP", () => {
  assert.equal(calculateSubnet("192.168.1.0/24").ipIsNetworkAddress, true);
  assert.equal(calculateSubnet("192.168.1.255/24").ipIsBroadcastAddress, true);
  assert.equal(calculateSubnet("192.168.1.1/24").ipIsNetworkAddress, false);
});

test("classification: private, loopback, CGNAT, documentation, public", () => {
  assert.equal(classifyIpv4("10.1.2.3").type, "private");
  assert.equal(classifyIpv4("172.31.0.1").type, "private");
  assert.equal(classifyIpv4("172.32.0.1").type, "public"); // just outside 172.16/12
  assert.equal(classifyIpv4("127.0.0.1").type, "loopback");
  assert.equal(classifyIpv4("100.64.1.1").type, "shared-address-space");
  assert.equal(classifyIpv4("169.254.1.1").type, "link-local");
  assert.equal(classifyIpv4("203.0.113.10").type, "documentation");
  assert.equal(classifyIpv4("224.0.0.1").type, "multicast");
  assert.equal(classifyIpv4("8.8.8.8").isPublic, true);
  assert.equal(classifyIpv4("192.168.0.1").isPublic, false);
});

test("ipInSubnet for firewall-rule reading", () => {
  assert.equal(ipInSubnet("192.168.1.50", "192.168.1.0/24"), true);
  assert.equal(ipInSubnet("192.168.2.50", "192.168.1.0/24"), false);
  assert.equal(ipInSubnet("10.255.255.255", "10.0.0.0/8"), true);
});

test("splitSubnet carves a /24 into four /26s", () => {
  const parts = splitSubnet("192.168.1.0/24", 26);
  assert.deepEqual(
    parts.map((p) => p.cidr),
    ["192.168.1.0/26", "192.168.1.64/26", "192.168.1.128/26", "192.168.1.192/26"],
  );
  assert.equal(parts[0].usableHosts, 62);
  assert.throws(() => splitSubnet("192.168.1.0/24", 24), RangeError);
  assert.throws(() => splitSubnet("10.0.0.0/8", 24), RangeError); // over limit
});
