import { calculateSubnet } from "./src/subnet.js";

const input = document.getElementById("cidr");
const out = document.getElementById("out");

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function render() {
  try {
    const r = calculateSubnet(input.value);
    const rows = [
      ["CIDR", r.cidr],
      ["Netmask", r.netmask],
      ["Wildcard mask", r.wildcardMask],
      ["Network address", r.networkAddress],
      ["Broadcast address", r.broadcastAddress],
      ["Usable range", `${r.firstUsable} – ${r.lastUsable}`],
      ["Total addresses", r.totalAddresses.toLocaleString("en-US")],
      ["Usable hosts", r.usableHosts.toLocaleString("en-US")],
      ["Address type", `${r.classification.type} — ${r.classification.note}`],
    ];
    if (r.ipIsNetworkAddress) rows.push(["⚠️ Note", "That IP is the network address itself — hosts can't use it (except /31, /32)."]);
    if (r.ipIsBroadcastAddress) rows.push(["⚠️ Note", "That IP is the broadcast address — hosts can't use it."]);
    out.innerHTML = "<table>" + rows.map(([k, v]) =>
      `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join("") + "</table>";
  } catch (err) {
    out.innerHTML = `<p class="error">${esc(err.message)}</p>`;
  }
}

document.getElementById("go").addEventListener("click", render);
input.addEventListener("keydown", (e) => { if (e.key === "Enter") render(); });
render();
