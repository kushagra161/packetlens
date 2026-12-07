// Protocol dissector: Ethernet, Linux SLL, ARP, IPv4, IPv6, ICMP, TCP, UDP, DNS, HTTP, TLS (SNI).
// Every field records the byte range it came from, so the UI can highlight it in the hex view.
import type { Frame } from "./reader";

export interface Field {
  label: string;
  start: number;
  end: number; // exclusive
  children?: Field[];
}

export interface TcpInfo {
  srcPort: number;
  dstPort: number;
  seq: number;
  ack: number;
  flags: number;
  window: number;
  payloadLen: number;
}

export interface Packet {
  no: number;
  ts: number; // seconds since first packet
  absTs: number;
  len: number;
  data: Uint8Array;
  src: string;
  dst: string;
  protocol: string; // highest protocol decoded
  info: string;
  tree: Field[];
  l4?: "tcp" | "udp" | "icmp";
  srcPort?: number;
  dstPort?: number;
  tcp?: TcpInfo;
  dns?: { id: number; response: boolean; rcode: number; names: string[]; answers: string[] };
  sni?: string;
  http?: string;
}

const TCP_FLAGS = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];
export const tcpFlagNames = (f: number) => TCP_FLAGS.filter((_, i) => f & (1 << i));

const hex = (n: number, w = 2) => "0x" + n.toString(16).padStart(w, "0");
const mac = (d: Uint8Array, o: number) => Array.from(d.subarray(o, o + 6), (x) => x.toString(16).padStart(2, "0")).join(":");
const ipv4 = (d: Uint8Array, o: number) => `${d[o]}.${d[o + 1]}.${d[o + 2]}.${d[o + 3]}`;

export function ipv6(d: Uint8Array, o: number): string {
  const parts: number[] = [];
  for (let i = 0; i < 8; i++) parts.push((d[o + 2 * i] << 8) | d[o + 2 * i + 1]);
  // compress the longest run of zero groups
  let best = -1, bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (parts[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && parts[j] === 0) j++;
    if (j - i > bestLen && j - i > 1) { best = i; bestLen = j - i; }
    i = j;
  }
  const h = parts.map((p) => p.toString(16));
  if (best < 0) return h.join(":");
  return h.slice(0, best).join(":") + "::" + h.slice(best + bestLen).join(":");
}

const u16 = (d: Uint8Array, o: number) => (d[o] << 8) | d[o + 1];
const u32 = (d: Uint8Array, o: number) => ((d[o] << 24) >>> 0) + (d[o + 1] << 16) + (d[o + 2] << 8) + d[o + 3];

const PORT_NAMES: Record<number, string> = {
  53: "DNS", 80: "HTTP", 443: "HTTPS", 22: "SSH", 123: "NTP", 67: "DHCP", 68: "DHCP", 5353: "mDNS", 3306: "MySQL", 6379: "Redis",
};

export function dissect(frame: Frame, no: number, t0: number): Packet {
  const d = frame.data;
  const p: Packet = { no, ts: frame.ts - t0, absTs: frame.ts, len: frame.origLen, data: d, src: "", dst: "", protocol: "Data", info: "", tree: [] };
  const frameNode: Field = { label: `Frame ${no}: ${frame.origLen} bytes on wire, ${d.length} captured`, start: 0, end: d.length };
  p.tree.push(frameNode);
  try {
    let off = 0;
    let etherType = -1;
    if (frame.linkType === 1 && d.length >= 14) {
      etherType = u16(d, 12);
      off = 14;
      p.src = mac(d, 6);
      p.dst = mac(d, 0);
      p.protocol = "Ethernet";
      const eth: Field = { label: `Ethernet II, ${mac(d, 6)} → ${mac(d, 0)}`, start: 0, end: 14, children: [
        { label: `Destination: ${mac(d, 0)}`, start: 0, end: 6 },
        { label: `Source: ${mac(d, 6)}`, start: 6, end: 12 },
        { label: `Type: ${hex(etherType, 4)}`, start: 12, end: 14 },
      ] };
      if (etherType === 0x8100 && d.length >= 18) { etherType = u16(d, 16); off = 18; eth.end = 18; eth.label += " (VLAN)"; }
      p.tree.push(eth);
    } else if (frame.linkType === 113 && d.length >= 16) {
      etherType = u16(d, 14);
      off = 16;
      p.tree.push({ label: "Linux cooked capture (SLL)", start: 0, end: 16 });
    } else if (frame.linkType === 276 && d.length >= 20) {
      etherType = u16(d, 0);
      off = 20;
      p.tree.push({ label: "Linux cooked capture v2 (SLL2)", start: 0, end: 20 });
    } else if (frame.linkType === 101 || frame.linkType === 228 || frame.linkType === 229) {
      etherType = (d[0] >> 4) === 6 ? 0x86dd : 0x0800;
    }

    if (etherType === 0x0806) return arp(p, d, off);
    if (etherType === 0x0800) return ipv4Layer(p, d, off);
    if (etherType === 0x86dd) return ipv6Layer(p, d, off);
    p.info = etherType >= 0 ? `EtherType ${hex(etherType, 4)}` : `Link type ${frame.linkType} not supported`;
  } catch {
    p.info = "[Malformed packet]";
  }
  return p;
}

function arp(p: Packet, d: Uint8Array, o: number): Packet {
  const op = u16(d, o + 6);
  const sip = ipv4(d, o + 14), tip = ipv4(d, o + 24);
  p.protocol = "ARP";
  p.info = op === 1 ? `Who has ${tip}? Tell ${sip}` : `${sip} is at ${mac(d, o + 8)}`;
  p.tree.push({ label: `Address Resolution Protocol (${op === 1 ? "request" : "reply"})`, start: o, end: o + 28, children: [
    { label: `Opcode: ${op === 1 ? "request (1)" : "reply (2)"}`, start: o + 6, end: o + 8 },
    { label: `Sender MAC: ${mac(d, o + 8)}`, start: o + 8, end: o + 14 },
    { label: `Sender IP: ${sip}`, start: o + 14, end: o + 18 },
    { label: `Target MAC: ${mac(d, o + 18)}`, start: o + 18, end: o + 24 },
    { label: `Target IP: ${tip}`, start: o + 24, end: o + 28 },
  ] });
  return p;
}

function ipv4Layer(p: Packet, d: Uint8Array, o: number): Packet {
  const ihl = (d[o] & 0x0f) * 4;
  const total = u16(d, o + 2);
  const ttl = d[o + 8];
  const proto = d[o + 9];
  p.src = ipv4(d, o + 12);
  p.dst = ipv4(d, o + 16);
  p.protocol = "IPv4";
  const fragOff = (u16(d, o + 6) & 0x1fff) * 8;
  const mf = (d[o + 6] & 0x20) !== 0;
  p.tree.push({ label: `Internet Protocol Version 4, ${p.src} → ${p.dst}`, start: o, end: o + ihl, children: [
    { label: `Header length: ${ihl} bytes`, start: o, end: o + 1 },
    { label: `Total length: ${total}`, start: o + 2, end: o + 4 },
    { label: `Identification: ${hex(u16(d, o + 4), 4)}`, start: o + 4, end: o + 6 },
    { label: `Flags: ${d[o + 6] & 0x40 ? "Don't fragment" : mf ? "More fragments" : "none"}, offset ${fragOff}`, start: o + 6, end: o + 8 },
    { label: `Time to live: ${ttl}`, start: o + 8, end: o + 9 },
    { label: `Protocol: ${proto === 6 ? "TCP" : proto === 17 ? "UDP" : proto === 1 ? "ICMP" : proto} (${proto})`, start: o + 9, end: o + 10 },
    { label: `Header checksum: ${hex(u16(d, o + 10), 4)}`, start: o + 10, end: o + 12 },
    { label: `Source: ${p.src}`, start: o + 12, end: o + 16 },
    { label: `Destination: ${p.dst}`, start: o + 16, end: o + 20 },
  ] });
  if (fragOff > 0) { p.info = `Fragmented IP packet (offset ${fragOff})`; return p; }
  const end = Math.min(d.length, o + (total || d.length - o));
  return transport(p, d, o + ihl, end, proto);
}

function ipv6Layer(p: Packet, d: Uint8Array, o: number): Packet {
  const payloadLen = u16(d, o + 4);
  const next = d[o + 6];
  p.src = ipv6(d, o + 8);
  p.dst = ipv6(d, o + 24);
  p.protocol = "IPv6";
  p.tree.push({ label: `Internet Protocol Version 6, ${p.src} → ${p.dst}`, start: o, end: o + 40, children: [
    { label: `Payload length: ${payloadLen}`, start: o + 4, end: o + 6 },
    { label: `Next header: ${next}`, start: o + 6, end: o + 7 },
    { label: `Hop limit: ${d[o + 7]}`, start: o + 7, end: o + 8 },
    { label: `Source: ${p.src}`, start: o + 8, end: o + 24 },
    { label: `Destination: ${p.dst}`, start: o + 24, end: o + 40 },
  ] });
  return transport(p, d, o + 40, Math.min(d.length, o + 40 + payloadLen), next === 58 ? 1 : next);
}

function transport(p: Packet, d: Uint8Array, o: number, end: number, proto: number): Packet {
  if (proto === 6) return tcp(p, d, o, end);
  if (proto === 17) return udp(p, d, o, end);
  if (proto === 1) {
    const type = d[o], code = d[o + 1];
    const names: Record<number, string> = { 0: "Echo reply", 3: "Destination unreachable", 8: "Echo request", 11: "Time exceeded", 128: "Echo request", 129: "Echo reply" };
    p.protocol = "ICMP";
    p.l4 = "icmp";
    const seq = type === 0 || type === 8 || type === 128 || type === 129 ? `, seq=${u16(d, o + 6)}` : "";
    p.info = `${names[type] ?? `Type ${type}`}${seq}${type === 3 ? ` (code ${code})` : ""}`;
    p.tree.push({ label: "Internet Control Message Protocol", start: o, end, children: [
      { label: `Type: ${type} (${names[type] ?? "other"})`, start: o, end: o + 1 },
      { label: `Code: ${code}`, start: o + 1, end: o + 2 },
    ] });
    return p;
  }
  p.info = `IP protocol ${proto}`;
  return p;
}

function tcp(p: Packet, d: Uint8Array, o: number, end: number): Packet {
  const sp = u16(d, o), dp = u16(d, o + 2);
  const seq = u32(d, o + 4), ack = u32(d, o + 8);
  const hl = (d[o + 12] >> 4) * 4;
  const flags = d[o + 13];
  const win = u16(d, o + 14);
  const payloadStart = o + hl;
  const payloadLen = Math.max(0, end - payloadStart);
  p.l4 = "tcp";
  p.srcPort = sp;
  p.dstPort = dp;
  p.protocol = "TCP";
  p.tcp = { srcPort: sp, dstPort: dp, seq, ack, flags, window: win, payloadLen };
  const fl = tcpFlagNames(flags).join(", ");
  p.info = `${sp} → ${dp} [${fl}] Seq=${seq} Ack=${ack} Win=${win} Len=${payloadLen}`;
  p.tree.push({ label: `Transmission Control Protocol, Src Port: ${sp}, Dst Port: ${dp}, Len: ${payloadLen}`, start: o, end: payloadStart, children: [
    { label: `Source port: ${sp}`, start: o, end: o + 2 },
    { label: `Destination port: ${dp}`, start: o + 2, end: o + 4 },
    { label: `Sequence number: ${seq}`, start: o + 4, end: o + 8 },
    { label: `Acknowledgment number: ${ack}`, start: o + 8, end: o + 12 },
    { label: `Header length: ${hl} bytes`, start: o + 12, end: o + 13 },
    { label: `Flags: ${hex(flags)} (${fl})`, start: o + 13, end: o + 14 },
    { label: `Window: ${win}`, start: o + 14, end: o + 16 },
    { label: `Checksum: ${hex(u16(d, o + 16), 4)}`, start: o + 16, end: o + 18 },
  ] });
  if (payloadLen > 0) application(p, d, payloadStart, end, sp, dp);
  return p;
}

function udp(p: Packet, d: Uint8Array, o: number, end: number): Packet {
  const sp = u16(d, o), dp = u16(d, o + 2), len = u16(d, o + 4);
  p.l4 = "udp";
  p.srcPort = sp;
  p.dstPort = dp;
  p.protocol = "UDP";
  p.info = `${sp} → ${dp} Len=${len - 8}`;
  p.tree.push({ label: `User Datagram Protocol, Src Port: ${sp}, Dst Port: ${dp}`, start: o, end: o + 8, children: [
    { label: `Source port: ${sp}`, start: o, end: o + 2 },
    { label: `Destination port: ${dp}`, start: o + 2, end: o + 4 },
    { label: `Length: ${len}`, start: o + 4, end: o + 6 },
    { label: `Checksum: ${hex(u16(d, o + 6), 4)}`, start: o + 6, end: o + 8 },
  ] });
  if (sp === 53 || dp === 53 || sp === 5353 || dp === 5353) dns(p, d, o + 8, end);
  else if (PORT_NAMES[sp] || PORT_NAMES[dp]) p.protocol = PORT_NAMES[sp] ?? PORT_NAMES[dp];
  return p;
}

function application(p: Packet, d: Uint8Array, o: number, end: number, sp: number, dp: number) {
  // TLS record: content type 22 (handshake) / 23 (application data), version 3.x
  if (d[o] >= 20 && d[o] <= 23 && d[o + 1] === 3 && end - o >= 5) return tls(p, d, o, end);
  const text = new TextDecoder("latin1").decode(d.subarray(o, Math.min(end, o + 200)));
  const line = text.split("\r\n")[0];
  if (/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) \S+ HTTP\/1\.[01]$/.test(line) || /^HTTP\/1\.[01] \d{3}/.test(line)) {
    p.protocol = "HTTP";
    p.http = line;
    p.info = line;
    const host = /\r\nHost: ([^\r]+)/i.exec(text)?.[1];
    p.tree.push({ label: "Hypertext Transfer Protocol", start: o, end, children: [
      { label: line, start: o, end: o + line.length },
      ...(host ? [{ label: `Host: ${host}`, start: o + text.indexOf("Host:"), end: o + text.indexOf("Host:") + 6 + host.length }] : []),
    ] });
    return;
  }
  if (sp === 53 || dp === 53) return dns(p, d, o + 2, end); // DNS over TCP has a 2-byte length prefix
  const name = PORT_NAMES[sp] ?? PORT_NAMES[dp];
  if (name) p.protocol = name;
}

function tls(p: Packet, d: Uint8Array, o: number, end: number) {
  const type = d[o];
  const recLen = u16(d, o + 3);
  const names: Record<number, string> = { 20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data" };
  p.protocol = "TLS";
  const node: Field = { label: `Transport Layer Security: ${names[type]}`, start: o, end: Math.min(end, o + 5 + recLen), children: [] };
  p.info = names[type];
  if (type === 22 && d[o + 5] === 1) {
    p.info = "Client Hello";
    // Walk to the extensions: hs header(4) + version(2) + random(32) + session id + ciphers + compression
    let q = o + 5 + 4 + 2 + 32;
    q += 1 + d[q];
    q += 2 + u16(d, q);
    q += 1 + d[q];
    const extEnd = q + 2 + u16(d, q);
    q += 2;
    while (q + 4 <= Math.min(extEnd, end)) {
      const et = u16(d, q), el = u16(d, q + 2);
      if (et === 0 && el > 5) {
        const nameLen = u16(d, q + 7);
        const sni = new TextDecoder().decode(d.subarray(q + 9, q + 9 + nameLen));
        p.sni = sni;
        p.info = `Client Hello (SNI=${sni})`;
        node.children!.push({ label: `Server Name Indication: ${sni}`, start: q, end: q + 4 + el });
      }
      q += 4 + el;
    }
  } else if (type === 22 && d[o + 5] === 2) p.info = "Server Hello";
  p.tree.push(node);
}

function readName(d: Uint8Array, base: number, o: number, end: number, depth = 0): [string, number] {
  const labels: string[] = [];
  let next = -1;
  while (o < end && depth < 10) {
    const len = d[o];
    if (len === 0) { o++; break; }
    if ((len & 0xc0) === 0xc0) {
      if (next < 0) next = o + 2;
      o = base + (((len & 0x3f) << 8) | d[o + 1]);
      depth++;
      continue;
    }
    labels.push(new TextDecoder().decode(d.subarray(o + 1, o + 1 + len)));
    o += 1 + len;
  }
  return [labels.join(".") || "<root>", next >= 0 ? next : o];
}

const RCODES = ["No error", "Format error", "Server failure", "No such name", "Not implemented", "Refused"];
const QTYPES: Record<number, string> = { 1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS" };

function dns(p: Packet, d: Uint8Array, o: number, end: number) {
  const id = u16(d, o), flags = u16(d, o + 2);
  const qd = u16(d, o + 4), an = u16(d, o + 6);
  const response = (flags & 0x8000) !== 0;
  const rcode = flags & 0x0f;
  p.protocol = "DNS";
  const node: Field = { label: `Domain Name System (${response ? "response" : "query"})`, start: o, end, children: [
    { label: `Transaction ID: ${hex(id, 4)}`, start: o, end: o + 2 },
    { label: `Flags: ${hex(flags, 4)}${response ? `, ${RCODES[rcode] ?? `rcode ${rcode}`}` : ""}`, start: o + 2, end: o + 4 },
  ] };
  const names: string[] = [], answers: string[] = [];
  let q = o + 12;
  let qtype = 1;
  for (let i = 0; i < qd && q < end; i++) {
    const s = q;
    const [name, nq] = readName(d, o, q, end);
    qtype = u16(d, nq);
    names.push(name);
    node.children!.push({ label: `Query: ${name} type ${QTYPES[qtype] ?? qtype}`, start: s, end: nq + 4 });
    q = nq + 4;
  }
  for (let i = 0; i < an && q < end; i++) {
    const s = q;
    const [name, nq] = readName(d, o, q, end);
    const type = u16(d, nq), rdlen = u16(d, nq + 8), rd = nq + 10;
    let value = `${rdlen} bytes`;
    if (type === 1 && rdlen === 4) value = ipv4(d, rd);
    else if (type === 28 && rdlen === 16) value = ipv6(d, rd);
    else if (type === 5) value = readName(d, o, rd, end)[0];
    answers.push(value);
    node.children!.push({ label: `Answer: ${name} ${QTYPES[type] ?? type} ${value}`, start: s, end: rd + rdlen });
    q = rd + rdlen;
  }
  p.dns = { id, response, rcode, names, answers };
  const t = QTYPES[qtype] ?? qtype;
  p.info = response
    ? `Standard query response ${hex(id, 4)} ${t} ${names[0] ?? ""}${rcode ? ` — ${RCODES[rcode] ?? rcode}` : answers.length ? ` → ${answers.join(", ")}` : ""}`
    : `Standard query ${hex(id, 4)} ${t} ${names[0] ?? ""}`;
  p.tree.push(node);
}
