// Turns a list of packets into conversations and "insights" (like Wireshark's Expert Info):
// handshake RTT, retransmissions, resets, zero windows, DNS failures, slow DNS.
import type { Packet } from "./dissect";

export interface Conversation {
  id: string;
  proto: "TCP" | "UDP";
  client: string; // "ip:port"
  server: string;
  label: string; // application protocol / hostname
  packets: number[]; // packet numbers
  bytes: number;
  start: number;
  end: number;
  handshakeRtt?: number; // seconds, SYN → SYN/ACK
  retransmissions: number;
  resets: number;
}

export type Severity = "error" | "warning" | "note";
export interface Insight {
  severity: Severity;
  title: string;
  detail: string;
  packet: number;
}

export interface Analysis {
  conversations: Conversation[];
  byPacket: Map<number, string>; // packet no → conversation id
  insights: Insight[];
  retransmitted: Set<number>;
  hostnames: Map<string, string>; // ip → hostname learned from DNS
  stats: { packets: number; bytes: number; duration: number; protocols: [string, number][] };
}

const ep = (ip: string, port?: number) => (ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`);

export function analyze(packets: Packet[]): Analysis {
  const convs = new Map<string, Conversation>();
  const byPacket = new Map<number, string>();
  const insights: Insight[] = [];
  const retransmitted = new Set<number>();
  const hostnames = new Map<string, string>();
  const protoCount = new Map<string, number>();
  const highestSeq = new Map<string, number>(); // per direction: highest seq+len seen
  const synTime = new Map<string, number>();
  const dnsQueries = new Map<number, Packet>();

  for (const p of packets) {
    protoCount.set(p.protocol, (protoCount.get(p.protocol) ?? 0) + 1);

    if (p.dns) {
      if (!p.dns.response) dnsQueries.set(p.dns.id, p);
      else {
        const q = dnsQueries.get(p.dns.id);
        p.dns.answers.forEach((a) => /^[\d.:a-f]+$/.test(a) && p.dns!.names[0] && hostnames.set(a, p.dns!.names[0]));
        if (p.dns.rcode === 3)
          insights.push({ severity: "warning", title: "DNS name not found", detail: `${p.dns.names[0]} does not exist (NXDOMAIN)`, packet: p.no });
        else if (p.dns.rcode !== 0)
          insights.push({ severity: "error", title: "DNS lookup failed", detail: `${p.dns.names[0]} returned error code ${p.dns.rcode}`, packet: p.no });
        if (q && p.ts - q.ts > 0.2)
          insights.push({ severity: "warning", title: "Slow DNS response", detail: `${p.dns.names[0]} took ${Math.round((p.ts - q.ts) * 1000)} ms`, packet: p.no });
      }
    }

    if ((p.l4 !== "tcp" && p.l4 !== "udp") || p.srcPort === undefined || p.dstPort === undefined) continue;
    const a = ep(p.src, p.srcPort), b = ep(p.dst, p.dstPort);
    const id = `${p.l4}:${[a, b].sort().join("|")}`;
    let c = convs.get(id);
    if (!c) {
      // The initiator is the client: SYN sender for TCP, first sender for UDP.
      const isSynAck = p.tcp && (p.tcp.flags & 0x12) === 0x12;
      c = {
        id, proto: p.l4 === "tcp" ? "TCP" : "UDP",
        client: isSynAck ? b : a, server: isSynAck ? a : b,
        label: "", packets: [], bytes: 0, start: p.ts, end: p.ts, retransmissions: 0, resets: 0,
      };
      convs.set(id, c);
    }
    c.packets.push(p.no);
    c.bytes += p.len;
    c.end = p.ts;
    byPacket.set(p.no, id);
    if (!c.label && ["HTTP", "TLS", "DNS", "HTTPS", "SSH"].includes(p.protocol)) c.label = p.protocol;
    if (p.sni) c.label = `TLS · ${p.sni}`;
    if (p.http && !p.http.startsWith("HTTP/")) c.label = `HTTP · ${p.http.split(" ").slice(0, 2).join(" ")}`;

    const t = p.tcp;
    if (!t) continue;
    const dir = `${id}>${a}`;
    if ((t.flags & 0x12) === 0x02) synTime.set(id, p.ts);
    if ((t.flags & 0x12) === 0x12 && synTime.has(id) && c.handshakeRtt === undefined) {
      c.handshakeRtt = p.ts - synTime.get(id)!;
      if (c.handshakeRtt > 0.3)
        insights.push({ severity: "warning", title: "Slow TCP handshake", detail: `${c.server} answered SYN after ${Math.round(c.handshakeRtt * 1000)} ms`, packet: p.no });
    }
    if (t.flags & 0x04) {
      c.resets++;
      insights.push({ severity: "error", title: "Connection reset", detail: `${a} reset the connection to ${b}`, packet: p.no });
    }
    if (t.window === 0 && !(t.flags & 0x04))
      insights.push({ severity: "warning", title: "Zero window", detail: `${a} told the peer to stop sending (receive buffer full)`, packet: p.no });
    if (t.payloadLen > 0) {
      const endSeq = (t.seq + t.payloadLen) >>> 0;
      const hi = highestSeq.get(dir);
      if (hi !== undefined && ((hi - endSeq) | 0) >= 0) {
        retransmitted.add(p.no);
        c.retransmissions++;
        insights.push({ severity: "warning", title: "TCP retransmission", detail: `${a} resent ${t.payloadLen} bytes (seq ${t.seq}) — the earlier copy was likely lost`, packet: p.no });
      } else highestSeq.set(dir, endSeq);
    }
  }

  for (const c of convs.values()) {
    const ip = c.server.replace(/^\[?([^\]]+?)\]?:\d+$/, "$1");
    const host = hostnames.get(ip);
    if (host && !c.label.includes(host)) c.label = c.label ? `${c.label} (${host})` : host;
    if (!c.label) c.label = `${c.proto} ${c.server.split(":").pop()}`;
  }

  const order: Record<Severity, number> = { error: 0, warning: 1, note: 2 };
  insights.sort((x, y) => order[x.severity] - order[y.severity] || x.packet - y.packet);
  const total = packets.reduce((s, p) => s + p.len, 0);
  return {
    conversations: [...convs.values()].sort((x, y) => y.bytes - x.bytes),
    byPacket, insights, retransmitted, hostnames,
    stats: {
      packets: packets.length,
      bytes: total,
      duration: packets.length ? packets[packets.length - 1].ts : 0,
      protocols: [...protoCount.entries()].sort((x, y) => y[1] - x[1]),
    },
  };
}

// Small display-filter language: "tcp", "dns", "port 443", "ip 10.0.0.1", "retrans", or free text.
export function matchesFilter(p: Packet, filter: string, retrans: Set<number>): boolean {
  const f = filter.trim().toLowerCase();
  if (!f) return true;
  return f.split(/\s+and\s+/).every((term) => {
    const [k, v] = term.split(/\s+/);
    if (k === "port" && v) return p.srcPort === +v || p.dstPort === +v;
    if ((k === "ip" || k === "host") && v) return p.src === v || p.dst === v;
    if (k === "retrans") return retrans.has(p.no);
    if (["tcp", "udp", "icmp"].includes(k) && !v) return p.l4 === k;
    if (["dns", "http", "tls", "arp", "ipv6"].includes(k) && !v) return p.protocol.toLowerCase() === k || (k === "ipv6" && p.src.includes(":"));
    return `${p.src} ${p.dst} ${p.protocol} ${p.info}`.toLowerCase().includes(term);
  });
}
