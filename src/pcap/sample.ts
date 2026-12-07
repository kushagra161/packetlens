// Builds a realistic sample capture byte-by-byte (valid Ethernet/IPv4/TCP/UDP headers and IP checksums):
// a laptop resolves api.github.com, opens a TLS connection (with one lost packet that gets retransmitted),
// fetches a page over plain HTTP, pings the gateway, and looks up a name that does not exist.
import { writePcap } from "./reader";

const CLIENT_MAC = [0x3c, 0x22, 0xfb, 0x41, 0x9a, 0x10];
const ROUTER_MAC = [0x00, 0x1d, 0xaa, 0x7c, 0x02, 0x01];
const CLIENT = [192, 168, 1, 42];
const ROUTER = [192, 168, 1, 1];
const DNS_SERVER = [1, 1, 1, 1];
const GITHUB = [140, 82, 112, 6];
const EXAMPLE = [93, 184, 215, 14];

const be16 = (n: number) => [(n >> 8) & 255, n & 255];
const be32 = (n: number) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
const ascii = (s: string) => Array.from(s, (c) => c.charCodeAt(0));

function checksum(bytes: number[]): number {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) sum += (bytes[i] << 8) + (bytes[i + 1] ?? 0);
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return ~sum & 0xffff;
}

let ipId = 0x1c46;
function ip(src: number[], dst: number[], proto: number, payload: number[], ttl = 64): number[] {
  const h = [0x45, 0, ...be16(20 + payload.length), ...be16(ipId++ & 0xffff), 0x40, 0, ttl, proto, 0, 0, ...src, ...dst];
  const c = checksum(h);
  h[10] = c >> 8;
  h[11] = c & 255;
  return [...h, ...payload];
}

const eth = (fromClient: boolean, type: number, payload: number[]) =>
  new Uint8Array([...(fromClient ? ROUTER_MAC : CLIENT_MAC), ...(fromClient ? CLIENT_MAC : ROUTER_MAC), ...be16(type), ...payload]);

function tcpSeg(sp: number, dp: number, seq: number, ack: number, flags: number, payload: number[] = [], win = 64240) {
  return [...be16(sp), ...be16(dp), ...be32(seq), ...be32(ack), 0x50, flags, ...be16(win), 0, 0, 0, 0, ...payload];
}
const udpDgram = (sp: number, dp: number, payload: number[]) => [...be16(sp), ...be16(dp), ...be16(8 + payload.length), 0, 0, ...payload];

function dnsName(name: string) {
  return [...name.split(".").flatMap((l) => [l.length, ...ascii(l)]), 0];
}
function dnsQuery(id: number, name: string) {
  return [...be16(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, ...dnsName(name), 0, 1, 0, 1];
}
function dnsResponse(id: number, name: string, answer: number[] | null) {
  const flags = answer ? [0x81, 0x80] : [0x81, 0x83]; // rcode 3 = NXDOMAIN
  const an = answer ? [0xc0, 0x0c, 0, 1, 0, 1, ...be32(60), 0, 4, ...answer] : [];
  return [...be16(id), ...flags, 0, 1, 0, answer ? 1 : 0, 0, 0, 0, 0, ...dnsName(name), 0, 1, 0, 1, ...an];
}

function clientHello(sni: string): number[] {
  const name = ascii(sni);
  const sniExt = [0, 0, ...be16(name.length + 5), ...be16(name.length + 3), 0, ...be16(name.length), ...name];
  const exts = [...sniExt, 0x00, 0x2b, 0, 3, 2, 0x03, 0x04]; // + supported_versions: TLS 1.3
  const random = Array.from({ length: 32 }, (_, i) => (i * 37 + 11) & 255);
  const body = [0x03, 0x03, ...random, 0, 0, 2, 0x13, 0x01, 1, 0, ...be16(exts.length), ...exts];
  const hs = [1, 0, ...be16(body.length), ...body];
  return [0x16, 0x03, 0x01, ...be16(hs.length), ...hs];
}
const tlsRecord = (type: number, len: number) => [type, 0x03, 0x03, ...be16(len), ...Array.from({ length: len }, (_, i) => (i * 131 + 7) & 255)];

export function buildSampleCapture(): ArrayBuffer {
  const frames: { ts: number; data: Uint8Array }[] = [];
  let t = 1765094400.0; // 2025-12-07
  const add = (dt: number, data: Uint8Array) => { t += dt; frames.push({ ts: t, data }); };
  const c2s = (dst: number[], proto: number, payload: number[]) => eth(true, 0x0800, ip(CLIENT, dst, proto, payload));
  const s2c = (src: number[], proto: number, payload: number[], ttl = 52) => eth(false, 0x0800, ip(src, CLIENT, proto, payload, ttl));

  // ARP for the gateway
  add(0, new Uint8Array([...Array(6).fill(0xff), ...CLIENT_MAC, 0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1, ...CLIENT_MAC, ...CLIENT, ...Array(6).fill(0), ...ROUTER]));
  add(0.0012, eth(false, 0x0806, [0, 1, 8, 0, 6, 4, 0, 2, ...ROUTER_MAC, ...ROUTER, ...CLIENT_MAC, ...CLIENT]));

  // DNS: api.github.com
  add(0.004, c2s(DNS_SERVER, 17, udpDgram(53122, 53, dnsQuery(0x3a7f, "api.github.com"))));
  add(0.0183, s2c(DNS_SERVER, 17, udpDgram(53, 53122, dnsResponse(0x3a7f, "api.github.com", GITHUB))));

  // TCP + TLS to GitHub, with one lost server segment
  const cp = 51514, cs = 2917345012, ss = 1309771140;
  add(0.0011, c2s(GITHUB, 6, tcpSeg(cp, 443, cs, 0, 0x02)));
  add(0.0382, s2c(GITHUB, 6, tcpSeg(443, cp, ss, cs + 1, 0x12, [], 65535)));
  add(0.0002, c2s(GITHUB, 6, tcpSeg(cp, 443, cs + 1, ss + 1, 0x10)));
  const hello = clientHello("api.github.com");
  add(0.0009, c2s(GITHUB, 6, tcpSeg(cp, 443, cs + 1, ss + 1, 0x18, hello)));
  let cseq = cs + 1 + hello.length;
  const sh = tlsRecord(22, 1200);
  add(0.0391, s2c(GITHUB, 6, tcpSeg(443, cp, ss + 1, cseq, 0x10, sh, 65535)));
  const sAck = ss + 1 + sh.length;
  add(0.0004, c2s(GITHUB, 6, tcpSeg(cp, 443, cseq, sAck, 0x10)));
  // The client's request is lost in the network: no ACK arrives, so after the ~200 ms
  // retransmission timeout (RTO) the client sends the exact same bytes again.
  const appData = tlsRecord(23, 517);
  add(0.0021, c2s(GITHUB, 6, tcpSeg(cp, 443, cseq, sAck, 0x18, appData)));
  add(0.2047, c2s(GITHUB, 6, tcpSeg(cp, 443, cseq, sAck, 0x18, appData)));
  cseq += appData.length;
  const resp = tlsRecord(23, 1380);
  add(0.0462, s2c(GITHUB, 6, tcpSeg(443, cp, sAck, cseq, 0x18, resp, 65535)));
  const sEnd = sAck + resp.length;
  add(0.0003, c2s(GITHUB, 6, tcpSeg(cp, 443, cseq, sEnd, 0x10)));

  // Plain HTTP to example.com
  add(0.31, c2s(DNS_SERVER, 17, udpDgram(53123, 53, dnsQuery(0x51c2, "example.com"))));
  add(0.0214, s2c(DNS_SERVER, 17, udpDgram(53, 53123, dnsResponse(0x51c2, "example.com", EXAMPLE))));
  const hp = 51530, hcs = 7841123, hss = 99887766;
  add(0.0008, c2s(EXAMPLE, 6, tcpSeg(hp, 80, hcs, 0, 0x02)));
  add(0.1124, s2c(EXAMPLE, 6, tcpSeg(80, hp, hss, hcs + 1, 0x12, [], 65535), 55));
  add(0.0002, c2s(EXAMPLE, 6, tcpSeg(hp, 80, hcs + 1, hss + 1, 0x10)));
  const get = ascii("GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n");
  add(0.0004, c2s(EXAMPLE, 6, tcpSeg(hp, 80, hcs + 1, hss + 1, 0x18, get)));
  const ok = ascii("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Length: 1256\r\n\r\n<!doctype html><html><head><title>Example Domain</title></head></html>");
  add(0.1131, s2c(EXAMPLE, 6, tcpSeg(80, hp, hss + 1, hcs + 1 + get.length, 0x18, ok, 65535), 55));
  add(0.0002, c2s(EXAMPLE, 6, tcpSeg(hp, 80, hcs + 1 + get.length, hss + 1 + ok.length, 0x11)));
  add(0.1129, s2c(EXAMPLE, 6, tcpSeg(80, hp, hss + 1 + ok.length, hcs + 2 + get.length, 0x11, [], 65535), 55));
  add(0.0001, c2s(EXAMPLE, 6, tcpSeg(hp, 80, hcs + 2 + get.length, hss + 2 + ok.length, 0x10)));

  // Ping the gateway
  for (let i = 1; i <= 2; i++) {
    const echo = [8, 0, 0, 0, 0x12, 0x34, ...be16(i), ...ascii("packetlens-ping!")];
    const c = checksum(echo); echo[2] = c >> 8; echo[3] = c & 255;
    add(0.5, eth(true, 0x0800, ip(CLIENT, ROUTER, 1, echo)));
    const reply = [0, 0, 0, 0, ...echo.slice(4)];
    const r = checksum(reply); reply[2] = r >> 8; reply[3] = r & 255;
    add(0.0021, eth(false, 0x0800, ip(ROUTER, CLIENT, 1, reply, 64)));
  }

  // A lookup for a name that doesn't exist, answered slowly
  add(0.4, c2s(DNS_SERVER, 17, udpDgram(53140, 53, dnsQuery(0x7e01, "intranet.corp.local"))));
  add(0.2871, s2c(DNS_SERVER, 17, udpDgram(53, 53140, dnsResponse(0x7e01, "intranet.corp.local", null))));

  // A connection to a closed port gets reset
  add(0.21, c2s(GITHUB, 6, tcpSeg(51544, 8443, 5551212, 0, 0x02)));
  add(0.0379, s2c(GITHUB, 6, tcpSeg(8443, 51544, 0, 5551213, 0x14, [], 0)));

  frames.sort((a, b) => a.ts - b.ts);
  return writePcap(frames);
}
