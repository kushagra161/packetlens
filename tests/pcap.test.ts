import { describe, expect, it } from "vitest";
import { readCapture, writePcap, CaptureError } from "../src/pcap/reader";
import { dissect, ipv6 } from "../src/pcap/dissect";
import { analyze, matchesFilter } from "../src/pcap/analyze";
import { buildSampleCapture } from "../src/pcap/sample";

const load = (buf: ArrayBuffer) => {
  const frames = readCapture(buf);
  return frames.map((f, i) => dissect(f, i + 1, frames[0].ts));
};

describe("reader", () => {
  it("rejects files that are not captures", () => {
    expect(() => readCapture(new TextEncoder().encode("hello, this is not a pcap file at all").buffer)).toThrow(CaptureError);
  });

  it("round-trips classic pcap", () => {
    const data = new Uint8Array([1, 2, 3, 4]);
    const frames = readCapture(writePcap([{ ts: 100.25, data }]));
    expect(frames).toHaveLength(1);
    expect(frames[0].ts).toBeCloseTo(100.25, 5);
    expect(Array.from(frames[0].data)).toEqual([1, 2, 3, 4]);
  });

  it("reads pcapng with a nanosecond interface", () => {
    // SHB + IDB (if_tsresol=9) + one EPB with 4 bytes
    const blocks: number[] = [];
    const u32 = (n: number) => [n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255];
    const u16 = (n: number) => [n & 255, (n >> 8) & 255];
    blocks.push(...u32(0x0a0d0d0a), ...u32(28), ...u32(0x1a2b3c4d), ...u16(1), ...u16(0), ...u32(0xffffffff), ...u32(0xffffffff), ...u32(28));
    blocks.push(...u32(1), ...u32(32), ...u16(1), ...u16(0), ...u32(65535), ...u16(9), ...u16(1), 9, 0, 0, 0, ...u16(0), ...u16(0), ...u32(32));
    const ns = 5_500_000_000; // 5.5 s
    blocks.push(...u32(6), ...u32(36), ...u32(0), ...u32(Math.floor(ns / 2 ** 32)), ...u32(ns % 2 ** 32), ...u32(4), ...u32(4), 9, 8, 7, 6, ...u32(36));
    const frames = readCapture(new Uint8Array(blocks).buffer);
    expect(frames).toHaveLength(1);
    expect(frames[0].ts).toBeCloseTo(5.5, 6);
    expect(frames[0].linkType).toBe(1);
  });
});

describe("dissector + analysis on the sample capture", () => {
  const packets = load(buildSampleCapture());
  const a = analyze(packets);

  it("decodes ARP, DNS, TCP, TLS SNI, HTTP and ICMP", () => {
    const protos = new Set(packets.map((p) => p.protocol));
    for (const p of ["ARP", "DNS", "TCP", "TLS", "HTTP", "ICMP"]) expect(protos).toContain(p);
    expect(packets.find((p) => p.sni)?.sni).toBe("api.github.com");
    expect(packets.find((p) => p.http?.startsWith("GET"))?.http).toBe("GET / HTTP/1.1");
    const dnsAnswer = packets.find((p) => p.dns?.response && p.dns.answers.length);
    expect(dnsAnswer?.dns?.answers[0]).toBe("140.82.112.6");
  });

  it("every field's byte range lies inside the packet", () => {
    const walk = (fs: { start: number; end: number; children?: unknown[] }[], len: number): void =>
      fs.forEach((f) => {
        expect(f.start).toBeGreaterThanOrEqual(0);
        expect(f.end).toBeLessThanOrEqual(len);
        expect(f.end).toBeGreaterThan(f.start);
        if (f.children) walk(f.children as typeof fs, len);
      });
    packets.forEach((p) => walk(p.tree, p.data.length));
  });

  it("finds conversations, names them from DNS/SNI and measures handshake RTT", () => {
    const gh = a.conversations.find((c) => c.server === "140.82.112.6:443")!;
    expect(gh.client).toBe("192.168.1.42:51514");
    expect(gh.label).toContain("api.github.com");
    expect(gh.handshakeRtt).toBeCloseTo(0.0382, 3);
    const http = a.conversations.find((c) => c.server === "93.184.215.14:80")!;
    expect(http.label).toContain("HTTP");
  });

  it("raises insights for retransmission, NXDOMAIN, slow DNS and reset", () => {
    const titles = a.insights.map((i) => i.title);
    expect(titles).toContain("TCP retransmission");
    expect(titles).toContain("DNS name not found");
    expect(titles).toContain("Slow DNS response");
    expect(titles).toContain("Connection reset");
    expect(a.insights[0].severity).toBe("error"); // sorted by severity
  });

  it("supports display filters", () => {
    expect(packets.filter((p) => matchesFilter(p, "dns", a.retransmitted)).every((p) => p.protocol === "DNS")).toBe(true);
    expect(packets.filter((p) => matchesFilter(p, "port 80", a.retransmitted)).length).toBe(8);
    expect(packets.filter((p) => matchesFilter(p, "retrans", a.retransmitted)).length).toBe(1);
    expect(packets.filter((p) => matchesFilter(p, "tcp and port 443", a.retransmitted)).length).toBeGreaterThan(5);
  });
});

describe("helpers", () => {
  it("formats IPv6 with zero compression", () => {
    const b = new Uint8Array(16);
    b[0] = 0x20; b[1] = 0x01; b[2] = 0x0d; b[3] = 0xb8; b[15] = 1;
    expect(ipv6(b, 0)).toBe("2001:db8::1");
  });
});
