// Reads classic libpcap (.pcap) and pcapng (.pcapng) capture files into raw frames.
// Both byte orders and both microsecond/nanosecond timestamp resolutions are supported.

export interface Frame {
  ts: number; // seconds since epoch (float)
  data: Uint8Array; // captured bytes
  origLen: number; // length on the wire
  linkType: number; // 1 = Ethernet, 101 = raw IP, 113 = Linux cooked (SLL), 276 = SLL2
}

export class CaptureError extends Error {}

export function readCapture(buf: ArrayBuffer): Frame[] {
  if (buf.byteLength < 24) throw new CaptureError("This file is too small to be a capture.");
  const v = new DataView(buf);
  const magic = v.getUint32(0, false);
  if (magic === 0x0a0d0d0a) return readPcapng(buf);
  if ([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1].includes(magic)) return readPcap(buf);
  throw new CaptureError("Not a pcap or pcapng file. Save the capture from Wireshark or tcpdump and try again.");
}

function readPcap(buf: ArrayBuffer): Frame[] {
  const v = new DataView(buf);
  const m = v.getUint32(0, true);
  const le = m === 0xa1b2c3d4 || m === 0xa1b23c4d;
  const nano = m === 0xa1b23c4d || m === 0x4d3cb2a1;
  const linkType = v.getUint32(20, le) & 0x0fffffff;
  const frames: Frame[] = [];
  let off = 24;
  while (off + 16 <= buf.byteLength) {
    const sec = v.getUint32(off, le);
    const frac = v.getUint32(off + 4, le);
    const incl = v.getUint32(off + 8, le);
    const orig = v.getUint32(off + 12, le);
    off += 16;
    if (off + incl > buf.byteLength) break; // truncated last packet
    frames.push({
      ts: sec + frac / (nano ? 1e9 : 1e6),
      data: new Uint8Array(buf, off, incl),
      origLen: orig,
      linkType,
    });
    off += incl;
  }
  return frames;
}

function readPcapng(buf: ArrayBuffer): Frame[] {
  const v = new DataView(buf);
  const frames: Frame[] = [];
  let le = true;
  let ifaces: { linkType: number; tsUnit: number }[] = [];
  let off = 0;
  while (off + 12 <= buf.byteLength) {
    let type = v.getUint32(off, le);
    if (type === 0x0a0d0d0a) {
      // Section Header Block: byte-order magic decides endianness for this section.
      le = v.getUint32(off + 8, true) === 0x1a2b3c4d;
      type = 0x0a0d0d0a;
      ifaces = [];
    }
    const len = v.getUint32(off + 4, le);
    if (len < 12 || off + len > buf.byteLength) break;
    if (type === 1) {
      // Interface Description Block
      const linkType = v.getUint16(off + 8, le);
      let tsUnit = 1e-6;
      let o = off + 16;
      while (o + 4 <= off + len - 4) {
        const code = v.getUint16(o, le);
        const olen = v.getUint16(o + 2, le);
        if (code === 0) break;
        if (code === 9 && olen >= 1) {
          const r = v.getUint8(o + 4);
          tsUnit = r & 0x80 ? Math.pow(2, -(r & 0x7f)) : Math.pow(10, -r);
        }
        o += 4 + Math.ceil(olen / 4) * 4;
      }
      ifaces.push({ linkType, tsUnit });
    } else if (type === 6) {
      // Enhanced Packet Block
      const ifId = v.getUint32(off + 8, le);
      const ts = (v.getUint32(off + 12, le) * 2 ** 32 + v.getUint32(off + 16, le)) * (ifaces[ifId]?.tsUnit ?? 1e-6);
      const capLen = v.getUint32(off + 20, le);
      const origLen = v.getUint32(off + 24, le);
      frames.push({ ts, data: new Uint8Array(buf, off + 28, capLen), origLen, linkType: ifaces[ifId]?.linkType ?? 1 });
    } else if (type === 3) {
      // Simple Packet Block (no timestamp)
      const origLen = v.getUint32(off + 8, le);
      const capLen = Math.min(origLen, len - 16);
      frames.push({ ts: 0, data: new Uint8Array(buf, off + 12, capLen), origLen, linkType: ifaces[0]?.linkType ?? 1 });
    }
    off += len;
  }
  return frames;
}

// Writes frames as a classic little-endian pcap file (used for the built-in sample and export).
export function writePcap(frames: { ts: number; data: Uint8Array }[], linkType = 1): ArrayBuffer {
  const size = 24 + frames.reduce((s, f) => s + 16 + f.data.length, 0);
  const out = new ArrayBuffer(size);
  const v = new DataView(out);
  const b = new Uint8Array(out);
  v.setUint32(0, 0xa1b2c3d4, true);
  v.setUint16(4, 2, true);
  v.setUint16(6, 4, true);
  v.setUint32(16, 65535, true);
  v.setUint32(20, linkType, true);
  let off = 24;
  for (const f of frames) {
    const sec = Math.floor(f.ts);
    v.setUint32(off, sec, true);
    v.setUint32(off + 4, Math.round((f.ts - sec) * 1e6), true);
    v.setUint32(off + 8, f.data.length, true);
    v.setUint32(off + 12, f.data.length, true);
    b.set(f.data, off + 16);
    off += 16 + f.data.length;
  }
  return out;
}
