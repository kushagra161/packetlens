import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { readCapture, CaptureError } from "./pcap/reader";
import { dissect, tcpFlagNames, type Field, type Packet } from "./pcap/dissect";
import { analyze, matchesFilter, type Analysis, type Conversation } from "./pcap/analyze";
import { buildSampleCapture } from "./pcap/sample";

type Tab = "packets" | "conversations" | "insights";

interface Capture {
  name: string;
  packets: Packet[];
  analysis: Analysis;
}

function load(name: string, buf: ArrayBuffer): Capture {
  const frames = readCapture(buf);
  if (!frames.length) throw new CaptureError("The capture has no packets.");
  const t0 = frames[0].ts;
  const packets = frames.map((f, i) => dissect(f, i + 1, t0));
  return { name, packets, analysis: analyze(packets) };
}

const fmtBytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
const fmtMs = (s: number) => (s < 1 ? `${(s * 1000).toFixed(1)} ms` : `${s.toFixed(2)} s`);

export default function App() {
  const [cap, setCap] = useState<Capture | null>(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState<Tab>("packets");
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState<number>(1);
  const [field, setField] = useState<Field | null>(null);
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);

  const open = useCallback((name: string, buf: ArrayBuffer) => {
    try {
      const c = load(name, buf);
      setCap(c);
      setError("");
      setSelected(c.packets.find((p) => p.tcp && p.tcp.flags & 0x02)?.no ?? 1);
      setFilter("");
      setTab("packets");
    } catch (e) {
      setError(e instanceof CaptureError ? e.message : "This file could not be read. It may be damaged or use an unsupported format.");
    }
  }, []);

  const openFile = (f: File) => f.arrayBuffer().then((b) => open(f.name, b));
  const openSample = () => open("sample-browsing-session.pcap", buildSampleCapture());

  useEffect(() => {
    const over = (e: DragEvent) => { e.preventDefault(); setDragging(true); };
    const leave = (e: DragEvent) => { if (!e.relatedTarget) setDragging(false); };
    const drop = (e: DragEvent) => {
      e.preventDefault();
      setDragging(false);
      const f = e.dataTransfer?.files[0];
      if (f) openFile(f);
    };
    window.addEventListener("dragover", over);
    window.addEventListener("dragleave", leave);
    window.addEventListener("drop", drop);
    return () => { window.removeEventListener("dragover", over); window.removeEventListener("dragleave", leave); window.removeEventListener("drop", drop); };
  });

  const visible = useMemo(
    () => (cap ? cap.packets.filter((p) => matchesFilter(p, filter, cap.analysis.retransmitted)) : []),
    [cap, filter],
  );
  const packet = cap?.packets[selected - 1];
  const conv = cap && packet ? cap.analysis.conversations.find((c) => c.id === cap.analysis.byPacket.get(packet.no)) : undefined;

  const goTo = (no: number, f = "") => { setFilter(f); setSelected(no); setField(null); setTab("packets"); };

  return (
    <div className="app">
      <header className="top">
        <div className="brand">
          <svg width="26" height="26" viewBox="0 0 26 26" aria-hidden="true">
            <circle cx="11" cy="11" r="8" fill="none" stroke="currentColor" strokeWidth="2.2" />
            <path d="M5 11h3l2-4 2 8 2-4h3" fill="none" stroke="var(--c2s)" strokeWidth="1.8" strokeLinejoin="round" />
            <path d="M17 17l6 6" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" />
          </svg>
          <span>PacketLens</span>
        </div>
        {cap && (
          <>
            <div className="capinfo" title={cap.name}>
              <strong>{cap.name}</strong>
              <span>{cap.analysis.stats.packets} packets, {fmtBytes(cap.analysis.stats.bytes)}, {fmtMs(cap.analysis.stats.duration)}</span>
            </div>
            <label className="filter">
              <span className="sr-only">Display filter</span>
              <input
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder="Filter: tcp, dns, port 443, ip 1.1.1.1, retrans, or any text"
                spellCheck={false}
              />
              {filter && <button className="clear" onClick={() => setFilter("")} aria-label="Clear filter">×</button>}
            </label>
          </>
        )}
        <div className="actions">
          <button onClick={() => fileInput.current?.click()}>Open capture</button>
          {cap && <button className="ghost" onClick={openSample}>Load sample</button>}
        </div>
        <input ref={fileInput} type="file" accept=".pcap,.pcapng,.cap" hidden onChange={(e) => e.target.files?.[0] && openFile(e.target.files[0])} />
      </header>

      {!cap ? (
        <Welcome onSample={openSample} onOpen={() => fileInput.current?.click()} error={error} />
      ) : (
        <>
          <nav className="tabs" role="tablist">
            {(["packets", "conversations", "insights"] as Tab[]).map((t) => (
              <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? "on" : ""} onClick={() => setTab(t)}>
                {t === "packets" ? `Packets${filter ? ` (${visible.length} shown)` : ""}` : t === "conversations" ? `Conversations (${cap.analysis.conversations.length})` : (
                  <>Insights <span className={`count ${cap.analysis.insights.some((i) => i.severity === "error") ? "bad" : ""}`}>{cap.analysis.insights.length}</span></>
                )}
              </button>
            ))}
          </nav>
          {error && <p className="banner" role="alert">{error}</p>}
          {tab === "packets" && (
            <main className="workspace">
              <PacketList packets={visible} selected={selected} retrans={cap.analysis.retransmitted} onSelect={(n) => { setSelected(n); setField(null); }} />
              <section className="side">
                <Ladder conv={conv} packets={cap.packets} selected={selected} retrans={cap.analysis.retransmitted} onSelect={(n) => { setSelected(n); setField(null); }} />
                {packet && (
                  <div className="detail">
                    <Tree fields={packet.tree} active={field} onPick={setField} />
                    <HexDump data={packet.data} highlight={field} />
                  </div>
                )}
              </section>
            </main>
          )}
          {tab === "conversations" && <Conversations analysis={cap.analysis} onOpen={(c) => goTo(c.packets[0], `port ${c.client.split(":").pop()}`)} />}
          {tab === "insights" && <Insights analysis={cap.analysis} onGo={(n) => goTo(n)} />}
        </>
      )}
      {dragging && <div className="dropzone" aria-hidden="true"><p>Drop the capture to open it</p></div>}
    </div>
  );
}

function Welcome({ onSample, onOpen, error }: { onSample: () => void; onOpen: () => void; error: string }) {
  const steps = [
    { label: "SYN", dir: 1 },
    { label: "SYN, ACK", dir: -1 },
    { label: "ACK", dir: 1 },
    { label: "Client Hello  SNI=api.github.com", dir: 1 },
    { label: "Server Hello", dir: -1 },
  ];
  return (
    <main className="welcome">
      <div className="welcome-copy">
        <h1>See the conversation inside your network traffic.</h1>
        <p>
          Open a Wireshark or tcpdump capture and PacketLens decodes every packet, groups them into conversations, draws
          each TCP exchange as a timeline, and points out lost packets, resets and failed DNS lookups.
        </p>
        <div className="welcome-actions">
          <button onClick={onSample}>Explore a sample capture</button>
          <button className="ghost" onClick={onOpen}>Open .pcap or .pcapng</button>
        </div>
        {error && <p className="banner" role="alert">{error}</p>}
        <p className="fine">Files are decoded in your browser and are never uploaded. Or drag a file anywhere onto this page.</p>
      </div>
      <svg className="welcome-ladder" viewBox="0 0 420 300" role="img" aria-label="Diagram of a TCP handshake followed by a TLS hello">
        <text x="40" y="22" className="lane-label">laptop</text>
        <text x="380" y="22" className="lane-label" textAnchor="end">api.github.com</text>
        <line x1="60" y1="34" x2="60" y2="290" className="lane" />
        <line x1="360" y1="34" x2="360" y2="290" className="lane" />
        {steps.map((s, i) => {
          const y1 = 62 + i * 48, y2 = y1 + 16;
          const [x1, x2] = s.dir > 0 ? [60, 360] : [360, 60];
          return (
            <g key={i} className="intro-arrow" style={{ animationDelay: `${300 + i * 380}ms` }}>
              <line x1={x1} y1={y1} x2={x2 - s.dir * 6} y2={y2} stroke={s.dir > 0 ? "var(--c2s)" : "var(--s2c)"} strokeWidth="2" />
              <polygon points={`${x2},${y2} ${x2 - s.dir * 11},${y2 - 7} ${x2 - s.dir * 9},${y2 + 4}`} fill={s.dir > 0 ? "var(--c2s)" : "var(--s2c)"} />
              <text x="210" y={y1 - 8} textAnchor="middle" className="arrow-label">{s.label}</text>
            </g>
          );
        })}
      </svg>
    </main>
  );
}

const ROW = 27;
function PacketList({ packets, selected, retrans, onSelect }: { packets: Packet[]; selected: number; retrans: Set<number>; onSelect: (n: number) => void }) {
  const box = useRef<HTMLDivElement>(null);
  const [scroll, setScroll] = useState(0);
  const [height, setHeight] = useState(600);
  useEffect(() => {
    if (!box.current) return;
    const ro = new ResizeObserver(([e]) => setHeight(e.contentRect.height));
    ro.observe(box.current);
    return () => ro.disconnect();
  }, []);
  useEffect(() => {
    // keep the selected row in view
    const i = packets.findIndex((p) => p.no === selected);
    const el = box.current;
    if (i < 0 || !el) return;
    if (i * ROW < el.scrollTop) el.scrollTop = i * ROW;
    else if ((i + 1) * ROW > el.scrollTop + el.clientHeight - ROW) el.scrollTop = (i + 2) * ROW - el.clientHeight;
  }, [selected, packets]);

  const first = Math.max(0, Math.floor(scroll / ROW) - 5);
  const slice = packets.slice(first, first + Math.ceil(height / ROW) + 10);
  const onKey = (e: React.KeyboardEvent) => {
    const i = packets.findIndex((p) => p.no === selected);
    if (e.key === "ArrowDown" && i < packets.length - 1) { onSelect(packets[i + 1].no); e.preventDefault(); }
    if (e.key === "ArrowUp" && i > 0) { onSelect(packets[i - 1].no); e.preventDefault(); }
  };

  return (
    <section className="list" aria-label="Packets">
      <div className="row head" role="row">
        <span>No.</span><span>Time</span><span>Source</span><span>Destination</span><span>Protocol</span><span>Length</span><span>Info</span>
      </div>
      {packets.length === 0 ? (
        <p className="empty">No packets match this filter. Try <code>tcp</code>, <code>dns</code> or <code>port 443</code>.</p>
      ) : (
        <div className="rows" ref={box} tabIndex={0} onKeyDown={onKey} onScroll={(e) => setScroll(e.currentTarget.scrollTop)} role="grid" aria-label="Packet list, use arrow keys to move">
          <div style={{ height: packets.length * ROW, position: "relative" }}>
            {slice.map((p, k) => (
              <div
                key={p.no}
                role="row"
                aria-selected={p.no === selected}
                className={`row proto-${p.protocol.toLowerCase()} ${p.no === selected ? "sel" : ""} ${retrans.has(p.no) || (p.tcp && p.tcp.flags & 4) ? "bad" : ""}`}
                style={{ top: (first + k) * ROW }}
                onClick={() => onSelect(p.no)}
              >
                <span className="num">{p.no}</span>
                <span className="num">{p.ts.toFixed(4)}</span>
                <span title={p.src}>{p.src}</span>
                <span title={p.dst}>{p.dst}</span>
                <span><i className="tag">{p.protocol}</i></span>
                <span className="num">{p.len}</span>
                <span className="info" title={p.info}>{retrans.has(p.no) && <b className="flag">Retransmission </b>}{p.info}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}

function arrowLabel(p: Packet): string {
  if (p.tcp) {
    const f = tcpFlagNames(p.tcp.flags).filter((x) => x !== "PSH");
    const app = p.sni ? `Client Hello ${p.sni}` : p.http ?? (["TLS", "HTTP"].includes(p.protocol) ? p.info : "");
    return app ? `${app}` : `${f.join(", ")}${p.tcp.payloadLen ? `  ${p.tcp.payloadLen} B` : ""}`;
  }
  return p.info;
}

function useWidth<T extends HTMLElement>(): [React.RefObject<T>, number] {
  const ref = useRef<T>(null);
  const [w, setW] = useState(480);
  useEffect(() => {
    if (!ref.current) return;
    const ro = new ResizeObserver(([e]) => setW(e.contentRect.width));
    ro.observe(ref.current);
    return () => ro.disconnect();
  }, []);
  return [ref, w];
}

function Ladder({ conv, packets, selected, retrans, onSelect }: { conv?: Conversation; packets: Packet[]; selected: number; retrans: Set<number>; onSelect: (n: number) => void }) {
  const [box, width] = useWidth<HTMLDivElement>();
  if (!conv) {
    return (
      <div className="ladder empty-ladder">
        <p>Select a TCP or UDP packet to see its conversation as a timeline.</p>
      </div>
    );
  }
  const rows = conv.packets.slice(0, 80).map((n) => packets[n - 1]);
  const W = Math.max(360, width - 16), L = 120, R = W - 110, step = 36, top = 50;
  const clientIp = conv.client;
  const H = top + rows.length * step + 16;
  return (
    <div className="ladder">
      <div className="ladder-head">
        <h2>{conv.label}</h2>
        <p>
          {conv.packets.length} packets, {fmtBytes(conv.bytes)}
          {conv.handshakeRtt !== undefined && <>, handshake {fmtMs(conv.handshakeRtt)}</>}
          {conv.retransmissions > 0 && <span className="warn">, {conv.retransmissions} retransmitted</span>}
        </p>
      </div>
      <div className="ladder-scroll" ref={box}>
        <svg key={conv.id} viewBox={`0 0 ${W} ${H}`} width={W} height={H} role="img" aria-label={`Timeline of ${conv.label}`}>
          <text x={L} y={18} textAnchor="middle" className="lane-label">{clientIp}</text>
          <text x={R} y={18} textAnchor="middle" className="lane-label">{conv.server}</text>
          <line x1={L} y1={28} x2={L} y2={H - 8} className="lane" />
          <line x1={R} y1={28} x2={R} y2={H - 8} className="lane" />
          {rows.map((p, i) => {
            const fromClient = `${p.src.includes(":") ? `[${p.src}]` : p.src}:${p.srcPort}` === clientIp;
            const y1 = top + i * step, y2 = y1 + 10;
            const [x1, x2] = fromClient ? [L, R] : [R, L];
            const d = fromClient ? 1 : -1;
            const bad = retrans.has(p.no) || (p.tcp ? (p.tcp.flags & 4) !== 0 : false);
            const color = bad ? "var(--bad)" : fromClient ? "var(--c2s)" : "var(--s2c)";
            const prev = i > 0 ? p.ts - rows[i - 1].ts : 0;
            return (
              <g
                key={p.no}
                className={`arrow ${p.no === selected ? "sel" : ""}`}
                style={{ animationDelay: `${Math.min(i, 24) * 45}ms` }}
                onClick={() => onSelect(p.no)}
                role="button"
                tabIndex={0}
                aria-label={`Packet ${p.no}: ${arrowLabel(p)}`}
                onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && onSelect(p.no)}
              >
                <rect x={0} y={y1 - 15} width={W} height={step} className="hit" />
                <text x={L - 14} y={y2} textAnchor="end" className="dt">{i === 0 ? "0" : `+${prev < 1 ? (prev * 1000).toFixed(1) : prev.toFixed(2) + "s"}`}</text>
                <line x1={x1} y1={y1} x2={x2 - d * 7} y2={y2} stroke={color} strokeWidth={p.no === selected ? 2.6 : 1.6} strokeDasharray={bad ? "5 4" : undefined} />
                <polygon points={`${x2},${y2} ${x2 - d * 11},${y2 - 6} ${x2 - d * 9},${y2 + 4}`} fill={color} />
                <text x={(L + R) / 2} y={y1 - 7} textAnchor="middle" className="arrow-label">{arrowLabel(p)}</text>
              </g>
            );
          })}
        </svg>
        {conv.packets.length > 80 && <p className="more">Showing the first 80 of {conv.packets.length} packets.</p>}
      </div>
    </div>
  );
}

function Tree({ fields, active, onPick }: { fields: Field[]; active: Field | null; onPick: (f: Field) => void }) {
  return (
    <div className="tree" aria-label="Packet details">
      {fields.map((f, i) => (
        <details key={i} open={i > 0}>
          <summary className={active === f ? "on" : ""} onClick={() => onPick(f)}>{f.label}</summary>
          {f.children?.map((c, j) => (
            <button key={j} className={`leaf ${active === c ? "on" : ""}`} onClick={() => onPick(c)}>{c.label}</button>
          ))}
        </details>
      ))}
    </div>
  );
}

function HexDump({ data, highlight }: { data: Uint8Array; highlight: Field | null }) {
  const rows = [];
  for (let o = 0; o < Math.min(data.length, 1024); o += 16) {
    const bytes = Array.from(data.subarray(o, o + 16));
    const on = (i: number) => highlight && o + i >= highlight.start && o + i < highlight.end;
    rows.push(
      <div key={o} className="hexrow">
        <span className="off">{o.toString(16).padStart(4, "0")}</span>
        <span className="hex">{bytes.map((b, i) => <i key={i} className={on(i) ? "hl" : ""}>{b.toString(16).padStart(2, "0")}</i>)}</span>
        <span className="ascii">{bytes.map((b, i) => <i key={i} className={on(i) ? "hl" : ""}>{b >= 32 && b < 127 ? String.fromCharCode(b) : "·"}</i>)}</span>
      </div>,
    );
  }
  return (
    <div className="hexdump" aria-label="Packet bytes">
      {rows}
      {data.length > 1024 && <p className="more">First 1024 of {data.length} bytes shown.</p>}
    </div>
  );
}

function Conversations({ analysis, onOpen }: { analysis: Analysis; onOpen: (c: Conversation) => void }) {
  const total = Math.max(analysis.stats.duration, 0.001);
  const pTotal = analysis.stats.packets;
  return (
    <main className="page">
      <section className="protocols" aria-label="Protocol mix">
        <h2>Protocol mix</h2>
        <div className="mix">
          {analysis.stats.protocols.map(([name, n]) => (
            <div key={name} className={`mixbar proto-${name.toLowerCase()}`} style={{ flexGrow: n }} title={`${name}: ${n} packets`}>
              {n / pTotal > 0.07 && <span>{name}</span>}
            </div>
          ))}
        </div>
        <p className="legend">{analysis.stats.protocols.map(([n, c]) => `${n} ${c}`).join("   ")}</p>
      </section>
      <table className="convs">
        <thead>
          <tr><th>Conversation</th><th>Client → server</th><th className="r">Packets</th><th className="r">Bytes</th><th className="r">Handshake</th><th>Activity over the capture</th></tr>
        </thead>
        <tbody>
          {analysis.conversations.map((c) => (
            <tr key={c.id} onClick={() => onOpen(c)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && onOpen(c)}>
              <td><strong>{c.label}</strong>{c.retransmissions + c.resets > 0 && <span className="warn"> {c.retransmissions ? `${c.retransmissions} retrans` : ""}{c.resets ? " reset" : ""}</span>}</td>
              <td className="mono">{c.client} → {c.server}</td>
              <td className="r num">{c.packets.length}</td>
              <td className="r num">{fmtBytes(c.bytes)}</td>
              <td className="r num">{c.handshakeRtt !== undefined ? fmtMs(c.handshakeRtt) : "—"}</td>
              <td className="span-cell">
                <div className="span-track">
                  <div className={`span-bar ${c.proto.toLowerCase()}`} style={{ left: `${(c.start / total) * 100}%`, width: `${Math.max(((c.end - c.start) / total) * 100, 0.8)}%` }} />
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}

function Insights({ analysis, onGo }: { analysis: Analysis; onGo: (n: number) => void }) {
  if (!analysis.insights.length)
    return <main className="page"><p className="empty">No problems found: no retransmissions, resets or failed lookups in this capture.</p></main>;
  return (
    <main className="page">
      <ul className="insights">
        {analysis.insights.map((x, i) => (
          <li key={i} className={x.severity}>
            <span className="sev">{x.severity === "error" ? "Error" : x.severity === "warning" ? "Warning" : "Note"}</span>
            <div>
              <strong>{x.title}</strong>
              <p>{x.detail}</p>
            </div>
            <button className="ghost" onClick={() => onGo(x.packet)}>Show packet {x.packet}</button>
          </li>
        ))}
      </ul>
    </main>
  );
}
