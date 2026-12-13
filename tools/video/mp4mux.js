// Copied from the SimpleSecurity channel repository (same author), unchanged.
// Minimal non-fragmented MP4 writer (H.264 + AAC), moov first ("faststart").
// Samples: { data: Uint8Array, dur (track timescale units), key: bool, pts?: number (track units), dts: number }
const enc = new TextEncoder();
function box(type, ...parts) {
  const body = concat(parts.flat());
  const out = new Uint8Array(8 + body.length); const dv = new DataView(out.buffer);
  dv.setUint32(0, out.length); out.set(enc.encode(type), 4); out.set(body, 8); return out;
}
function full(type, version, flags, ...parts) { return box(type, u8(version), u24(flags), ...parts); }
function concat(arr) { let n = 0; for (const a of arr) n += a.length; const o = new Uint8Array(n); let p = 0; for (const a of arr) { o.set(a, p); p += a.length; } return o; }
const u8 = v => new Uint8Array([v & 255]);
const u16 = v => new Uint8Array([(v >> 8) & 255, v & 255]);
const u24 = v => new Uint8Array([(v >> 16) & 255, (v >> 8) & 255, v & 255]);
const u32 = v => { const a = new Uint8Array(4); new DataView(a.buffer).setUint32(0, v >>> 0); return a; };
const zeros = n => new Uint8Array(n);
const MATRIX = [0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000].map(u32);

function stts(samples) { const runs = []; for (const s of samples) { const l = runs[runs.length - 1]; if (l && l[1] === s.dur) l[0]++; else runs.push([1, s.dur]); } return full('stts', 0, 0, u32(runs.length), ...runs.flatMap(([c, d]) => [u32(c), u32(d)])); }
function stsz(samples) { return full('stsz', 0, 0, u32(0), u32(samples.length), ...samples.map(s => u32(s.data.length))); }
function stco(offsets) { return full('stco', 0, 0, u32(offsets.length), ...offsets.map(u32)); }
function stsc() { return full('stsc', 0, 0, u32(1), u32(1), u32(1), u32(1)); }
function ctts(samples) {
  if (!samples.some(s => s.pts != null && s.pts !== s.dts)) return [];
  const runs = []; for (const s of samples) { const o = (s.pts ?? s.dts) - s.dts; const l = runs[runs.length - 1]; if (l && l[1] === o) l[0]++; else runs.push([1, o]); }
  return [full('ctts', 1, 0, u32(runs.length), ...runs.flatMap(([c, o]) => [u32(c), u32(o)]))];
}
function dinf() { return box('dinf', full('dref', 0, 0, u32(1), full('url ', 0, 1))); }

function esds(asc, bitrate) {
  const desc = (tag, body) => concat([u8(tag), u8(body.length), body]);
  const dsi = desc(5, asc);
  const dcd = desc(4, concat([u8(0x40), u8(0x15), u24(0), u32(bitrate), u32(bitrate), dsi]));
  const es = desc(3, concat([u16(2), u8(0), dcd, desc(6, u8(2))]));
  return full('esds', 0, 0, es);
}

/**
 * @param v {width,height,timescale,avcC:Uint8Array,samples}
 * @param a {sampleRate,channels,asc:Uint8Array,bitrate,samples} or null
 */
export function mux(v, a) {
  // interleave samples by time into one mdat, each sample its own chunk
  const all = [...v.samples.map(s => ({ s, tr: 'v', t: s.dts / v.timescale })), ...(a ? a.samples.map(s => ({ s, tr: 'a', t: s.dts / a.sampleRate })) : [])].sort((x, y) => x.t - y.t);
  const vDur = v.samples.reduce((n, s) => n + s.dur, 0), aDur = a ? a.samples.reduce((n, s) => n + s.dur, 0) : 0;
  const movDur = Math.round(Math.max(vDur / v.timescale, a ? aDur / a.sampleRate : 0) * 1000);
  const build = (vOff, aOff) => {
    const mvhd = full('mvhd', 0, 0, u32(0), u32(0), u32(1000), u32(movDur), u32(0x10000), u16(0x100), zeros(10), ...MATRIX, zeros(24), u32(a ? 3 : 2));
    const vtrak = box('trak',
      full('tkhd', 0, 3, u32(0), u32(0), u32(1), u32(0), u32(Math.round(vDur / v.timescale * 1000)), zeros(8), u16(0), u16(0), u16(0), u16(0), ...MATRIX, u32(v.width << 16), u32(v.height << 16)),
      box('mdia',
        full('mdhd', 0, 0, u32(0), u32(0), u32(v.timescale), u32(vDur), u16(0x55c4), u16(0)),
        full('hdlr', 0, 0, u32(0), enc.encode('vide'), zeros(12), enc.encode('VideoHandler\0')),
        box('minf', full('vmhd', 0, 1, zeros(8)), dinf(), box('stbl',
          full('stsd', 0, 0, u32(1), box('avc1', zeros(6), u16(1), zeros(16), u16(v.width), u16(v.height), u32(0x480000), u32(0x480000), u32(0), u16(1), zeros(32), u16(0x18), u16(0xffff), box('avcC', v.avcC))),
          stts(v.samples), ...ctts(v.samples),
          full('stss', 0, 0, u32(v.samples.filter(s => s.key).length), ...v.samples.map((s, i) => s.key ? u32(i + 1) : null).filter(Boolean)),
          stsc(), stsz(v.samples), stco(vOff)))));
    const atrak = a ? box('trak',
      full('tkhd', 0, 3, u32(0), u32(0), u32(2), u32(0), u32(Math.round(aDur / a.sampleRate * 1000)), zeros(8), u16(0), u16(1), u16(0x100), u16(0), ...MATRIX, u32(0), u32(0)),
      box('mdia',
        full('mdhd', 0, 0, u32(0), u32(0), u32(a.sampleRate), u32(aDur), u16(0x55c4), u16(0)),
        full('hdlr', 0, 0, u32(0), enc.encode('soun'), zeros(12), enc.encode('SoundHandler\0')),
        box('minf', full('smhd', 0, 0, u32(0)), dinf(), box('stbl',
          full('stsd', 0, 0, u32(1), box('mp4a', zeros(6), u16(1), zeros(8), u16(a.channels), u16(16), u16(0), u16(0), u32(a.sampleRate << 16), esds(a.asc, a.bitrate))),
          stts(a.samples), stsc(), stsz(a.samples), stco(aOff))))) : null;
    return box('moov', mvhd, vtrak, ...(atrak ? [atrak] : []));
  };
  const ftyp = box('ftyp', enc.encode('isom'), u32(512), enc.encode('isom'), enc.encode('iso2'), enc.encode('avc1'), enc.encode('mp41'));
  const zv = v.samples.map(() => 0), za = a ? a.samples.map(() => 0) : [];
  const moovSize = build(zv, za).length; // offsets don't change box sizes
  let pos = ftyp.length + moovSize + 8; const vOff = [], aOff = [];
  for (const x of all) { (x.tr === 'v' ? vOff : aOff).push(pos); pos += x.s.data.length; }
  const moov = build(vOff, aOff);
  const mdatSize = pos - ftyp.length - moovSize;
  const parts = [ftyp, moov, u32(mdatSize), enc.encode('mdat'), ...all.map(x => x.s.data)];
  return new Blob(parts, { type: 'video/mp4' });
}
