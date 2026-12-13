// Small chart helpers (inline SVG and CSS bars). Rules followed throughout:
//   colour by job (series, status), never by rank; text is always in text colours;
//   2px lines, thin rounded bars, hairline grid; every mark has a hover tooltip;
//   each chart sits next to a table that holds the same numbers.
import { h, hover, frag, badge } from "./core.js";

const NS = "http://www.w3.org/2000/svg";
const s = (tag, attrs, ...kids) => { const el = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v); el.append(...kids); return el; };
const COLORS = ["var(--series-1)", "var(--series-2)", "var(--series-3)"];
const tipBox = (title, lines) => frag(h("b", {}, title), ...lines.map((l) => h("div", {}, l)));

/** series: [{name, points: [{x: label, y: number, note?}]}]  -  one shared y axis, at most three series */
export function lineChart(series, opts = {}) {
  const W = 720, H = opts.height || 220, m = { l: 44, r: 16, t: 10, b: 26 };
  const all = series.flatMap((sr) => sr.points.map((p) => p.y));
  if (!all.length) return h("div", { class: "empty" }, "No data yet.");
  const max = opts.max ?? Math.max(...all, 1), min = opts.min ?? 0;
  const n = Math.max(...series.map((sr) => sr.points.length));
  const X = (i) => m.l + (n <= 1 ? 0 : (i / (n - 1)) * (W - m.l - m.r));
  const Y = (v) => H - m.b - ((v - min) / (max - min || 1)) * (H - m.t - m.b);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": opts.label || "line chart" });
  for (let g = 0; g <= 4; g++) {
    const v = min + ((max - min) * g) / 4, y = Y(v);
    svg.append(s("line", { x1: m.l, x2: W - m.r, y1: y, y2: y, stroke: g === 0 ? "var(--axis)" : "var(--grid)", "stroke-width": 1 }));
    const t = s("text", { x: m.l - 6, y: y + 3.5, "text-anchor": "end" }); t.textContent = opts.fmt ? opts.fmt(v) : Math.round(v); svg.append(t);
  }
  series.forEach((sr, si) => {
    const d = sr.points.map((p, i) => `${i ? "L" : "M"}${X(i).toFixed(1)},${Y(p.y).toFixed(1)}`).join(" ");
    svg.append(s("path", { d, fill: "none", stroke: COLORS[si], "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
    const last = sr.points[sr.points.length - 1];
    svg.append(s("circle", { cx: X(sr.points.length - 1), cy: Y(last.y), r: 4, fill: COLORS[si], stroke: "var(--surface)", "stroke-width": 2 }));
  });
  // one invisible hit column per x position: the tooltip shows every series at that point
  for (let i = 0; i < n; i++) {
    const w = (W - m.l - m.r) / Math.max(n - 1, 1);
    const hit = s("rect", { x: X(i) - w / 2, y: m.t, width: w, height: H - m.t - m.b, fill: "transparent" });
    hover(hit, () => tipBox(series[0].points[i]?.x ?? "", series.filter((sr) => sr.points[i]).map((sr) =>
      `${sr.name}: ${opts.fmt ? opts.fmt(sr.points[i].y) : sr.points[i].y}`).concat(series[0].points[i]?.note ? [series[0].points[i].note] : [])));
    svg.append(hit);
  }
  if (opts.xLabel) { const t = s("text", { x: (W + m.l) / 2, y: H - 4, "text-anchor": "middle" }); t.textContent = opts.xLabel; svg.append(t); }
  const legend = series.length > 1 && h("div", { class: "legend" }, series.map((sr, i) => h("span", {}, h("i", { style: `background:${COLORS[i]}` }), sr.name)));
  return h("div", { class: "chart" }, legend, svg);
}

/** rows: [{name, value, note?}]  -  horizontal bars from one baseline, value at the tip */
export function barList(rows, opts = {}) {
  if (!rows.length) return h("div", { class: "empty" }, "No data yet.");
  const max = opts.max ?? Math.max(...rows.map((r) => r.value), 1e-9);
  return h("div", { class: "bars", role: "img", "aria-label": opts.label || "bar chart" }, rows.map((r) => {
    const bar = h("i", { style: `left:0;width:${Math.max(0, (r.value / max) * 100)}%;${r.color ? `background:${r.color}` : ""}` });
    const track = hover(h("div", { class: "track" }, bar), () => tipBox(r.name, [`${opts.fmt ? opts.fmt(r.value) : r.value}`, r.note].filter(Boolean)));
    return [h("div", { class: "name" }, r.name), track, h("div", { class: "val" }, opts.fmt ? opts.fmt(r.value) : r.value)];
  }));
}

/** SHAP-style contributions: bars leave a centre line, right = pushes towards "attack", left = towards "normal" */
export function contributionBars(features) {
  const max = Math.max(...features.map((f) => Math.abs(f.contribution)), 1e-9);
  return frag(
    h("div", { class: "chart" }, h("div", { class: "legend" },
      h("span", {}, h("i", { style: "background:var(--st-critical)" }), "pushes the score towards attack"),
      h("span", {}, h("i", { style: "background:var(--series-3)" }), "pushes it towards normal"))),
    h("div", { class: "bars diverging", role: "img", "aria-label": "feature contributions" }, features.map((f) => {
      const w = (Math.abs(f.contribution) / max) * 50, pos = f.contribution > 0;
      const bar = h("i", { class: pos ? "pos" : "neg", style: pos ? `left:50%;width:${w}%` : `left:${50 - w}%;width:${w}%` });
      const track = hover(h("div", { class: "track" }, bar), () => tipBox(f.meaning, [`value in this window: ${f.value}`, `typical value: ${f.typical}`,
        `contribution to the score: ${f.contribution > 0 ? "+" : ""}${f.contribution}`]));
      return [h("div", { class: "name" }, f.meaning), track, h("div", { class: "val" }, `${f.contribution > 0 ? "+" : ""}${f.contribution.toFixed(2)}`)];
    })));
}

/** 2 x 2 confusion matrix. Shade = share of the test set (one hue, light to dark). */
export function confusionMatrix(c) {
  const total = c.tp + c.tn + c.fp + c.fn || 1;
  const cell = (n, name, meaning) => {
    const share = n / total, dark = share > 0.3;
    return hover(h("div", { class: "cell", style: `background:rgba(37,125,224,${0.08 + share * 0.9});color:${dark ? "#fff" : "var(--ink)"}` },
      h("b", {}, n), h("span", {}, name)), () => tipBox(name, [meaning, `${(share * 100).toFixed(1)}% of the test set`]));
  };
  return h("div", { class: "matrix", role: "img", "aria-label": "confusion matrix" },
    h("div", { class: "h" }, ""), h("div", { class: "h" }, "Model said ATTACK"), h("div", { class: "h" }, "Model said NORMAL"),
    h("div", { class: "h" }, "Really an attack"), cell(c.tp, "True positive", "an attack, correctly flagged"), cell(c.fn, "False negative", "an attack the model missed"),
    h("div", { class: "h" }, "Really normal"), cell(c.fp, "False positive", "normal activity wrongly flagged (a false alarm)"), cell(c.tn, "True negative", "normal activity, correctly ignored"));
}

export function sparkline(values, opts = {}) {
  if (values.length < 2) return h("span", { class: "faint small" }, "no history");
  const W = 120, H = 28, max = Math.max(...values, 1), min = Math.min(...values, 0);
  const pts = values.map((v, i) => `${((i / (values.length - 1)) * (W - 8) + 4).toFixed(1)},${(H - 4 - ((v - min) / (max - min || 1)) * (H - 8)).toFixed(1)}`);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": opts.label || "trend" },
    s("polyline", { points: pts.join(" "), fill: "none", stroke: "var(--series-1)", "stroke-width": 2, "stroke-linejoin": "round" }),
    s("circle", { cx: pts[pts.length - 1].split(",")[0], cy: pts[pts.length - 1].split(",")[1], r: 3.5, fill: "var(--series-1)", stroke: "var(--surface)", "stroke-width": 2 }));
  return hover(h("span", { style: "display:inline-block" }, svg), () => tipBox(opts.label || "Trend", [`from ${values[0]} to ${values[values.length - 1]}`, `${values.length} points`]));
}

// ----------------------------------------------------------------------------- loop schematic
/** The closed loop drawn as a circuit: four stages in a row, the contracts as wires, the return path underneath.
 *  nodes: [{step, name, value, color}]. Returns {el, setActive(i | null), setValue(i, text)}. */
export function loopDiagram(nodes, opts = {}) {
  const W = 820, H = 240, bw = 170, bh = 86, gap = 44, y0 = 74, mid = y0 + bh / 2;
  const xs = nodes.map((_, i) => 4 + i * (bw + gap));
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": opts.label || "closed loop: GRC, Red, Blue, GRC" });
  const text = (parent, x, y, str, cls = "", anchor = "start") => { const t = s("text", { x, y, class: cls, "text-anchor": anchor }); t.textContent = str; parent.append(t); return t; };
  const head = (x, y, dir) => s("path", { class: "head", d: dir === "r" ? `M${x} ${y}l-7 -4v8z` : dir === "d" ? `M${x} ${y}l-4 -7h8z` : `M${x} ${y}l-4 7h8z` });
  ["API-01", "API-02", "API-04"].forEach((name, i) => {
    svg.append(s("path", { class: "wire", d: `M${xs[i] + bw} ${mid}H${xs[i + 1] - 7}` }), head(xs[i + 1], mid, "r"));
    text(svg, xs[i] + bw + gap / 2, mid - 9, name, "api", "middle");
  });
  // API-03: Red hands its verified findings straight to GRC, over the top
  const a = xs[1] + bw / 2, b = xs[3] + bw / 2 - 30;
  svg.append(s("path", { class: "wire", d: `M${a} ${y0}V32H${b}V${y0 - 7}` }), head(b, y0, "d"));
  text(svg, (a + b) / 2, 22, "API-03  VERIFIED FINDINGS", "api", "middle");
  // the loop closes underneath: the recalculated risk decides what the next exercise targets
  const c = xs[3] + bw / 2 + 30, d0 = xs[0] + bw / 2;
  svg.append(s("path", { class: "wire", d: `M${c} ${y0 + bh}V204H${d0}V${y0 + bh + 7}` }), head(d0, y0 + bh, "u"));
  text(svg, (c + d0) / 2, 224, "UPDATED RISK DECIDES THE NEXT EXERCISE", "api", "middle");
  const groups = nodes.map((n, i) => {
    const x = xs[i];
    const g = s("g", { class: "node", style: `--nc:${n.color}` },
      s("rect", { x, y: y0, width: bw, height: bh, class: "box" }), s("rect", { x, y: y0, width: bw, height: 3, class: "bar" }),
      s("rect", { x: x + bw - 18, y: y0 + 15, width: 6, height: 6, class: "lamp" }));
    text(g, x + 12, y0 + 26, n.step);
    text(g, x + 12, y0 + 46, n.name, "name");
    g._value = text(g, x + 12, y0 + 72, n.value ?? "-", "big");
    svg.append(g);
    return g;
  });
  const el = h("div", { class: "loop" }, svg);
  return {
    el,
    setActive(i) { const on = i !== null && i !== undefined; el.classList.toggle("running", on); groups.forEach((g, k) => { g.classList.toggle("active", on && k === i); g.classList.toggle("done", on && k < i); }); },
    setValue(i, text_) { groups[i]._value.textContent = text_; },
  };
}

/** Segmented meter for one 0..max value whose level is a status (low, medium, high, critical). */
export function gauge(value, opts = {}) {
  const max = opts.max ?? 100, v = Math.max(0, Math.min(value ?? 0, max)), n = 40, on = Math.round((v / max) * n);
  const tone = opts.tone || (v >= 75 ? "critical" : v >= 50 ? "serious" : v >= 25 ? "warning" : "good");
  const word = { good: ["low", "good"], warning: ["medium", "warn"], serious: ["high", "serious"], critical: ["critical", "critical"] }[tone];
  const segs = h("div", { class: "segs", style: `--tone:var(--st-${tone})`, role: "img", "aria-label": `${opts.label || "value"}: ${value} of ${max}` },
    Array.from({ length: n }, (_, k) => h("i", { class: k < on ? "on" : "" })));
  hover(segs, () => tipBox(opts.label || "Value", [`${value} of ${max}`, opts.note].filter(Boolean)));
  return h("div", { class: "meter" },
    h("div", { class: "read" }, h("b", {}, value ?? "-"), h("span", {}, opts.label || ""), value !== null && value !== undefined && h("em", {}, badge(word[0], word[1]))),
    segs, h("div", { class: "scale" }, [0, 25, 50, 75, 100].map((x) => h("span", {}, x))));
}

/** Parts of a whole as one segmented bar with the numbers beside it. segments: [{name, value, color}] in a fixed order. */
export function donut(segments, opts = {}) {
  const total = segments.reduce((sum, x) => sum + x.value, 0);
  const pct = (x) => (total ? `${Math.round((x / total) * 100)}%` : "0%");
  return h("div", { class: "share", role: "img", "aria-label": opts.label || "share" },
    h("div", { class: "total" }, h("b", {}, total), h("span", {}, opts.unit || "total")),
    h("div", { class: "bar" }, segments.filter((x) => x.value).map((seg) =>
      hover(h("i", { style: `flex:${seg.value};background:${seg.color}` }), () => tipBox(seg.name, [`${seg.value} of ${total}`, pct(seg.value)])))),
    h("div", { class: "keys" }, segments.map((seg) => [h("span", {}, h("i", { style: `background:${seg.color}` }), seg.name), h("b", {}, seg.value), h("em", {}, pct(seg.value))])));
}

/** 5 x 5 risk matrix: likelihood up, impact across, count of risks in each cell. Cell colour is the level of that cell (a status), depth is the count. */
export function riskMatrix(risks) {
  const count = {};
  for (const r of risks) { const k = `${r.likelihood}:${r.impact}`; (count[k] = count[k] || []).push(r); }
  const most = Math.max(1, ...Object.values(count).map((v) => v.length));
  const cells = [];
  for (let l = 5; l >= 1; l--) {
    cells.push(h("div", { class: "ax" }, l));
    for (let i = 1; i <= 5; i++) {
      const here = count[`${l}:${i}`] || [], score = l * i;
      const tone = score >= 17 ? "critical" : score >= 10 ? "serious" : score >= 5 ? "warning" : "good";
      const cell = h("div", { class: `c ${here.length ? "" : "z"}`, style: `--hc:var(--st-${tone});--k:${here.length / most}` }, here.length || "0");
      hover(cell, () => tipBox(`Likelihood ${l}, impact ${i} (score ${score})`, here.length ? here.slice(0, 6).map((r) => `${r.title} (${r.hostname})`).concat(here.length > 6 ? [`and ${here.length - 6} more`] : []) : ["no risk here"]));
      cells.push(cell);
    }
  }
  cells.push(h("div", { class: "ax" }, ""), ...[1, 2, 3, 4, 5].map((i) => h("div", { class: "ax" }, i)));
  return h("div", {}, h("div", { class: "rmatrix", role: "img", "aria-label": "risk matrix, likelihood by impact" }, cells),
    h("div", { class: "rmatrix-cap" }, h("span", {}, "likelihood (rows)"), h("span", {}, "impact (columns)")));
}

/** A chain of steps as connected cards. steps: [{title, text, tag}] */
export function chainFlow(steps) {
  const out = [];
  steps.forEach((st, i) => {
    if (i) out.push(h("div", { class: "arrow", "aria-hidden": "true" }, "→"));
    out.push(h("div", { class: `st ${i === steps.length - 1 ? "final" : ""}` }, h("div", { class: "n" }, `STEP ${String(i + 1).padStart(2, "0")}${i === steps.length - 1 ? " · IMPACT" : ""}`), h("b", {}, st.title), st.text && h("p", {}, st.text), st.tag && h("span", { class: "tag" }, st.tag)));
  });
  return h("div", { class: "chainflow" }, out);
}

/** Counts along an ordered set of stages (for example ATT&CK tactics). stages: [{name, value}] */
export function stageStrip(stages) {
  return h("div", { class: "kill" }, stages.map((st) => hover(h("div", { class: st.value ? "hit" : "" }, h("small", {}, st.name), h("b", {}, st.value)), () => tipBox(st.name, [st.note || `${st.value} incident(s)`]))));
}
