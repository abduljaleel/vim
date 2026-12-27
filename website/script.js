// Numbers and code come from: vim-cli query / similarity on examples/mythos/corpus.
{
const $ = (id) => document.getElementById(id);
const vuln = "\tcopy(scratch[:], input[2:2+n])";
const files = [
  { id: "upstream", d: 0, src: 1, where: "upstream/parse.go", text: "The reported file. It trusts a length supplied by an attacker, then copies that much data into a 16-byte buffer.", cap: "The vulnerable line", code: [["", "n := int(input[1])"], ["m", "copy(scratch[:], input[2:2+n])"], ["", ""], ["", "return &Header{"], ["", "    Length:  n,"], ["", "    Payload: scratch[:n],"], ["", "}, nil"]] },
  { id: "verbatim-fork", d: 0, where: "verbatim-fork/parse.go", text: "Same bytes, different project. The content identities match exactly, so this copy is confirmed as vulnerable.", cap: "Identical to the original", code: [["", "n := int(input[1])"], ["m", "copy(scratch[:], input[2:2+n])"], ["", ""], ["", "return &Header{"], ["", "    Length:  n,"], ["", "    Payload: scratch[:n],"], ["", "}, nil"]] },
  { id: "patched-fork", d: 25, where: "patched-fork/parse.go", text: "A close relative. The change limits the length before copying, so this copy is safe. VIM lists it for review because the distance alone can’t show that.", cap: "What changed: white lines were added", code: [["", "n := int(input[1])"], ["p", "if n > scratchSz {"], ["p", "    n = scratchSz"], ["p", "}"], ["", "copy(scratch[:], input[2:2+n])"], ["", ""], ["", "return &Header{"]] },
  { id: "cosmetic-fork", d: 26, where: "cosmetic-fork/parse.go", text: "A close relative with a renamed variable. The unsafe copy is unchanged, so this file is still vulnerable, and a text search for the old line would miss it.", cap: "What changed: scratch became stash", code: [["", "n := int(input[1])"], ["m", "copy(stash[:], input[2:2+n])"], ["", ""], ["", "return &Header{"], ["", "    Length:  n,"], ["", "    Payload: stash[:n],"], ["", "}, nil"]] },
  { id: "unrelated-app", d: 188, where: "unrelated-app/util.go", text: "Unrelated code. It falls outside the default distance, so VIM leaves it out of the results.", cap: "No shared code", code: [["", "// no shared lineage with upstream/parse.go"]] },
];
const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
let sel = "upstream", shown = still ? 100 : 0, raf = 0;
const state = (f, t) => (f.d === 0 ? "same" : f.d <= t ? "near" : "off");

const layout = () => {
  const z = $("zone"), W = z.clientWidth, H = z.clientHeight, m = W < 860;
  const g = Math.max(20, (W - 1240) / 2);
  const ox = m ? g + 34 : g + 150, oy = m ? 150 : 225;
  const R0 = m ? 84 : 120, k = m ? (H - oy - R0 - 46) / 188 : (Math.min(W, 1240) - 150 - R0 - 275) / 188;
  const ang = m ? { "verbatim-fork": 90, "patched-fork": -38, "cosmetic-fork": W < 360 ? 36 : 27, "unrelated-app": 80 } : { "verbatim-fork": 98, "patched-fork": -34, "cosmetic-fork": 21, "unrelated-app": 2 };
  const pos = {};
  for (const f of files) {
    if (f.src) { pos[f.id] = [ox, oy]; continue; }
    const r = R0 + f.d * k + (f.d === 0 ? (m ? 34 : 24) : 0), a = (ang[f.id] * Math.PI) / 180;
    pos[f.id] = [ox + r * Math.cos(a), oy + r * Math.sin(a)];
  }
  return { W, H, m, ox, oy, R0, k, pos };
};
let L = layout();
const draw = () => {
  const t = +$("reach").value, { W, H, m, ox, oy, R0, k, pos } = L, s = m ? 17 : 22;
  const ink = "#2a0610", hot = "#ff3355";
  const mark = (f, x, y) => {
    const st = state(f, t), q = f.src ? s * 1.35 : s;
    return `<rect x="${x - q}" y="${y - q}" width="${2 * q}" height="${2 * q}" fill="${st === "same" ? ink : "#fff"}"/>${st === "near" ? `<path d="M${x - q} ${y + q}V${y - q}L${x + q} ${y + q}z" fill="${ink}"/>` : ""}${f.src ? `<circle cx="${x}" cy="${y}" r="${q * .38}" fill="${hot}" stroke="none"/>` : ""}`;
  };
  $("svg").setAttribute("viewBox", `0 0 ${W} ${H}`);
  $("svg").innerHTML = `<circle class="blast" id="blast" cx="${ox}" cy="${oy}" r="${R0 + shown * k}"/>
    ${[50, 100, 150].map((d) => `<circle class="ring" cx="${ox}" cy="${oy}" r="${R0 + d * k}"/>`).join("")}
    ${files.filter((f) => !f.src && f.d < 100).map((f) => { const [x, y] = pos[f.id]; return `<path class="kin" d="M${ox} ${oy}L${x} ${y}"/>`; }).join("")}
    ${files.map((f) => { const [x, y] = pos[f.id], q = f.src ? s * 1.35 : s; const label = { same: f.src ? "The vulnerable file" : "Identical", near: `Distance ${f.d}`, off: W < 360 ? `Out of range, ${f.d}` : `Distance ${f.d}, out of range` }[state(f, t)];
      const up = f.src && !m;
      return `<g class="u ${state(f, t)} ${f.id === sel ? "sel" : ""}" data-id="${f.id}" tabindex="0" role="button" aria-pressed="${f.id === sel}" aria-label="${f.id}. ${label}"><rect class="hit" x="${x - q - 8}" y="${y - q - 10}" width="${m ? 190 : 250}" height="${2 * q + 20}"/>${mark(f, x, y)}<text class="un" x="${x + q + 14}" y="${y - 3}">${f.id}</text><text class="ud" x="${x + q + 14}" y="${y + 19}">${label}</text></g>`; }).join("")}`;
};
const grow = () => {
  cancelAnimationFrame(raf);
  const to = +$("reach").value, step = () => {
    shown += (to - shown) * .16; if (Math.abs(to - shown) < .2 || still) shown = to;
    $("blast").setAttribute("r", L.R0 + shown * L.k);
    if (shown !== to) raf = requestAnimationFrame(step);
  }; step();
};
const panel = () => {
  const f = files.find((x) => x.id === sel), st = state(f, +$("reach").value);
  $("v-name").textContent = f.where;
  $("v-tag").textContent = { same: f.src ? "Reported: critical" : "Confirmed: an identical copy", near: "Review: shared lineage", off: "Outside the search distance" }[st];
  $("v-tag").className = "tag " + { same: "hot", near: "mid", off: "" }[st];
  $("v-text").textContent = f.text; $("d-cap").textContent = f.cap;
  $("d-code").replaceChildren(...f.code.map(([c, line]) => { const i = document.createElement("i"); i.className = c; i.textContent = line || " "; return i; }));
};
const pick = (id) => { sel = id; draw(); panel(); $("svg").querySelector(`[data-id="${id}"]`).focus({ preventScroll: true }); };
$("svg").onclick = (e) => { const g = e.target.closest(".u"); if (g) pick(g.dataset.id); };
$("svg").onkeydown = (e) => { const g = e.target.closest(".u"); if (g && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); pick(g.dataset.id); } };
$("reach").oninput = () => { $("reach-v").textContent = $("reach").value; draw(); panel(); grow(); };
const ro = new ResizeObserver(() => { L = layout(); draw(); grow(); });
ro.observe($("zone")); sel = "cosmetic-fork"; draw(); panel(); grow();
$("copy").onclick = async () => {
  try { await navigator.clipboard.writeText($("cmd").textContent); $("copy").textContent = "Copied"; }
  catch { $("copy").textContent = "Select the text to copy it"; }
  setTimeout(() => { $("copy").textContent = "Copy"; }, 1800);
};
}
