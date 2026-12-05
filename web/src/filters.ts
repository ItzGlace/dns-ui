// Log filters: a search box that understands key:value, a quick segment, filter chips with a
// value picker (counts per value, counted by the server), saved views and a result summary.
// Cells with data-f="key" data-v="value" add a filter on click (Alt+click excludes).
import { esc, icon } from './common';

export interface Cond { k: string; not?: boolean; vals?: string[]; text?: string; op?: string; n?: number }
export interface FState { f: Cond[]; seg: string; text: string }
export interface Field { k: string; label: string; icon?: string; fmt: (v: string) => string; text?: boolean; norm?: (s: string) => string; hidden?: boolean }
export interface View { name: string; f: Cond[]; seg?: string }
export interface FilterCfg {
  fields: Field[];
  seg?: { k: string; options: [string, string][] };
  views?: View[];
  store: string;
  placeholder?: string;
  extra?: string;
  alias?: Record<string, string>;
  ms?: boolean;
  cells?: HTMLElement;
  /** value counts for field k under the given conditions */
  values: (k: string, conds: Cond[], text: string) => Promise<{ v: string; n: number }[]>;
  /** the filters changed */
  apply: (conds: Cond[], text: string) => void;
}

/** turns the state into server conditions; skip leaves out one field (for its own value counts) */
export function conds(state: FState, segK: string | undefined, skip?: string): Cond[] {
  const out = state.f.filter(c => c.k !== skip).map(c => Object.assign({}, c));
  if (segK && state.seg && skip !== segK) out.push({ k: segK, vals: [state.seg] });
  return out;
}

export function filters(root: HTMLElement, cfg: FilterCfg) {
  const F: Record<string, Field> = {};
  cfg.fields.forEach(f => { F[f.k] = f; });
  let state: FState = { f: [], seg: '', text: '' };
  let saved: View[] = [];
  try { saved = JSON.parse(localStorage.getItem(cfg.store) || '[]'); } catch { /* ignore */ }

  root.innerHTML =
    '<div class="fbar">'
    + '<label class="search fsearch">' + icon('i-search', 'icon-14') + '<input class="mono" placeholder="' + esc(cfg.placeholder || 'Search, or country:IR ms>100') + '" aria-label="Search and filter"></label>'
    + '<div class="menu-wrap"><button type="button" class="btn" data-views>' + icon('i-layers', 'icon-14') + 'Views</button><div class="menu fviews" hidden></div></div>'
    + (cfg.extra || '')
    + '</div>'
    + '<div class="fbar2">'
    + (cfg.seg ? '<div class="seg fseg"></div>' : '')
    + '<div class="fchips"></div>'
    + '<div class="fadd-wrap"><button type="button" class="fadd">' + icon('i-plus', 'icon-14') + 'Filter</button><div class="fpop" hidden></div></div>'
    + '</div>'
    + '<div class="fsum"></div>';

  const input = root.querySelector<HTMLInputElement>('.fsearch input')!, chips = root.querySelector<HTMLElement>('.fchips')!, pop = root.querySelector<HTMLElement & { _f?: Cond; _k?: string }>('.fpop')!;
  const seg = root.querySelector<HTMLElement>('.fseg'), sum = root.querySelector<HTMLElement>('.fsum')!, vmenu = root.querySelector<HTMLElement>('.fviews')!;

  const active = () => !!(state.f.length || state.seg || state.text);
  function apply() {
    cfg.apply(conds(state, cfg.seg && cfg.seg.k), state.text);
    drawChips(); drawSeg();
  }

  function chipText(f: Cond): string {
    if (f.k === 'ms') return '<b>Response</b> ' + f.op + ' ' + f.n + ' ms';
    const fd = F[f.k], vals = f.vals || [];
    const v = f.text ? 'contains <span class="mono">' + esc(f.text) + '</span>'
      : (vals.length > 2 ? fd.fmt(vals[0]) + ', ' + fd.fmt(vals[1]) + ' +' + (vals.length - 2) : vals.map(fd.fmt).join(', '));
    return '<b>' + fd.label + '</b> ' + (f.not ? '<i class="fnot">is not</i> ' : '') + v;
  }
  function drawChips() {
    chips.innerHTML = state.f.map((f, i) => '<span class="fchip' + (f.not ? ' not' : '') + '" data-i="' + i + '"><button type="button" class="fchip-b" data-edit="' + i + '">' + chipText(f) + '</button><button type="button" class="fchip-x" data-rm="' + i + '" aria-label="Remove filter">' + icon('i-x', 'icon-14') + '</button></span>').join('')
      + (active() ? '<button type="button" class="fclear" data-clear>Clear all</button>' : '');
  }
  let segSeq = 0;
  async function drawSeg() {
    if (!seg || !cfg.seg) return;
    const sk = cfg.seg.k, opts = cfg.seg.options;
    const render = (counts: Record<string, number>, all: number | null) => {
      seg.innerHTML = ([['', 'All']] as [string, string][]).concat(opts).map(o => {
        const n = o[0] ? counts[o[0]] : all;
        return '<button type="button" data-seg="' + o[0] + '"' + (state.seg === o[0] ? ' class="on"' : '') + '>' + o[1] + (n == null ? '' : ' <b>' + n.toLocaleString('en-US') + '</b>') + '</button>';
      }).join('');
    };
    if (!seg.innerHTML) render({}, null);
    const my = ++segSeq;
    try {
      const vals = await cfg.values(sk, conds(state, sk, sk), state.text);
      if (my !== segSeq) return;
      const counts: Record<string, number> = {}; let all = 0;
      vals.forEach(v => { counts[v.v] = v.n; all += v.n; });
      render(counts, all);
    } catch { render({}, null); }
  }
  /** html under the filters: called by the page with the server's numbers */
  function summary(html: string) { sum.innerHTML = html; }

  // ---- value picker ----
  let editing: number | null = null;
  function fieldList() {
    pop.innerHTML = '<div class="fpop-h">Filter by</div>' + cfg.fields.filter(f => !f.hidden).map(f => '<button type="button" class="fpop-f" data-field="' + f.k + '">' + icon(f.icon || 'i-filter', 'icon-14') + f.label + '</button>').join('')
      + (cfg.ms ? '<button type="button" class="fpop-f" data-field="ms">' + icon('i-clock', 'icon-14') + 'Response time</button>' : '');
  }
  async function valuePicker(k: string, f?: Cond) {
    f = f || { k, not: false, vals: [], text: '' };
    if (k === 'ms') {
      f = f.op ? f : { k: 'ms', op: '>', n: 100 };
      pop.innerHTML = '<div class="fpop-h"><button type="button" class="fback" data-back aria-label="Back">‹</button>Response time</div>'
        + '<div class="fpop-ms"><div class="radios"><button type="button" data-op=">"' + (f.op === '>' ? ' class="on"' : '') + '>slower than</button><button type="button" data-op="<"' + (f.op === '<' ? ' class="on"' : '') + '>faster than</button></div>'
        + '<div class="input-group"><input class="input mono" type="number" min="1" value="' + f.n + '" data-msn><span class="addon">ms</span></div></div>'
        + '<div class="fpop-foot"><button type="button" class="btn btn--primary" data-ok>Apply</button></div>';
      pop._f = f; return;
    }
    const fd = F[k];
    pop._f = f; pop._k = k;
    const head = '<div class="fpop-h"><button type="button" class="fback" data-back aria-label="Back">‹</button>' + fd.label
      + '<div class="radios fis"><button type="button" data-not="0"' + (!f.not ? ' class="on"' : '') + '>is</button><button type="button" data-not="1"' + (f.not ? ' class="on"' : '') + '>is not</button></div></div>'
      + '<label class="search fpop-q">' + icon('i-search', 'icon-14') + '<input placeholder="' + (fd.text ? 'Contains…' : 'Find a value') + '" value="' + esc(f.text || '') + '" data-q></label>';
    pop.innerHTML = head + '<div class="fvals"><div class="empty">Counting…</div></div><div class="fpop-foot"><span class="c-sub"></span><button type="button" class="btn btn--primary" data-ok>Apply</button></div>';
    let vals: { v: string; n: number }[] = [];
    try { vals = await cfg.values(k, conds(state, cfg.seg && cfg.seg.k, k), state.text); } catch { /* none */ }
    if (pop._k !== k || pop.hidden) return;
    const chosen = f.vals || [];
    // keep chosen values visible even when the counts no longer list them
    chosen.forEach(v => { if (!vals.some(x => x.v === v)) vals.push({ v, n: 0 }); });
    const max = vals.length ? Math.max(...vals.map(x => x.n)) || 1 : 1;
    const box = pop.querySelector('.fvals')!;
    box.innerHTML = vals.slice(0, 60).map(x => '<label class="fval"><input type="checkbox" value="' + esc(x.v) + '"' + (chosen.indexOf(x.v) > -1 ? ' checked' : '') + '><span class="fv-l">' + fd.fmt(x.v) + '</span><span class="fv-bar"><i style="width:' + Math.max(4, x.n / max * 100) + '%"></i></span><span class="fv-n">' + x.n.toLocaleString('en-US') + '</span></label>').join('')
      + (vals.length ? '' : '<div class="empty">No values with the other filters</div>');
    pop.querySelector('.fpop-foot .c-sub')!.textContent = fd.text ? 'Typed text matches any value containing it' : vals.length + ' values';
  }
  const openPop = () => { pop.hidden = false; };
  function closePop() { pop.hidden = true; editing = null; pop._k = ''; }
  function commit(f: Cond) {
    const empty = f.k !== 'ms' && !(f.vals && f.vals.length) && !f.text;
    if (editing !== null && editing > -1) { if (empty) state.f.splice(editing, 1); else state.f[editing] = f; }
    else if (!empty) {
      const same = state.f.filter(x => x.k === f.k && !!x.not === !!f.not && !x.text && !f.text)[0];
      if (same) (f.vals || []).forEach(v => { if (same.vals!.indexOf(v) < 0) same.vals!.push(v); }); else state.f.push(f);
    }
    closePop(); apply();
  }

  root.addEventListener('click', e => {
    const t = e.target as HTMLElement;
    if (t.closest('.fadd-wrap, .fchip, .fbar .menu-wrap')) (e as any).__keep = true;
    if (t.closest('.fadd')) { editing = -1; fieldList(); openPop(); return; }
    const fb = t.closest('[data-field]'); if (fb) { valuePicker(fb.getAttribute('data-field')!); return; }
    if (t.closest('[data-back]')) { fieldList(); return; }
    const nb = t.closest('[data-not]'); if (nb) { pop._f!.not = nb.getAttribute('data-not') === '1'; pop.querySelectorAll('[data-not]').forEach(b => b.classList.toggle('on', b === nb)); return; }
    const ob = t.closest('[data-op]'); if (ob) { pop._f!.op = ob.getAttribute('data-op')!; pop.querySelectorAll('[data-op]').forEach(b => b.classList.toggle('on', b === ob)); return; }
    if (t.closest('[data-ok]')) {
      const f = pop._f!;
      if (f.k === 'ms') f.n = +pop.querySelector<HTMLInputElement>('[data-msn]')!.value || 1;
      else {
        f.vals = Array.from(pop.querySelectorAll<HTMLInputElement>('.fval input')).filter(c => c.checked).map(c => c.value);
        const q = pop.querySelector<HTMLInputElement>('[data-q]')!.value.trim().toLowerCase();
        f.text = (F[f.k].text && q && !f.vals.length) ? q : '';
      }
      commit(f); return;
    }
    const ed = t.closest('[data-edit]'); if (ed) { editing = +ed.getAttribute('data-edit')!; const f0 = JSON.parse(JSON.stringify(state.f[editing])); openPop(); valuePicker(f0.k, f0); return; }
    const rm = t.closest('[data-rm]'); if (rm) { state.f.splice(+rm.getAttribute('data-rm')!, 1); apply(); return; }
    if (t.closest('[data-clear]')) { state = { f: [], seg: '', text: '' }; input.value = ''; apply(); return; }
    const sb = t.closest('[data-seg]'); if (sb) { state.seg = sb.getAttribute('data-seg')!; apply(); return; }
    if (t.closest('[data-views]')) { drawViews(); vmenu.hidden = !vmenu.hidden; return; }
    const vw = t.closest('[data-view]'); if (vw) { const v = allViews()[+vw.getAttribute('data-view')!]; state = { f: JSON.parse(JSON.stringify(v.f)), seg: v.seg || '', text: '' }; input.value = ''; vmenu.hidden = true; apply(); return; }
    const dv = t.closest('[data-delview]'); if (dv) { e.stopPropagation(); saved.splice(+dv.getAttribute('data-delview')!, 1); store(); drawViews(); return; }
    if (t.closest('[data-saveview]')) {
      const nm = vmenu.querySelector<HTMLInputElement>('[data-vname]')!.value.trim(); if (!nm || !active()) return;
      saved.push({ name: nm, f: JSON.parse(JSON.stringify(state.f)), seg: state.seg }); store(); drawViews();
    }
  });
  pop.addEventListener('input', e => {
    const t = e.target as HTMLInputElement; if (!t.hasAttribute('data-q')) return;
    const q = t.value.toLowerCase();
    pop.querySelectorAll<HTMLElement>('.fval').forEach(l => { l.hidden = !!q && l.querySelector('input')!.value.toLowerCase().indexOf(q) < 0; });
  });
  document.addEventListener('click', e => {
    if ((e as any).__keep) return;
    const t = e.target as HTMLElement;
    if (!pop.hidden && !t.closest('.fadd-wrap') && !t.closest('.fchip')) closePop();
    if (!vmenu.hidden && !t.closest('.fbar .menu-wrap')) vmenu.hidden = true;
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') { closePop(); vmenu.hidden = true; } });

  // ---- views ----
  const allViews = () => (cfg.views || []).concat(saved);
  function store() { try { localStorage.setItem(cfg.store, JSON.stringify(saved)); } catch { /* ignore */ } }
  function drawViews() {
    const pre = (cfg.views || []).length;
    vmenu.innerHTML = '<div class="lbl">Views</div>' + allViews().map((v, i) => '<button type="button" data-view="' + i + '">' + icon(i < pre ? 'i-filter' : 'i-check', 'icon-16') + esc(v.name) + (i >= pre ? '<small data-delview="' + (i - pre) + '" title="Delete view">' + icon('i-trash', 'icon-14') + '</small>' : '') + '</button>').join('')
      + '<div class="sep"></div><div class="fsave"><input class="input" data-vname placeholder="Name this view"' + (active() ? '' : ' disabled') + '><button type="button" class="btn" data-saveview' + (active() ? '' : ' disabled') + '>Save</button></div>';
  }

  // ---- search box: key:value turns into chips on Enter, the rest searches names and clients ----
  const ALIAS = cfg.alias || {};
  function parse(str: string): string {
    const rest: string[] = [];
    str.split(/\s+/).filter(Boolean).forEach(tok => {
      let m = /^ms([<>])(\d+)$/i.exec(tok);
      if (m && cfg.ms) { state.f.push({ k: 'ms', op: m[1], n: +m[2] }); return; }
      m = /^(-?)([a-z]+):(.+)$/i.exec(tok);
      const k = m && (ALIAS[m[2].toLowerCase()] || m[2].toLowerCase());
      if (m && k && F[k]) {
        const fd = F[k], vals: string[] = [];
        let text = '';
        m[3].split(',').forEach(x => { const hit = fd.norm ? fd.norm(x) : x; if (fd.text && !fd.norm) text = x.toLowerCase(); else vals.push(hit); });
        state.f.push({ k, not: m[1] === '-', vals, text });
        return;
      }
      rest.push(tok);
    });
    return rest.join(' ');
  }
  let tmr = 0;
  input.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); input.value = parse(input.value); state.text = input.value.trim(); apply(); } });
  input.addEventListener('input', () => { clearTimeout(tmr); tmr = window.setTimeout(() => { if (/[:<>]/.test(input.value)) return; state.text = input.value.trim(); apply(); }, 300); });

  // ---- click a value in the table ----
  if (cfg.cells) cfg.cells.addEventListener('click', e => {
    const c = (e.target as HTMLElement).closest('[data-f]'); if (!c) return;
    e.preventDefault();
    const k = c.getAttribute('data-f')!, v = c.getAttribute('data-v')!, not = (e as MouseEvent).altKey;
    if (cfg.seg && k === cfg.seg.k && !not) { state.seg = v; apply(); return; }
    const same = state.f.filter(x => x.k === k && !!x.not === not && !x.text)[0];
    if (same) { if (same.vals!.indexOf(v) < 0) same.vals!.push(v); } else state.f.push({ k, not, vals: [v], text: '' });
    apply();
  });

  apply();
  return { get state() { return state; }, apply, summary, active };
}
