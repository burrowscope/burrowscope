// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

// DOM construction helpers.
//
// Security rule for the whole app: inventory data (VM names, annotations,
// paths...) is attacker-controllable, so it only ever reaches the page as
// text nodes. h() never parses HTML, accepts only whitelisted attributes,
// and refuses href values that are not in-page anchors.

const ATTRS = new Set([
  'id', 'type', 'for', 'name', 'placeholder', 'autocomplete', 'title', 'role',
  'tabindex', 'disabled', 'checked', 'required', 'accept', 'scope', 'colspan',
  'spellcheck', 'hidden', 'href', 'inputmode', 'maxlength',
]);

/**
 * Create an element. props: class, on<event>, aria-*, data-*, and ATTRS.
 * Children may be nodes, strings, numbers, arrays, or null/false (skipped).
 */
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, val] of Object.entries(props)) {
    if (val == null || val === false) continue;
    if (key === 'class') {
      el.className = val;
    } else if (key.startsWith('on') && typeof val === 'function') {
      el.addEventListener(key.slice(2).toLowerCase(), val);
    } else if (key === 'href') {
      if (typeof val !== 'string' || !val.startsWith('#')) throw new Error('only in-page hrefs are allowed');
      el.setAttribute('href', val);
    } else if (ATTRS.has(key) || key.startsWith('aria-') || key.startsWith('data-')) {
      el.setAttribute(key, val === true ? '' : String(val));
    } else {
      throw new Error('attribute not allowed: ' + key);
    }
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const c of children) {
    if (c == null || c === false) continue;
    if (Array.isArray(c)) append(el, c);
    else el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

// Fixed icon set. Path data is constant; nothing user-supplied reaches SVG.
const ICONS = {
  search: ['circle:11,11,7', 'm20 20-3.5-3.5'],
  refresh: ['M21 12a9 9 0 1 1-3-6.7', 'M21 4v5h-5'],
  download: ['M12 4v11', 'm7 10 5 5 5-5', 'M4 20h16'],
  upload: ['M4 20h16', 'M12 16V4', 'm7 9 5-5 5 5'],
  chevron: ['m9 6 6 6-6 6'],
  close: ['M6 6l12 12M18 6 6 18'],
  sort: ['m8 9 4-4 4 4', 'm16 15-4 4-4-4'],
  up: ['m8 14 4-4 4 4'],
  down: ['m8 10 4 4 4-4'],
  home: ['M4 11 12 4l8 7', 'M6 10v10h12V10'],
  info: ['circle:12,12,9', 'M12 11v5', 'M12 8h.01'],
  log: ['M4 6h16', 'M4 12h10', 'M4 18h13'],
  top: ['M12 19V6', 'm6 11 6-6 6 6'],
  power: ['M12 3v9', 'M6.3 7.3a8 8 0 1 0 11.4 0'],
  caret: ['m6 9 6 6 6-6'],
  more: ['M5 12h.01', 'M12 12h.01', 'M19 12h.01'],
  compare: ['M8 3v14', 'm4 13 4 4 4-4', 'M16 21V7', 'm12 11 4-4 4 4'],
  history: ['M3 12a9 9 0 1 0 3-6.7', 'M3 4v5h5', 'M12 8v4l3 2'],
  server: ['M4 5h16v6H4z', 'M4 13h9v6H4z', 'M18 14v6', 'M15 17h6'],
  calendar: ['M4 6h16v14H4z', 'M4 10h16', 'M8 3v4', 'M16 3v4'],
  report: ['M6 3h9l4 4v14H6z', 'M14 3v5h5', 'M9 13h7', 'M9 17h5'],
  table: ['M4 5h16v14H4z', 'M4 10h16', 'M10 10v9'],
  save: ['M5 4h11l3 3v13H5z', 'M8 4v5h7', 'M8 20v-6h8v6'],
  exit: ['M14 4h5v16h-5', 'M10 8l-4 4 4 4', 'M6 12h11'],
};

const SVGNS = 'http://www.w3.org/2000/svg';

export function icon(name, size = 19, viewBox = 24) {
  if (name === 'logo') return logo(size);
  const svg = document.createElementNS(SVGNS, 'svg');
  svg.setAttribute('width', size);
  svg.setAttribute('height', size);
  svg.setAttribute('viewBox', `0 0 ${viewBox} ${viewBox}`);
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  for (const d of ICONS[name] || []) {
    let node;
    if (d.startsWith('circle:')) {
      const [cx, cy, r] = d.slice(7).split(',');
      node = document.createElementNS(SVGNS, 'circle');
      node.setAttribute('cx', cx);
      node.setAttribute('cy', cy);
      node.setAttribute('r', r);
    } else {
      node = document.createElementNS(SVGNS, 'path');
      node.setAttribute('d', d);
    }
    svg.append(node);
  }
  return svg;
}

function svgEl(tag, attrs) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  return el;
}

// The gopher mascot (assets/burrowscope-gopher.svg). Colours come from the
// .logo-* rules in app.css, so it follows the light/dark theme. Each copy
// needs its own clip id. `size` is the height; the art is 32 × 18.8.
let logoCount = 0;
function logo(size) {
  const id = 'logo-clip-' + ++logoCount;
  const svg = svgEl('svg', { width: Math.round(size * 32 / 18.8), height: size, viewBox: '0 8.6 32 18.8', class: 'logo', 'aria-hidden': 'true', focusable: 'false' });
  const clip = svgEl('clipPath', { id });
  clip.append(svgEl('rect', { width: 32, height: 22.5 }), svgEl('ellipse', { cx: 16, cy: 22.5, rx: 11, ry: 3 }));
  const head = 'M8 28.2C8 22.2 8.4 18.2 9.5 15.4C10.8 12 13.2 10 16 10S21.2 12 22.5 15.4C23.6 18.2 24 22.2 24 28.2Z';
  const g = svgEl('g', { 'clip-path': `url(#${id})` });
  g.append(
    svgEl('circle', { class: 'logo-body', cx: 10.4, cy: 12, r: 2.5 }),
    svgEl('circle', { class: 'logo-body', cx: 21.6, cy: 12, r: 2.5 }),
    svgEl('circle', { class: 'logo-ear', cx: 10, cy: 11.6, r: 1.25 }),
    svgEl('circle', { class: 'logo-ear', cx: 22, cy: 11.6, r: 1.25 }),
    svgEl('path', { class: 'logo-body', d: head }),
  );
  svg.append(
    clip,
    svgEl('ellipse', { class: 'logo-mound', cx: 16, cy: 22.7, rx: 13, ry: 4.2 }),
    svgEl('ellipse', { class: 'logo-hole', cx: 16, cy: 22.5, rx: 11, ry: 3 }),
    g,
    svgEl('circle', { class: 'logo-ink', cx: 13.4, cy: 16.2, r: 1.35 }),
    svgEl('circle', { class: 'logo-ink', cx: 18.6, cy: 16.2, r: 1.35 }),
    svgEl('path', { class: 'logo-ink', d: 'M14.4 18.7h3.2c.5 0 .7.6.3 1L16.5 20.8a.7.7 0 0 1-1 0l-1.4-1.1c-.4-.4-.2-1 .3-1Z' }),
  );
  return svg;
}

// Chart SVG: only these elements and attributes. Geometry is computed from
// numbers; text (labels) goes in as text nodes, like everything else.
const SVG_TAGS = new Set(['svg', 'path', 'text', 'g', 'title']);
const SVG_ATTRS = new Set(['viewBox', 'width', 'height', 'd', 'x', 'y', 'class', 'role', 'text-anchor',
  'stroke-width', 'stroke-linecap', 'fill', 'aria-label', 'aria-hidden', 'focusable']);

/** Create an SVG element for a chart: s('path', { d: 'M0 0' }). */
export function s(tag, props = {}, ...children) {
  if (!SVG_TAGS.has(tag)) throw new Error('svg element not allowed: ' + tag);
  const el = document.createElementNS(SVGNS, tag);
  for (const [key, val] of Object.entries(props)) {
    if (val == null || val === false) continue;
    if (!SVG_ATTRS.has(key)) throw new Error('svg attribute not allowed: ' + key);
    el.setAttribute(key, String(val));
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

/** Replace all children of el. */
export function mount(el, ...children) {
  el.replaceChildren();
  append(el, children);
}
