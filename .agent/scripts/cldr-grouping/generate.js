/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory trees
 * that contain nothing else
 *
 * generate.js: derives the digit-grouping table of src/cli.rs from the Unicode
 * CLDR data that ICU carries, and verifies the lookup against ICU.
 *
 * Authors: Chris Morrison
 *
 * Copyright (C) 2026 Xanagobe Development Operations
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see https://www.gnu.org/licenses/.
 *
 * How the table of src/cli.rs is regenerated (from this folder, with a Node.js
 * whose ICU carries the CLDR version wanted; CLDR 48.0 came from ICU 78.2 in
 * Node 24.14.1 on 30th November 2026):
 *
 *   1. node generate.js > table.tsv 2> report.txt
 *      derives each locale's grouping from ICU and verifies that the lookup
 *      src/cli.rs performs reproduces ICU for every combination of language,
 *      script and territory; report.txt must show no mismatch.
 *   2. node emit.js table.tsv > entries.rs.txt
 *      renders the Rust entries of the table.
 *   3. In src/cli.rs, replace the entries of the table with the single line
 *      "        // @@TABLE@@", then: python3 -I splice.py ../../../src/cli.rs entries.rs.txt
 *   4. node cases.js > cases.tsv, then
 *      cargo run --release --manifest-path check/Cargo.toml -- cases.tsv
 *      checks Grouping::for_locale itself against ICU for every POSIX locale
 *      name, three numbers each; it must report no failure.
 *
 * The generated files (*.tsv, *.txt) are not kept: they are rebuilt from ICU.
 * *************************************************************************** */

// Generates the digit-grouping table of src/cli.rs from the CLDR data that
// ICU carries (Node's Intl.NumberFormat), and verifies that the lookup the
// Rust code performs reproduces ICU for every language, language-territory,
// language-script and language-script-territory combination enumerated.
//
// Usage: node generate.js > table.rs.txt   (a report goes to stderr)

'use strict';

const letters = 'abcdefghijklmnopqrstuvwxyz';
const LETTERS = letters.toUpperCase();

// ---------------------------------------------------------------------------
// The shape of a locale's grouping, measured from ICU with Latin digits.
// ---------------------------------------------------------------------------

const SEPARATORS = {
  ',': 'Comma',
  '.': 'FullStop',
  "'": 'Apostrophe',
  ' ': 'NoBreakSpace',
  ' ': 'NarrowNoBreakSpace',
  '’': 'RightSingleQuotationMark',
  '،': 'ArabicComma',
  '٬': 'ArabicThousandsSeparator',
};

const cache = new Map();
function shape(tag) {
  if (cache.has(tag)) return cache.get(tag);
  const nf = new Intl.NumberFormat(tag + '-u-nu-latn', { maximumFractionDigits: 0 });
  const big = nf.format(1234567890123);
  if (!/^[0-9]/.test(big)) throw new Error(`${tag}: not Latin digits: ${big}`);
  const parts = big.split(/([^0-9]+)/);
  const groups = parts.filter((_, i) => i % 2 === 0).map((g) => g.length);
  const seps = [...new Set(parts.filter((_, i) => i % 2 === 1))];
  let result;
  if (seps.length === 0) {
    result = { separator: 'Comma', primary: 0, secondary: 0, minimum: 1 };
  } else {
    if (seps.length !== 1) throw new Error(`${tag}: several separators ${JSON.stringify(seps)}`);
    const separator = SEPARATORS[seps[0]];
    if (!separator) throw new Error(`${tag}: unknown separator U+${seps[0].codePointAt(0).toString(16)}`);
    const reversed = groups.slice().reverse();
    const primary = reversed[0];
    const secondary = reversed[1];
    // Every group after the second must have the secondary size, except the
    // leading one, which may be shorter.
    for (let i = 1; i < reversed.length - 1; i += 1) {
      if (reversed[i] !== secondary) throw new Error(`${tag}: irregular groups ${groups}`);
    }
    // The minimum grouping digits: the fewest digits in front of the first
    // separator for grouping to be used at all, found by trying ever longer
    // numbers 1, 12, 123, ...
    let minimum = null;
    for (let length = primary + 1; length <= primary + 4; length += 1) {
      const n = Number('123456789'.slice(0, length).padEnd(length, '0'));
      if (/[^0-9]/.test(nf.format(n))) { minimum = length - primary; break; }
    }
    if (minimum === null) throw new Error(`${tag}: no minimum found`);
    result = { separator, primary, secondary, minimum };
  }
  cache.set(tag, result);
  return result;
}

const key = (s) => `${s.separator}/${s.primary}/${s.secondary}/${s.minimum}`;
const COMMA = { separator: 'Comma', primary: 3, secondary: 3, minimum: 1 };

// ---------------------------------------------------------------------------
// What to enumerate.
// ---------------------------------------------------------------------------

// Languages: every two- and three-letter code that ICU has data for, less
// the three-letter aliases of other codes (ISO 639-2 and 639-3 synonyms such
// as "fra" or "deu", which POSIX locale names never use because glibc names
// a language by its ISO 639-1 code where it has one). The two-letter
// aliases (iw, in, ji, jw, mo, sh, tl) are kept: old locale names use them.
const languages = [];
for (const a of letters) for (const b of letters) languages.push(a + b);
for (const a of letters) for (const b of letters) for (const c of letters) languages.push(a + b + c);
const supported = languages.filter((l) => {
  try {
    if (Intl.NumberFormat.supportedLocalesOf([l], { localeMatcher: 'lookup' }).length === 0) return false;
  } catch { return false; }
  return l.length === 2 || Intl.getCanonicalLocales(l)[0] === l;
});

// Territories: every ISO 3166 code that has a name, and the UN M.49 areas
// that CLDR uses as parents (001 world, 150 Europe, 419 Latin America).
const regionNames = new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' });
const territories = [];
for (const a of LETTERS) for (const b of LETTERS) {
  const code = a + b;
  if (regionNames.of(code) !== undefined) territories.push(code);
}
territories.push('001', '150', '419');

// Scripts that POSIX locale modifiers name: @latin, @cyrillic,
// @devanagari, and Tatar's @iqtelif (Latin).
const scripts = ['Latn', 'Cyrl', 'Deva'];

// ---------------------------------------------------------------------------
// The lookup that the Rust code performs, over the table being built.
// ---------------------------------------------------------------------------

const table = new Map(); // "language|script|territory" -> shape
const get = (l, s, t) => table.get(`${l}|${s}|${t}`);
// ICU's fallback: a tag with a script falls back from language-script-
// territory to language-script to language (the territory is ignored once
// the exact locale is missing); a tag without one from language-territory
// to language; and an unknown language to the root locale (COMMA).
function lookup(l, s, t) {
  if (s) return get(l, s, t) || get(l, s, '') || get(l, '', '') || COMMA;
  return get(l, '', t) || get(l, '', '') || COMMA;
}

const tagOf = (l, s, t) => [l, s, t].filter(Boolean).join('-');
let added = { language: 0, territory: 0, script: 0, scriptTerritory: 0 };

// 1. Languages.
for (const l of supported) {
  const s = shape(l);
  if (key(s) !== key(COMMA)) { table.set(`${l}||`, s); added.language += 1; }
}
// 2. Language and script (before territories, so that the lookup of a
// script-territory pair can fall back to the script).
for (const l of supported) for (const sc of scripts) {
  const s = shape(tagOf(l, sc, ''));
  if (key(s) !== key(lookup(l, sc, ''))) { table.set(`${l}|${sc}|`, s); added.script += 1; }
}
// 3. Language and territory.
for (const l of supported) for (const t of territories) {
  const s = shape(tagOf(l, '', t));
  if (key(s) !== key(lookup(l, '', t))) { table.set(`${l}||${t}`, s); added.territory += 1; }
}
// 4. Language, script and territory.
for (const l of supported) for (const sc of scripts) for (const t of territories) {
  const s = shape(tagOf(l, sc, t));
  if (key(s) !== key(lookup(l, sc, t))) { table.set(`${l}|${sc}|${t}`, s); added.scriptTerritory += 1; }
}

// ---------------------------------------------------------------------------
// Verification: the finished table reproduces ICU everywhere.
// ---------------------------------------------------------------------------

let checked = 0;
let failures = 0;
for (const l of supported) {
  for (const sc of ['', ...scripts]) {
    for (const t of ['', ...territories]) {
      checked += 1;
      if (key(shape(tagOf(l, sc, t))) !== key(lookup(l, sc, t))) {
        failures += 1;
        console.error('MISMATCH', tagOf(l, sc, t), key(shape(tagOf(l, sc, t))), key(lookup(l, sc, t)));
      }
    }
  }
}
// Unknown languages fall back to COMMA, as ICU's root locale does.
for (const l of ['xx', 'qqq', 'c', 'posix']) {
  checked += 1;
  let icu;
  try { icu = shape(l); } catch { icu = COMMA; }
  if (key(icu) !== key(COMMA)) { failures += 1; console.error('ROOT MISMATCH', l, key(icu)); }
}

console.error(JSON.stringify({
  icu: process.versions.icu, cldr: process.versions.cldr, node: process.version,
  languages: supported.length, territories: territories.length, scripts: scripts.length,
  added, entries: table.size, checked, failures,
}));

// ---------------------------------------------------------------------------
// Output: the entries sorted bytewise by (language, script, territory).
// ---------------------------------------------------------------------------

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const entries = [...table.entries()].map(([k, s]) => [...k.split('|'), s]);
entries.sort((a, b) => cmp(a[0], b[0]) || cmp(a[1], b[1]) || cmp(a[2], b[2]));
const styles = new Map();
for (const e of entries) {
  const k = key(e[3]);
  styles.set(k, (styles.get(k) || 0) + 1);
}
console.error('styles:', JSON.stringify([...styles.entries()]));
for (const [l, sc, t, s] of entries) {
  console.log(`${l}\t${sc}\t${t}\t${key(s)}`);
}
