/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory trees
 * that contain nothing else
 *
 * cases.js: writes the POSIX locale names, and ICU's formatting of three
 * numbers in each, that check/ compares jetsam against (see generate.js).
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
 * *************************************************************************** */

// Writes cases.tsv: for every language ICU knows, alone and in every
// territory, with and without each script modifier of glibc, the POSIX
// locale name and ICU's formatting (Latin digits) of three numbers.
// Usage: node cases.js > cases.tsv
'use strict';
const letters = 'abcdefghijklmnopqrstuvwxyz';
const LETTERS = letters.toUpperCase();
const languages = [];
for (const a of letters) for (const b of letters) languages.push(a + b);
for (const a of letters) for (const b of letters) for (const c of letters) languages.push(a + b + c);
const supported = languages.filter((l) => {
  try {
    if (Intl.NumberFormat.supportedLocalesOf([l], { localeMatcher: 'lookup' }).length === 0) return false;
  } catch { return false; }
  return l.length === 2 || Intl.getCanonicalLocales(l)[0] === l;
});
const regionNames = new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' });
const territories = [''];
for (const a of LETTERS) for (const b of LETTERS) if (regionNames.of(a + b) !== undefined) territories.push(a + b);
territories.push('001', '150', '419');
const modifiers = [['', ''], ['latin', 'Latn'], ['cyrillic', 'Cyrl'], ['devanagari', 'Deva'], ['iqtelif', 'Latn']];
const numbers = [1234, 12345, 1234567];
const lines = [];
for (const l of supported) for (const t of territories) for (const [modifier, script] of modifiers) {
  const tag = [l, script, t].filter(Boolean).join('-');
  const nf = new Intl.NumberFormat(tag + '-u-nu-latn', { maximumFractionDigits: 0 });
  const name = l + (t ? '_' + t : '') + '.UTF-8' + (modifier ? '@' + modifier : '');
  lines.push(name + '\t' + numbers.map((n) => nf.format(n)).join('|'));
}
// Unknown languages and the C locale group as the root locale does.
for (const name of ['C', 'POSIX', 'C.UTF-8', 'xx_YY', 'qqq', '']) {
  lines.push(name + '\t' + numbers.map((n) => new Intl.NumberFormat('und-u-nu-latn').format(n)).join('|'));
}
process.stdout.write(lines.join('\n') + '\n');
console.error(`cases: ${lines.length}`);
