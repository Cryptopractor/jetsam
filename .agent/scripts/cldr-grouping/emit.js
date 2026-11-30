/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory trees
 * that contain nothing else
 *
 * emit.js: renders the table that generate.js derives as the Rust entries of
 * src/cli.rs (see generate.js for the whole workflow).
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

// Turns table.tsv (from generate.js) into the Rust entries of the table in
// src/cli.rs: one line per language, wrapped, indented by eight spaces.
// Usage: node emit.js table.tsv > entries.rs.txt
'use strict';
const fs = require('fs');

const NAMES = {
  'Comma/3/3/1': 'COMMA',
  'Comma/3/2/1': 'INDIAN',
  'Comma/3/3/3': 'COMMA_MIN3',
  'FullStop/3/3/1': 'DOT',
  'FullStop/3/3/2': 'DOT_MIN2',
  'NoBreakSpace/3/3/1': 'NBSP',
  'NoBreakSpace/3/3/2': 'NBSP_MIN2',
  'NoBreakSpace/2/2/1': 'NBSP_PAIRS',
  'NarrowNoBreakSpace/3/3/1': 'NNBSP',
  'Apostrophe/3/3/1': 'APOS',
  'Apostrophe/3/3/2': 'APOS_MIN2',
  'ArabicComma/3/3/1': 'ARABIC',
};

const rows = fs.readFileSync(process.argv[2], 'utf8').trim().split('\n').map((line) => line.split('\t'));
const byLanguage = new Map();
for (const [language, script, territory, style] of rows) {
  const name = NAMES[style];
  if (!name) throw new Error(`no name for ${style}`);
  if (!byLanguage.has(language)) byLanguage.set(language, []);
  byLanguage.get(language).push(`("${language}", "${script}", "${territory}", ${name})`);
}
const out = [];
const indent = '        ';
const width = 100;
for (const entries of byLanguage.values()) {
  let line = indent;
  for (const entry of entries) {
    const piece = `${entry},`;
    if (line.length > indent.length && line.length + 1 + piece.length > width) {
      out.push(line);
      line = indent;
    }
    line += (line.length > indent.length ? ' ' : '') + piece;
  }
  out.push(line);
}
console.log(out.join('\n'));
console.error(`rows: ${rows.length}`);
