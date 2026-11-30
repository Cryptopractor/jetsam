/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory trees
 * that contain nothing else
 *
 * check: compares jetsam::cli::Grouping::for_locale with ICU, through the
 * cases that cases.js writes (see generate.js for the whole workflow).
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

//! Compares jetsam::cli::Grouping::for_locale with ICU's output in cases.tsv.

use std::io::{BufRead, BufReader};

use jetsam::cli::Grouping;

fn main() {
    let path = std::env::args().nth(1).expect("cases.tsv");
    let file = std::fs::File::open(path).expect("open");
    let numbers = [1_234, 12_345, 1_234_567];
    let (mut checked, mut failed) = (0_usize, 0_usize);
    for line in BufReader::new(file).lines() {
        let line = line.expect("line");
        let (name, expected) = line.split_once('\t').expect("tab");
        let grouping = Grouping::for_locale(name);
        let actual: Vec<String> = numbers.iter().map(|&n| grouping.format(n)).collect();
        let actual = actual.join("|");
        checked += 1;
        if actual != expected {
            failed += 1;
            if failed <= 30 {
                println!("MISMATCH {name}: jetsam {actual:?}, ICU {expected:?}");
            }
        }
    }
    println!("checked {checked}, failed {failed}");
}
