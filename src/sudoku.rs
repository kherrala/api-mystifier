//! Silly Enterprise Sudoku Proof-of-Humanity Gate (`SudokuGate.asmx`).
//!
//! When enabled, requesters cannot call any proxied API until they fetch a fresh randomized
//! 9x9 Sudoku puzzle from `POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle` and return the solved grid
//! in headers:
//! - `X-Sudoku-Challenge-Id: SDK-1999-...` (one-time-use, client-bound, time-limited)
//! - `X-Sudoku-Solution: r1|r2|r3|r4|r5|r6|r7|r8|r9` (9 rows of 9 digits separated by literal pipes `|`!)
//!
//! Includes a pure-Rust randomized puzzle generator (isomorphic digit/band/stack permutations of a
//! valid 9x9 grid), a strict row/col/3x3-box + clue verifier, and a fast backtracking solver used
//! by `mystifier-client` and our integration tests.

use crate::crypto::{hex_encode_upper, sha1, FastPrng};
use crate::platform::Instant;
use crate::soap_xmldsig::xml_escape;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct SudokuError {
    pub catalog_code: &'static str,
    pub detail: String,
}

impl SudokuError {
    fn new(catalog_code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            catalog_code,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SudokuChallenge {
    pub challenge_id: String,
    pub client_id: String,
    /// 81 cells in row-major order (`0` = empty cell to solve, `1..=9` = fixed clue).
    pub puzzle: [u8; 81],
    pub created_at: Instant,
    pub ttl_secs: u64,
}

impl SudokuChallenge {
    /// Pipe-separated 9-row puzzle string (`0` represents empty squares).
    pub fn piped_puzzle_string(&self) -> String {
        let mut rows = Vec::with_capacity(9);
        for r in 0..9 {
            let mut row = String::with_capacity(9);
            for c in 0..9 {
                let v = self.puzzle[r * 9 + c];
                row.push((b'0' + v) as char);
            }
            rows.push(row);
        }
        rows.join("|")
    }

    /// Pretty ASCII art box diagram for developers suffering in terminal logs.
    pub fn ascii_art_grid(&self) -> String {
        let mut out = String::new();
        out.push_str("+-------+-------+-------+\n");
        for r in 0..9 {
            out.push_str("| ");
            for c in 0..9 {
                let v = self.puzzle[r * 9 + c];
                if v == 0 {
                    out.push('.');
                } else {
                    out.push((b'0' + v) as char);
                }
                out.push(' ');
                if c % 3 == 2 {
                    out.push_str("| ");
                }
            }
            out.push('\n');
            if r % 3 == 2 {
                out.push_str("+-------+-------+-------+\n");
            }
        }
        out
    }

    /// Format the Sudoku challenge as gloriously bureaucratic Enterprise XML.
    pub fn to_challenge_xml(&self) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<myst:SudokuAptitudeChallenge xmlns:myst=\"urn:enterprise:mystifier:v1999\">\n\
  <myst:ChallengeId>{id}</myst:ChallengeId>\n\
  <myst:TtlSeconds>{ttl}</myst:TtlSeconds>\n\
  <myst:SubmissionInstructions>Fill every '0' with 1..9 obeying standard 9x9 Sudoku rules. Submit X-Sudoku-Challenge-Id and pipe-delimited X-Sudoku-Solution (9 rows separated by '|'). One-time use only.</myst:SubmissionInstructions>\n\
  <myst:PipedGrid>{grid}</myst:PipedGrid>\n\
  <myst:AsciiBoard><![CDATA[\n{art}]]></myst:AsciiBoard>\n\
</myst:SudokuAptitudeChallenge>\n",
            id = xml_escape(&self.challenge_id),
            ttl = self.ttl_secs,
            grid = self.piped_puzzle_string(),
            art = self.ascii_art_grid(),
        )
    }
}

/// Thread-safe server-side Sudoku Challenge Gate manager.
pub struct SudokuGate {
    inner: Mutex<SudokuInner>,
    blanks: usize,
    ttl_secs: u64,
}

struct SudokuInner {
    active: HashMap<String, SudokuChallenge>,
    prng: FastPrng,
}

impl SudokuGate {
    pub fn new(blanks: usize, ttl_secs: u64) -> Self {
        Self {
            inner: Mutex::new(SudokuInner {
                active: HashMap::new(),
                prng: FastPrng::from_entropy(0x50D0_C019_9900),
            }),
            blanks: blanks.clamp(1, 52),
            ttl_secs: ttl_secs.max(15),
        }
    }

    /// Issue a fresh randomized 9x9 Sudoku puzzle bound to `client_id`.
    pub fn issue_challenge(&self, client_id: &str) -> SudokuChallenge {
        let mut guard = self.inner.lock().unwrap();
        let solved = generate_random_solved_grid(&mut guard.prng);
        let mut puzzle = solved;

        // Poke `self.blanks` random holes
        let mut indices: [usize; 81] = core::array::from_fn(|i| i);
        for i in (1..81).rev() {
            let j = (guard.prng.next_u64() as usize) % (i + 1);
            indices.swap(i, j);
        }
        for &idx in indices.iter().take(self.blanks) {
            puzzle[idx] = 0;
        }

        let r = guard.prng.next_u64();
        let challenge_id = format!(
            "SDK-1999-{}",
            &hex_encode_upper(&sha1(format!("{}-{:016x}", client_id, r).as_bytes()))[..14]
        );

        let challenge = SudokuChallenge {
            challenge_id: challenge_id.clone(),
            client_id: client_id.to_string(),
            puzzle,
            created_at: Instant::now(),
            ttl_secs: self.ttl_secs,
        };

        // Sweep expired challenges if map grows large
        if guard.active.len() > 1024 {
            guard
                .active
                .retain(|_, c| c.created_at.elapsed() <= Duration::from_secs(c.ttl_secs));
        }
        guard.active.insert(challenge_id, challenge.clone());
        challenge
    }

    /// Verify and consume a one-time Sudoku solution submitted by `client_id`.
    pub fn verify_and_consume(
        &self,
        client_id: &str,
        challenge_id: Option<&str>,
        solution_str: Option<&str>,
    ) -> Result<(), SudokuError> {
        let cid = challenge_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SudokuError::new(
                    "E-6501",
                    "Missing X-Sudoku-Challenge-Id! Fetch a 9x9 Sudoku puzzle via POST /cgi-bin/SudokuGate.asmx?op=NewPuzzle first.",
                )
            })?;
        let sol_raw = solution_str
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SudokuError::new(
                    "E-6501",
                    "Missing X-Sudoku-Solution! Solve the 9x9 Sudoku and submit 9 pipe-delimited rows.",
                )
            })?;

        let sol_grid = parse_piped_sudoku(sol_raw)?;

        let mut guard = self.inner.lock().unwrap();
        let challenge = guard.active.remove(cid).ok_or_else(|| {
            SudokuError::new(
                "E-6504",
                format!(
                    "Sudoku challenge '{}' is unknown, already consumed, or expired (challenges are single-use)",
                    cid
                ),
            )
        })?;

        if challenge.client_id != client_id {
            return Err(SudokuError::new(
                "E-6504",
                "Sudoku challenge was issued to a different client identity",
            ));
        }
        if challenge.created_at.elapsed() > Duration::from_secs(challenge.ttl_secs) {
            return Err(SudokuError::new(
                "E-6504",
                format!(
                    "Sudoku challenge '{}' expired after {} seconds — solve faster!",
                    cid, challenge.ttl_secs
                ),
            ));
        }

        // Verify all original clues are preserved untouched
        for i in 0..81 {
            if challenge.puzzle[i] != 0 && sol_grid[i] != challenge.puzzle[i] {
                return Err(SudokuError::new(
                    "E-6503",
                    format!(
                        "Sudoku solution altered fixed clue at row {}, col {} (expected {}, got {})",
                        (i / 9) + 1,
                        (i % 9) + 1,
                        challenge.puzzle[i],
                        sol_grid[i]
                    ),
                ));
            }
        }

        // Verify every row, column, and 3x3 box has digits 1..=9 exactly once
        validate_completed_grid(&sol_grid)?;
        Ok(())
    }
}

/// Strictly parse a pipe-delimited 9x9 Sudoku grid (`9 rows x 9 digits` separated by `|`).
pub fn parse_piped_sudoku(s: &str) -> Result<[u8; 81], SudokuError> {
    let rows: Vec<&str> = s.trim().split('|').collect();
    if rows.len() != 9 {
        return Err(SudokuError::new(
            "E-6502",
            format!(
                "X-Sudoku-Solution MUST contain exactly 9 rows separated by '|' (found {} segments). Flat 81-char strings without pipes are rejected!",
                rows.len()
            ),
        ));
    }
    let mut grid = [0u8; 81];
    for (r, row) in rows.iter().enumerate() {
        let bytes = row.trim().as_bytes();
        if bytes.len() != 9 {
            return Err(SudokuError::new(
                "E-6502",
                format!(
                    "Sudoku row {} has length {} instead of 9",
                    r + 1,
                    bytes.len()
                ),
            ));
        }
        for (c, &b) in bytes.iter().enumerate() {
            if !(b'0'..=b'9').contains(&b) {
                return Err(SudokuError::new(
                    "E-6502",
                    format!("Non-digit character '{}' in Sudoku grid", b as char),
                ));
            }
            grid[r * 9 + c] = b - b'0';
        }
    }
    Ok(grid)
}

/// Format an 81-cell grid into pipe-delimited format (`r1|r2|...|r9`).
pub fn format_piped_sudoku(grid: &[u8; 81]) -> String {
    let mut rows = Vec::with_capacity(9);
    for r in 0..9 {
        let mut s = String::with_capacity(9);
        for c in 0..9 {
            s.push((b'0' + grid[r * 9 + c]) as char);
        }
        rows.push(s);
    }
    rows.join("|")
}

/// Validate that a 9x9 grid is a completely filled, valid Sudoku solution.
pub fn validate_completed_grid(grid: &[u8; 81]) -> Result<(), SudokuError> {
    for r in 0..9 {
        let mut mask = 0u16;
        for c in 0..9 {
            let v = grid[r * 9 + c];
            if !(1..=9).contains(&v) {
                return Err(SudokuError::new(
                    "E-6503",
                    format!(
                        "Unfilled or invalid digit {} at row {}, col {}",
                        v,
                        r + 1,
                        c + 1
                    ),
                ));
            }
            let bit = 1u16 << v;
            if (mask & bit) != 0 {
                return Err(SudokuError::new(
                    "E-6503",
                    format!("Duplicate digit {} in Sudoku row {}", v, r + 1),
                ));
            }
            mask |= bit;
        }
    }
    for c in 0..9 {
        let mut mask = 0u16;
        for r in 0..9 {
            let v = grid[r * 9 + c];
            let bit = 1u16 << v;
            if (mask & bit) != 0 {
                return Err(SudokuError::new(
                    "E-6503",
                    format!("Duplicate digit {} in Sudoku column {}", v, c + 1),
                ));
            }
            mask |= bit;
        }
    }
    for br in 0..3 {
        for bc in 0..3 {
            let mut mask = 0u16;
            for dr in 0..3 {
                for dc in 0..3 {
                    let v = grid[(br * 3 + dr) * 9 + (bc * 3 + dc)];
                    let bit = 1u16 << v;
                    if (mask & bit) != 0 {
                        return Err(SudokuError::new(
                            "E-6503",
                            format!("Duplicate digit {} in 3x3 box ({}, {})", v, br + 1, bc + 1),
                        ));
                    }
                    mask |= bit;
                }
            }
        }
    }
    Ok(())
}

/// Generate a randomized valid 9x9 Sudoku solution via isomorphic permutations.
fn generate_random_solved_grid(prng: &mut FastPrng) -> [u8; 81] {
    // Canonical valid Sudoku base pattern: ((r*3 + r/3 + c) % 9) + 1
    let mut digits = [1u8, 2, 3, 4, 5, 6, 7, 8, 9];
    for i in (1..9).rev() {
        let j = (prng.next_u64() as usize) % (i + 1);
        digits.swap(i, j);
    }

    let mut row_order = [0usize, 1, 2, 3, 4, 5, 6, 7, 8];
    let mut col_order = [0usize, 1, 2, 3, 4, 5, 6, 7, 8];
    // Shuffle rows within each 3-row band and columns within each 3-col stack
    for band in 0..3 {
        let base = band * 3;
        for i in (1..3).rev() {
            let j = (prng.next_u64() as usize) % (i + 1);
            row_order.swap(base + i, base + j);
            let k = (prng.next_u64() as usize) % (i + 1);
            col_order.swap(base + i, base + k);
        }
    }

    let transpose = (prng.next_u64() & 1) == 1;
    let mut grid = [0u8; 81];
    for r in 0..9 {
        for c in 0..9 {
            let rr = row_order[r];
            let cc = col_order[c];
            let base_idx = (rr * 3 + rr / 3 + cc) % 9;
            let val = digits[base_idx];
            if transpose {
                grid[c * 9 + r] = val;
            } else {
                grid[r * 9 + c] = val;
            }
        }
    }
    grid
}

/// Fast backtracking solver for 9x9 Sudoku (used by the Penitent Client and integration tests).
pub fn solve_sudoku_grid(puzzle: &[u8; 81]) -> Option<[u8; 81]> {
    let mut grid = *puzzle;
    if backtrack_solve(&mut grid) {
        Some(grid)
    } else {
        None
    }
}

fn backtrack_solve(grid: &mut [u8; 81]) -> bool {
    // MRV heuristic: pick empty cell with fewest valid candidates for sub-millisecond solving!
    let mut best_cell: Option<(usize, u16, u32)> = None;
    for i in 0..81 {
        if grid[i] == 0 {
            let r = i / 9;
            let c = i % 9;
            let used = used_mask(grid, r, c);
            let avail = (!used) & 0x03FE; // bits 1..=9
            let count = avail.count_ones();
            if count == 0 {
                return false;
            }
            if best_cell.map(|(_, _, bc)| count < bc).unwrap_or(true) {
                best_cell = Some((i, avail, count));
                if count == 1 {
                    break;
                }
            }
        }
    }

    let Some((cell, avail, _)) = best_cell else {
        return true; // All cells filled!
    };

    for d in 1..=9u8 {
        if (avail & (1u16 << d)) != 0 {
            grid[cell] = d;
            if backtrack_solve(grid) {
                return true;
            }
            grid[cell] = 0;
        }
    }
    false
}

fn used_mask(grid: &[u8; 81], r: usize, c: usize) -> u16 {
    let mut mask = 0u16;
    for k in 0..9 {
        let v1 = grid[r * 9 + k];
        if v1 != 0 {
            mask |= 1u16 << v1;
        }
        let v2 = grid[k * 9 + c];
        if v2 != 0 {
            mask |= 1u16 << v2;
        }
    }
    let br = (r / 3) * 3;
    let bc = (c / 3) * 3;
    for dr in 0..3 {
        for dc in 0..3 {
            let v = grid[(br + dr) * 9 + (bc + dc)];
            if v != 0 {
                mask |= 1u16 << v;
            }
        }
    }
    mask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_solve_verify_and_reject_reuse() {
        let gate = SudokuGate::new(35, 60);
        let ch = gate.issue_challenge("cli-sudoku");
        assert!(ch.challenge_id.starts_with("SDK-1999-"));
        assert_eq!(ch.puzzle.iter().filter(|&&v| v == 0).count(), 35);

        let solved = solve_sudoku_grid(&ch.puzzle).expect("generated puzzle must be solvable");
        let piped = format_piped_sudoku(&solved);

        // Flat unpiped string must be rejected
        let flat = piped.replace('|', "");
        let err_flat = gate
            .verify_and_consume("cli-sudoku", Some(&ch.challenge_id), Some(&flat))
            .unwrap_err();
        assert_eq!(err_flat.catalog_code, "E-6502");

        // Valid piped solution passes
        gate.verify_and_consume("cli-sudoku", Some(&ch.challenge_id), Some(&piped))
            .unwrap();

        // Reusing consumed challenge fails
        let err_reuse = gate
            .verify_and_consume("cli-sudoku", Some(&ch.challenge_id), Some(&piped))
            .unwrap_err();
        assert_eq!(err_reuse.catalog_code, "E-6504");
    }
}
