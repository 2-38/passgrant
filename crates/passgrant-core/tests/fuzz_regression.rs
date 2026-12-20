#![forbid(unsafe_code)]

//! Deterministic stable-Rust fuzz regression suite.
//!
//! Runs every seed corpus artifact under `fuzz/corpus/<target>/` plus thousands of
//! deterministic PRNG-mutated edge-case inputs through the exact same harness functions
//! used by `cargo-fuzz` (`fuzz/fuzz_targets/*.rs`), so CI verifies panic-free Fail-Closed
//! behavior on stable Rust on every commit.

use std::fs;
use std::path::PathBuf;

use passgrant_core::fuzz_harness::{
    fuzz_dpop_and_prf, fuzz_jcs, fuzz_mandate_chain, fuzz_webauthn_verify,
};

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn random_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len + 1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xff) as u8);
        }
        out
    }

    fn mutate(&mut self, input: &[u8]) -> Vec<u8> {
        let mut buf = input.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !buf.is_empty() => {
                    // Flip 1 bit
                    let i = self.next_usize(buf.len());
                    let b = self.next_usize(8);
                    buf[i] ^= 1u8 << b;
                }
                1 if !buf.is_empty() => {
                    // Overwrite with interesting boundary byte
                    const EDGE_BYTES: [u8; 16] = [
                        0x00, 0x01, 0x02, 0x1f, 0x20, 0x22, 0x2e, 0x30, 0x5c, 0x7f, 0x80, 0x81,
                        0x82, 0x84, 0xfe, 0xff,
                    ];
                    let i = self.next_usize(buf.len());
                    buf[i] = EDGE_BYTES[self.next_usize(EDGE_BYTES.len())];
                }
                2 if !buf.is_empty() => {
                    // Truncate
                    let new_len = self.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                3 => {
                    // Insert random byte
                    let pos = self.next_usize(buf.len() + 1);
                    let byte = (self.next_u64() & 0xff) as u8;
                    buf.insert(pos, byte);
                }
                4 if buf.len() >= 2 => {
                    // Delete a slice
                    let start = self.next_usize(buf.len());
                    let end = start + 1 + self.next_usize(buf.len() - start);
                    buf.drain(start..end);
                }
                _ => {
                    // Append small random chunk
                    let extra = self.random_bytes(16);
                    buf.extend_from_slice(&extra);
                }
            }
        }
        buf
    }
}

fn load_corpus(target: &str) -> Vec<Vec<u8>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let entries = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("Missing fuzz corpus directory {}: {e}", dir.display()));
    let mut seeds = Vec::new();
    for entry in entries {
        let path = entry.expect("read_dir entry").path();
        if path.is_file() {
            seeds.push(
                fs::read(&path)
                    .unwrap_or_else(|e| panic!("Failed reading seed {}: {e}", path.display())),
            );
        }
    }
    assert!(
        !seeds.is_empty(),
        "Fuzz corpus directory {} must contain at least one seed file",
        dir.display()
    );
    seeds
}

fn run_corpus_and_mutations(target: &str, seed: u64, iterations: usize, harness: fn(&[u8])) {
    let seeds = load_corpus(target);
    for s in &seeds {
        harness(s);
    }
    // Always test empty and single-byte boundary inputs
    harness(&[]);
    for b in [0x00u8, 0x02, 0x22, 0x30, 0x5b, 0x7b, 0x80, 0xff] {
        harness(&[b]);
    }

    let mut rng = XorShift64::new(seed);
    for i in 0..iterations {
        let input = if i % 3 == 0 {
            rng.random_bytes(256)
        } else {
            let base = &seeds[rng.next_usize(seeds.len())];
            rng.mutate(base)
        };
        harness(&input);
    }
}

#[test]
fn fuzz_regression_jcs() {
    run_corpus_and_mutations("fuzz_jcs", 0x5041_5353_0001, 2500, fuzz_jcs);
}

#[test]
fn fuzz_regression_webauthn_verify() {
    run_corpus_and_mutations(
        "fuzz_webauthn_verify",
        0x5041_5353_0002,
        2500,
        fuzz_webauthn_verify,
    );
}

#[test]
fn fuzz_regression_mandate_chain() {
    run_corpus_and_mutations(
        "fuzz_mandate_chain",
        0x5041_5353_0003,
        2500,
        fuzz_mandate_chain,
    );
}

#[test]
fn fuzz_regression_dpop_and_prf() {
    run_corpus_and_mutations(
        "fuzz_dpop_and_prf",
        0x5041_5353_0004,
        2500,
        fuzz_dpop_and_prf,
    );
}
