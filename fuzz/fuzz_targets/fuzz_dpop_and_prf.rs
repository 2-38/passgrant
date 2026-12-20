#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    passgrant_core::fuzz_harness::fuzz_dpop_and_prf(data);
});
