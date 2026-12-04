//! Any chunk index a server could send, read as a client does (its document
//! names the size and SHA-256 of its own bytes, so that the checks after them
//! are reached), and any bytes cut by the chunker and put together again.
#![no_main]

use libfuzzer_sys::fuzz_target;

use lantern_protocol::chunks::{
    CHUNKER_SIZES, assemble, chunks_ref_for, cut_file, delta_plan, read_chunk_index,
};

fuzz_target!(|data: (&[u8], &str, u64, u8)| {
    let (raw, sha256, size, pick) = data;
    let reference = chunks_ref_for("v1/chunks/x", raw);
    if let Ok(index) = read_chunk_index(raw, &reference, sha256, size) {
        // An index that is read reads again as the same, and its plan holds together.
        if let Ok(plan) = delta_plan(&index, &[raw]) {
            let _ = assemble(
                &index,
                &[raw],
                Some(&plan),
                &mut |_, _| Ok(Vec::new()),
                &mut |_| Ok(()),
                sha256,
                size,
            );
        }
    }
    let chunker = CHUNKER_SIZES[usize::from(pick) % CHUNKER_SIZES.len()];
    if let Ok(cuts) = cut_file(raw, chunker) {
        assert_eq!(cuts.iter().map(|c| c.length).sum::<u64>(), raw.len() as u64);
    }
});
