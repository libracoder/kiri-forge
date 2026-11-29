//! `kfg`: the name people type for Kiri Forge.
//!
//! It is the same program as `kiri-forge`, built from the same source, and it
//! shows `kfg` in its help and messages. `kiri-forge` stays because Kiri's
//! engine finds and runs the builder under that name.

#[path = "kiri-forge.rs"]
mod cli;

fn main() {
    cli::main();
}
