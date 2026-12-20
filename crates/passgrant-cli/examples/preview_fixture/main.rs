mod data;

use std::{fs, path::Path};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Keep the README paths stable even with a custom Cargo build directory.
    let dir = Path::new("target/preview");
    if dir.join("chain.json").is_file() && dir.join("credential.json").is_file() {
        eprintln!("Reusing existing target/preview files. Use only synthetic data here.");
        return Ok(());
    }
    fs::create_dir_all("target")?;
    data::generate(dir)
}
