use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use wasm_bindgen_cli_support::Bindgen;

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut out_dir: Option<PathBuf> = None;
    let mut input_wasm: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        if arg == "--out-dir" {
            let dir = args
                .next()
                .context("--out-dir requires a directory argument")?;
            out_dir = Some(PathBuf::from(dir));
        } else if input_wasm.is_none() {
            input_wasm = Some(PathBuf::from(arg));
        } else {
            bail!("unexpected argument: {}", arg.to_string_lossy());
        }
    }

    let out_dir = out_dir.context("missing --out-dir <DIR>")?;
    let input_wasm = input_wasm.context("missing <WASM_PATH>")?;

    let mut bindgen = Bindgen::new();
    bindgen.input_path(&input_wasm);
    bindgen.web(true)?;
    bindgen.typescript(true);
    bindgen.generate(&out_dir)?;
    Ok(())
}
