# kestrel-oci fuzz target

[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) target for image layers, which come from whoever built the image:

- `unpack_layer` — `store::unpack_tar_safely` on tar archives of arbitrary files, links, whiteouts and extended headers. Fails if anything outside the layer's directory is created, changed or linked to.

## Run

```sh
cargo install cargo-fuzz
cd crates/kestrel-oci
cargo +nightly fuzz run unpack_layer -- -max_total_time=300
```

Needs nightly Rust on Linux or WSL. It is much faster if `TMPDIR` is on a tmpfs, such as `TMPDIR=/dev/shm`. Run it as an ordinary user: as root, layers may also create devices.
