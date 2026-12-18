fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var_os("PROTOC").is_none() {
        let protoc_path = protoc_bin_vendored::protoc_bin_path()?;
        std::env::set_var("PROTOC", protoc_path);
    }

    let kestrel_proto = "../../proto/kestrel/runtime/v1/runtime.proto";
    let cri_proto = "../../proto/cri/runtime/v1/api.proto";
    println!("cargo:rerun-if-changed={kestrel_proto}");
    println!("cargo:rerun-if-changed={cri_proto}");

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&[kestrel_proto, cri_proto], &["../../proto"])?;

    Ok(())
}
