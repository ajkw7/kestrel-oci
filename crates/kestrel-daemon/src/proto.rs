#[allow(
    clippy::all,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    warnings
)]
pub mod v1 {
    tonic::include_proto!("kestrel.runtime.v1");
}

#[allow(
    clippy::all,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    warnings
)]
pub mod cri_v1 {
    tonic::include_proto!("runtime.v1");
}
