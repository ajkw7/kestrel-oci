# Kestrel

Rust OCI container runtime and gRPC/CRI node daemon (`kestreld`: namespaces, cgroups v2, OverlayFS, `pivot_root`, OCI Distribution v2 pull) paired with a Go Kubernetes operator (`kestrel-operator`) for `MicroWorkload` (`kestrel.io/v1alpha1`).

- `crates/kestrel-{cgroups,overlayfs,oci,runtime,daemon,cli}` — runtime crates, `kestreld`, `kestrel`, and `runc`-compatible `kestrel-runc`.
- `proto/` — `kestrel.runtime.v1` and CRI `runtime.v1` protobuf definitions.
- `operator/` — Go operator (`controller-runtime` and stdlib backends, mock kube/registry, E2E tests).
- `deploy/` — `RuntimeClass`, `containerd` snippet, CRD, RBAC, and sample manifests.

Supports three Kubernetes modes: `runtimeClassName: kestrel` via `containerd` + `kestrel-runc`, direct CRI `runtime.v1` in `kestreld`, and the `MicroWorkload` CRD operator.

```powershell
cargo test --workspace --offline
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo build --bin kestreld --offline

cd operator
go vet ./...
go test -v ./...
go run ./cmd/kestrel-operator crd
go run ./cmd/kestrel-operator demo
```

Regenerate Go protobuf stubs (Rust stubs build via `build.rs`):

```bash
protoc -I proto --go_out=operator/pkg/runtimepb --go_opt=module=github.com/ajkw7/kestrel-oci/operator/pkg/runtimepb \
  --go-grpc_out=operator/pkg/runtimepb --go-grpc_opt=module=github.com/ajkw7/kestrel-oci/operator/pkg/runtimepb \
  proto/kestrel/runtime/v1/runtime.proto
```
