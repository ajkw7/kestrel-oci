# Kestrel — Mini Container Runtime & Kubernetes Operator

Kestrel is a modular Rust workspace implementing an OCI container runtime (Linux namespaces, cgroups v2, OverlayFS, `pivot_root`, and OCI Distribution v2 image pulling) paired with a Kubernetes operator for the `MicroWorkload` custom resource (`kestrel.io/v1alpha1`).

## Workspace Architecture

| Crate | Purpose |
| --- | --- |
| `crates/kestrel-cgroups` | Cgroups v2 hierarchy management (`cpu.max`, `cpu.weight`, `memory.max`, `memory.high`, `memory.swap.max`, `pids.max`, `io.max`, `cgroup.procs`, `cgroup.freeze`, `cgroup.kill`), Kubernetes CPU/memory quantity parsing, and usage stat readers. |
| `crates/kestrel-overlayfs` | OverlayFS mount option builder/escaper, Linux `mount(2)`/`umount2(2)` backend, cross-platform simulated OverlayFS backend honoring OCI whiteouts (`.wh.<name>` and `.wh..wh..opq`), and `upperdir` diff inspection. |
| `crates/kestrel-oci` | Image reference canonicalization, OCI Distribution v2 client with `WWW-Authenticate` Bearer challenge exchange, multi-arch manifest index resolution, SHA-256 verified content-addressable blob store, path-traversal-safe tar/gzip extraction, and an embedded Axum `MockRegistry`. |
| `crates/kestrel-runtime` | OCI Runtime Spec (`1.0.2`) generation, atomic `state.json` store, real Linux namespace container engine (`unshare`, PID 1 grandchild fork, `pivot_root`, `/proc`/`/sys`/`/dev` mounts, rootless `uid_map`/`gid_map`, capability dropping, `PR_SET_NO_NEW_PRIVS`, `execve`), and cross-platform `SimulatedContainerRuntime`. |
| `crates/kestrel-operator` | `MicroWorkload` CRD schema/manifest, Kubernetes API client (CRUD, `/status` merge-patch, finalizers, `?watch=true` NDJSON stream), level-triggered `Reconciler` (finalizers, scaling, rolling updates via `spec_hash`, self-healing per `restartPolicy`), Watch `Controller`, and embedded `MockKubeServer`. |
| `crates/kestrel-cli` | `kestrel` CLI (`pull`, `images`, `rmi`, `run`, `ps`, `inspect`, `logs`, `stop`, `rm`, `crd`, `operator run`, `operator demo`). |

## Quick Start

```powershell
# Run full unit + integration test suite
cargo test --workspace --offline

# Run strict clippy checks
cargo clippy --workspace --all-targets --offline

# Cross-check Linux-only syscall, namespace, pivot_root & overlayfs code
cargo check --workspace --target x86_64-unknown-linux-gnu --no-default-features --offline

# Print the MicroWorkload CRD JSON
cargo run --offline -p kestrel-cli -- crd

# Run the self-contained operator demo (MockRegistry + MockKubeServer + Reconciler)
cargo run --offline -p kestrel-cli -- operator demo
```

## Kubernetes Deployment Manifests

- `deploy/crd-microworkload.yaml` — `MicroWorkload` CRD definition
- `deploy/operator-rbac.yaml` — `ServiceAccount`, `ClusterRole`, and `ClusterRoleBinding`
- `deploy/example-microworkload.yaml` — sample workload manifest

## License

Apache-2.0
