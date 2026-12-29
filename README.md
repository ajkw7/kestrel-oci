# Kestrel

Rust OCI container runtime and gRPC/CRI node daemon (`kestreld`: namespaces, cgroups v2, OverlayFS, `pivot_root`, OCI Distribution v2 pull) paired with a Go Kubernetes operator (`kestrel-operator`) for `MicroWorkload` (`kestrel.io/v1alpha1`).

Supports three Kubernetes modes: `runtimeClassName: kestrel` via `containerd` + `kestrel-runc`, direct CRI `runtime.v1` in `kestreld`, and the `MicroWorkload` CRD operator.

## Quick start

```powershell
cargo build --bin kestreld --offline

cd operator
go run ./cmd/kestrel-operator crd
go run ./cmd/kestrel-operator demo
```

## Installing the operator

The operator starts the containers of `MicroWorkload` objects through the `kestreld` of the node it runs on. All of them therefore run on that one node. `kestreld` must already run there, as root, with its default socket `/run/kestrel/kestreld.sock`.

No image is published yet. Build it, and push it to a registry that the cluster can reach:

```bash
docker build -t registry.example.com/kestrel-operator:0.1.0 operator
docker push registry.example.com/kestrel-operator:0.1.0
```

Enter that name in `deploy/kustomization.yaml`, as `newName: registry.example.com/kestrel-operator` below `name: kestrel-operator`. Then label the node and install:

```bash
kubectl label node <node> kestrel.io/operator=true
kubectl apply -k deploy
kubectl apply -f deploy/example-microworkload.yaml
```

- **Label one node only.** If the operator moves to another node, it starts all workloads again there, and those on the old node go on running.
- It runs in the namespace `kestrel-system` and watches `default`. Change `--namespace` in `deploy/operator-deployment.yaml` for another one; an empty value means all.
- Whoever may create a `MicroWorkload` can mount any directory of the node, and so has root on it. Grant that right accordingly.
- The operator's pod runs as root, without capabilities, because only root may connect to the socket.
- If systemd starts `kestreld` with `RuntimeDirectory=kestrel`, also set `RuntimeDirectoryPreserve=yes`. Otherwise a restart replaces the directory, and the operator's pod keeps the old one until it is restarted.
- Delete all `MicroWorkload` objects before `kubectl delete -k deploy`. Without the operator, nothing removes their containers and finalizers, and the deletion hangs.

## CRI behaviour and limits

- Container output goes to kubelet's log file in the CRI format, copied four times a second. The order of lines between stdout and stderr, and their times, are therefore approximate.
- `ExecSync` kills the command and its process group at the timeout, and fails with `DEADLINE_EXCEEDED`.
- `hostNetwork`, `hostPID` and `hostIPC` are honoured. Containers of a pod share its network, and so `localhost`, and its IPC namespace with a `/dev/shm` of 64 MiB. A container that asks for the IPC mode `CONTAINER` gets its own of both.
- Containers get the pod's `/etc/resolv.conf`, `/etc/hostname` and `/etc/hosts`, as with containerd. `resolv.conf` has the pod's DNS settings, or else is a copy of the node's from when the pod started, also if that names a resolver on the node's `localhost`. `hosts` is a copy of the node's, over which kubelet mounts its own. Containers can change these files for the whole pod, unless their root filesystem is read-only.
- What a pod mounts itself takes precedence over these files and `/dev/shm`. They are also left out if they would first have to be created inside a volume that the pod mounts at `/etc` or `/dev`.
- A pod without a hostname, or on the node's network, has the node's.
- `shareProcessNamespace` works: a small pause process is then PID 1 and adopts orphans. `kubectl debug --target` joins the PID namespace of a running container of the same pod.
- Refused with an error: the network namespace modes `CONTAINER` and `TARGET`, a container in the node's network or IPC namespace in a pod that is not, `hostUsers: false`, privileged containers and SELinux labels.

Through CRI, `kubectl exec -it` gets a real terminal that can be resized, and `kubectl attach` passes on input. Attaching shows only new output.

## Pod networking

`kestreld` connects pods through CNI plugins, by the CNI specification up to version 1.1. **It needs a CNI configuration and plugins, which it does not bring along. Without them, only pods with `hostNetwork: true` start.** Every other pod fails with the reason, and kubelet reports the node's network as not ready.

- The first valid `.conflist`, `.conf` or `.json` file in `--cni-conf-dir` (default `/etc/cni/net.d`), by name, applies to all pods. It is read again for every pod. Most network add-ons for Kubernetes install one. For a single node, `deploy/10-kestrel.conflist` works with the reference plugins.
- Plugins are looked up in `--cni-bin-dir` (default `/opt/cni/bin`; several are separated by commas). One that runs longer than `--cni-timeout` seconds (default 60) is killed and has failed.
- Plugins that declare the capabilities `portMappings`, `dns` and `bandwidth` get the pod's host ports, its DNS settings, and the limits in its annotations `kubernetes.io/ingress-bandwidth` and `kubernetes.io/egress-bandwidth`. Without a plugin for them, host ports and bandwidth limits do not work, and a warning is logged.
- Each pod has a network namespace, pinned by a bind mount in `--netns-dir` (default `/run/netns`, where `ip netns` finds it). It does not depend on any process, so pods keep their network while `kestreld` is restarted. After a restart of the node it is gone, and kubelet replaces the pod.
- If a plugin fails to disconnect a pod, stopping and removing the pod fail as well, and kubelet tries again. The configuration that the pod was connected with is kept until then.
- `kestreld --simulate` runs no plugins. Its pods get addresses from `192.0.2.0/24`, a block for documentation, which lead nowhere.

Pods created by a `kestreld` from before it used CNI have a made-up address and no shared network. They are reported as not ready, and kubelet replaces them.

Not supported: plugins of a network in separate files (`loadOnlyInlinedPlugins: false`).

## Image layers

- As root, `kestreld` keeps owners, modes, device nodes, FIFOs and file capabilities (`security.capability`). Other extended attributes in an image are never applied, because some of them control OverlayFS or the host's security modules.
- Other users cannot create devices or set capabilities, and root of a user namespace cannot create devices. A pull then succeeds without them, and a warning per layer says how many were left out and names the first five.
- A character device 0:0 in a layer hides the file below it, like a `.wh.` file. OverlayFS knows no other meaning for it.
- Device nodes in an image cannot be opened. Kestrel mounts the root filesystem with `nodev`, also that of `kestrel-runc` bundles. `/dev` is a separate mount with the usual devices only.
- File capabilities give a process nothing by default, because containers run with `no_new_privs` (see [Security settings](#security-settings)). `kestreld` then also mounts root filesystems with `nosuid`, so a program such as `ping` starts even if the container lacks the capability on its file. In `kestrel-runc` bundles, and in containers that may gain privileges, the kernel refuses to start it.
- Layers unpacked by older versions are unpacked again, from the stored blobs, before a new container uses them. The first container of each image takes longer then, and the old directories need space until an image is removed. If a blob is missing, a warning says so and the old directory is used.
- Removing an image frees the layers that no container needs. For containers from the first version, which did not record their layers, `kestreld` looks at what is mounted. If such a container is not mounted, for example after a reboot, that only counts if `kestreld` runs as root in the host's PID namespace. Otherwise nothing is freed until the container is deleted, and a warning says so.
- The first version finds images that this one has pulled, so a downgrade does not pull them again. Exceptions are references whose file name is too long or already taken by another one: `a/b:v1` and `a_b:v1` share a name there. Images pulled by the version in between are found after they have been pulled again.
- Root of a user namespace can also unpack and mount layers, if all owners in the image are mapped there. Otherwise the pull fails.

## Security settings

These apply to a container's first process and to `exec`. What cannot be enforced stops the container from being created, both through CRI and from bundles (`kestrel-runc`).

- **`no_new_privs`** is always set unless something asks for the opposite, so that setuid programs and file capabilities give nothing. This is stricter than other runtimes.
  - A bundle turns it off with an explicit `"noNewPrivileges": false`. If the field is missing, it stays on. containerd and other managers written in Go leave `false` out, so with them it is on by default.
  - `kestrel-runc --allow-privilege-escalation`, or `KESTREL_ALLOW_PRIVILEGE_ESCALATION=1` in its environment, turns it off where the field is missing, as other runtimes do. containerd passes its environment on, so set the variable for its service (`systemctl edit containerd`). It then applies to all containers of `kestrel-runc`, except those whose bundle says `true`, as for pods with `allowPrivilegeEscalation: false`.
  - `kestreld --allow-privilege-escalation` turns it off for all containers of pods, except those with `allowPrivilegeEscalation: false`. CRI does not tell whether a pod asks for `true` or says nothing, so without the option neither has an effect.
  - Containers without it get no more than the capabilities in their own set, also through setuid programs. A command run in a container has the container's setting, and `process.json` can only make that stricter.
- **Seccomp:** profiles in a bundle, `Localhost` profiles and `RuntimeDefault`, which is containerd's and Docker's default profile. x86-64 and arm64 only. The filter is installed last, after capabilities are dropped and `no_new_privs` is set. Without `no_new_privs` it comes just before the change of user, so the profile must allow `setresuid`. Processes of another architecture are killed even if the profile lists it, so 32-bit programs do not run under a profile. `SCMP_ACT_NOTIFY` is refused.
- **Sysctls:** only those of the container's own network, IPC and UTS namespaces. The two that containerd and Docker set by themselves are skipped with a warning where they cannot be set.
- **AppArmor:** the profile must be loaded. `RuntimeDefault` means `kestrel-default`: on nodes with AppArmor, load `deploy/apparmor-kestrel-default` first. On hosts without AppArmor, that profile and the default ones of containerd, Docker, CRI-O and Podman are skipped with a warning, and any other is an error. A pod that names no profile gets none.
- **SELinux:** process and mount labels in a bundle. They are an error on hosts without SELinux, where container managers set none by themselves. `kestreld` itself sets no labels, also on hosts with SELinux.
- **Devices:** a filter on the container's cgroup, the same as runc's, only lets it open the usual devices, wherever the device node is. Devices that kubelet passes for a container, for example from a device plugin, and rules in a bundle (`linux.resources.devices`) add others. It needs a kernel with `CONFIG_CGROUP_BPF`. If it cannot be installed, the container is not created, as in runc. Exceptions, with a warning, are containers that may use all devices anyway, and those that another user than root starts in a user namespace. In a user namespace there is no filter: nobody can create devices there.
- Ambient capabilities in a bundle are left out with a warning.

## Container processes

Processes in containers start with the umask 0022, whatever that of `kestreld` or `kestrel-runc` is.

Containers get the usual links in `/dev` (`fd`, `stdin`, `stdout`, `stderr`, `ptmx`) and a private devpts. Existing files are kept. If a directory of the host is bind-mounted at `/dev`, nothing is created in it.

The output of `kestreld`'s containers reaches their logs through a small monitor process per container, which goes on running while `kestreld` is restarted. If systemd starts `kestreld`, set `KillMode=process` in its unit: otherwise a restart ends the monitors, and containers fail when they next write to stdout or stderr.

Once the output of a pod's container is in the log file for kubelet, the space of the runtime's own copy is given back, except for the last 16 MiB or a little more. `kestrel logs` then starts there. This needs a file system with holes, such as ext4 or XFS. The output of other containers is kept until they are deleted.

`kestreld --container-log-limit 100Mi` limits the logs of those other containers, from the native API or the operator, for stdout and stderr each. **Older output is then lost.** Up to 1 MiB more than the limit is kept, and `kestrel logs` can start in the middle of a line. The limit applies to containers that are created while it is set, and goes on working while `kestreld` is restarted. If the file system has no holes, `kestreld` does not start with this option.

`kestreld`, `kestrel` and `kestrel-runc` start themselves anew, with the argument `kestrel-container-helper`, for everything that has to be done inside a container before its command runs. That process and the monitors run from a sealed copy of the program in memory, so that no container can reach the program on the host. `kestreld` makes the copy once and keeps it, `kestrel-runc` for each `create` and `exec`. It needs `/proc`. Where the kernel refuses programs in memory, as with the sysctl `vm.memfd_noexec` at 2, the copy is on a read-only tmpfs of its own that is mounted nowhere. That takes `CAP_SYS_ADMIN`. If neither is possible, containers fail to start with an error that names both attempts. If the program does not run as root, the copy gets its capabilities, also those from the program's file. Containers do not.

Other programs that use `LinuxContainerRuntime` call `kestrel_runtime::run_helper_if_asked()` at the very start of `main`, or name a program that does with `with_helper`. `kestrel-init`, which does nothing else, is such a program. The tests use it, and packages do not need it.

## `kestrel-runc`

With `--log`, `kestrel-runc` writes errors and warnings to that file in runc's format (`--log-format text` or `json`), from which containerd takes the reason of a failure. `create` fails if the container cannot be set up or its command does not exist.

`kestrel-runc exec` supports `--pid-file`, `--console-socket` and `--detach` as containerd uses them. `--tty` without `--detach` uses the caller's own stdio and does not allocate a terminal. `kestrel-runc --simulate` enforces no security settings, and refuses bundles that ask for more than a container manager's defaults.

## Layout

- `crates/kestrel-{cgroups,overlayfs,oci,runtime,daemon,cli}` — runtime crates, `kestreld`, `kestrel`, and `runc`-compatible `kestrel-runc`.
- `proto/` — `kestrel.runtime.v1` and CRI `runtime.v1` protobuf definitions.
- `operator/` — Go operator (`controller-runtime` and stdlib backends, mock kube/registry, E2E tests).
- `deploy/` — `RuntimeClass`, `containerd` snippet, CNI network for `kestreld`, sample manifests, and the operator's installation (`kustomization.yaml`: CRD, RBAC, Deployment).

## Testing

```powershell
cargo test --workspace --offline
cargo clippy --workspace --all-targets --offline -- -D warnings

cd operator
go vet ./...
go test -v ./...
```

### Operator in a cluster

This installs the operator into a throwaway [kind](https://kind.sigs.k8s.io) cluster, with a simulated `kestreld` on its node. It needs Docker and a `kestreld` built for Linux:

```bash
kind create cluster --name kestrel-e2e
docker build -t kestrel-operator:0.1.0 operator
bash scripts/operator-e2e.sh target/debug/kestreld
kind delete cluster --name kestrel-e2e
```

### Tests that need root

Most container tests run in unprivileged user namespaces, and print `SKIPPED` with the reason where those are not available. Three of them need `newuidmap` (package `uidmap`) and a range for the user in `/etc/subuid`.

Eight more need real root, for device nodes, files of several users, groups in a new user namespace, setuid programs, `vm.memfd_noexec` and the device filter. This builds as the current user and runs only the test programs with `sudo`:

```bash
cargo --config "target.'cfg(target_os = \"linux\")'.runner = 'sudo'" test -p kestrel-runtime --test image_layers_tests -- --ignored
```

They use mount and PID namespaces of their own, a temporary directory, and a cgroup each, `/sys/fs/cgroup/kestrel-<test>`, which they remove.

The networking test needs root and the CNI reference plugins `bridge` and `host-local` in `/opt/cni/bin` (or in `KESTREL_TEST_CNI_BIN`). It runs in a network namespace of its own and leaves the node's network alone:

```bash
cargo test --offline --config 'target."cfg(unix)".runner="sudo -E"' -p kestrel-daemon --test cni_tests -- --ignored --nocapture
```

## Protobuf stubs

Regenerate Go protobuf stubs (Rust stubs build via `build.rs`). `mise install` gets `protoc` and the two Go plugins in the versions the stubs were made with:

```bash
protoc -I proto --go_out=operator/pkg/runtimepb --go_opt=module=github.com/ajkw7/kestrel-oci/operator/pkg/runtimepb \
  --go-grpc_out=operator/pkg/runtimepb --go-grpc_opt=module=github.com/ajkw7/kestrel-oci/operator/pkg/runtimepb \
  proto/kestrel/runtime/v1/runtime.proto
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
