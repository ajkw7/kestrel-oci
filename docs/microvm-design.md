# MicroVM backend: design

Status: proposal, nothing is implemented. Code references and upstream facts are from 2026-12-26. Line numbers will drift.

## Summary

- A second runtime handler, `kestrel-vm`, runs each pod in its own virtual machine. The handler `kestrel` stays as it is and remains the default.
- **VMM:** Cloud Hypervisor, with virtiofsd for files. Firecracker has no way to share files, which pods need for their volumes. If only images without volumes had to run, Firecracker would be the better choice (see [VMM](#vmm)).
- **Guest:** a small kernel and an initramfs with one program, `kestrel-agent`. It uses the existing `LinuxContainerRuntime` inside the VM, so namespaces, cgroups, seccomp, exec and terminals are not written twice.
- **Host:** the VMM and virtiofsd run as internal Kestrel containers, as the pause process does today. That confines them with code that exists.
- **First milestone:** a pod of two containers without network, started through CRI in a VM, with their logs and exit codes, and nothing left after removal.

## Goal and threat model

Containers of the handler `kestrel` share the host's kernel. One kernel bug that a container can reach is enough to take over the node. With `kestrel-vm`, code in a pod must first take over the guest's kernel, or skip it, and then break out through a much smaller interface.

**The boundary is the pod.** Everything inside the VM is untrusted, including the guest kernel and the agent. Containers of one pod are separated from each other only as well as today.

| Protects against | Does not protect against |
|---|---|
| Bugs in the host kernel's system calls, file systems and network stack that a container could reach directly | Bugs in KVM, the VMM, virtiofsd, or the host's tap and `tc` code |
| Reading other pods' memory through a kernel bug | CPU side channels. These need microcode, core scheduling or SMT turned off |
| Escapes through `/proc`, cgroups, or a container's setup | Whatever is mounted into the pod: a writable `hostPath` of `/` gives the node away |
| | Attacks over the network, and use of the pod's service account |
| | A malicious node administrator. This is not confidential computing |

### What the guest can attack on the host

1. **KVM**, in the host kernel.
2. **The VMM**: virtio-net, virtio-vsock, the virtio-fs front end, and basic platform devices.
3. **virtiofsd**, which handles file requests that the guest makes up. It runs as root and keeps `CAP_DAC_OVERRIDE`, `CAP_CHOWN`, `CAP_SETUID`, `CAP_MKNOD` and others ([README][vfsd]). This is the most sensitive part.
4. **`kestreld` and the relay**, which read the agent's messages.

Four of the five published Cloud Hypervisor advisories concern disk images, virtio-block or virtio-pmem ([list][ch-adv]). This design has no disk and no pmem device, so those paths are not there. The fifth concerns its HTTP API, which only Kestrel can reach.

### How they are confined

Both programs run in internal containers made by the code behind `run_pause_container` ([lib.rs:140](../crates/kestrel-runtime/src/lib.rs#L140), [engine.rs:1397](../crates/kestrel-runtime/src/linux/engine.rs#L1397)): own namespaces, a read-only root with nothing but the program, `no_new_privs`, dropped capabilities, seccomp, and the device filter.

| | VMM | virtiofsd |
|---|---|---|
| User | not root | root, with only the capabilities it needs |
| Devices | `/dev/kvm` only. The tap comes as an open descriptor | none |
| Network | none of its own | none |
| Files | kernel, initramfs (read-only), its socket directory | the pod's shared directory only |
| Own hardening | seccomp per thread (on by default), `--landlock` | seccomp (on by default), `--inode-file-handles=never`, no `--killpriv-v2` |

- **`--inode-file-handles=never` is required.** By default virtiofsd uses file handles, and these reach every file on the same host file system, whatever the sandbox ([security notes][vfsd-sec]).
- All mounts in the shared directory are `nodev`. The root overlay already is ([linux_mount.rs:21](../crates/kestrel-overlayfs/src/linux_mount.rs#L21)); volumes must become so.
- What is read-only for the whole pod is mounted read-only on the host, not only in the guest.
- `kestreld` never opens a path that the guest can change, except without following links. This rules out letting the guest write log files into the shared directory: it could replace one by a link to a host file, and the log copier, which opens by path ([container_log.rs:81](../crates/kestrel-daemon/src/container_log.rs#L81)), would copy that file into the pod's log.
- Messages from the agent have a size limit, and all IDs, sizes and exit codes in them are checked.

## VMM

| | Cloud Hypervisor | Firecracker |
|---|---|---|
| Sharing files with the guest | virtio-fs, through virtiofsd ([docs][ch-fs]) | none. The [request][fc-fs] was closed in 2020, and Kata lists it as [unsupported][kata-virt] |
| Adding devices to a running VM | disk, fs, net, vsock, pmem ([docs][ch-hotplug]) | block, net and pmem, as a [developer preview][fc-hotplug] |
| Changing memory size | yes | yes, with [virtio-mem][fc-mem] |
| Confinement | seccomp and Landlock built in. No ready-made jailer | seccomp, and a ready-made [jailer][fc-jailer] |
| Host kernel | **6.8 or newer since v55.0**, before that 5.13 ([release notes][ch-rel]) | 5.10, 6.1, 6.18 ([policy][fc-kernel]) |
| Support for a release | about 12 weeks ([policy][ch-support]) | not compared |
| Attack surface | larger, plus virtiofsd | smaller |

**Why Cloud Hypervisor.** The difference is files. Kubernetes mounts service account tokens, ConfigMaps, Secrets, `emptyDir` and the pod's `/etc` files into nearly every pod, and updates some of them while it runs. Containers, and with them their images, also arrive after the VM has started. With Firecracker, every root file system must be built as a disk image and attached through the developer preview or through [placeholder drives][fc-patch]. Volumes must be copied in and do not follow later changes.

**What it costs.** virtiofsd is an additional privileged process that untrusted code talks to. The host needs a recent kernel. The pinned version must be renewed about every 12 weeks to keep getting fixes.

**What would change the choice.** If the aim is sandboxes that run an image without volumes, as for generated code, Firecracker is better: less attack surface, a jailer, and older host kernels. The agent, its protocol and the CRI changes would stay the same, since both VMMs offer the guest's vsock as a Unix socket with the same `CONNECT <port>` handshake ([Cloud Hypervisor][ch-vsock], [Firecracker][fc-vsock]). What starts the VMM therefore sits behind one small trait, which testing needs anyway.

**Others**

- **Kata Containers** already does all of this. Those who only need the isolation should use it with containerd. `kestreld` cannot simply call it: Kata plugs into containerd or CRI-O, and `kestreld` takes their place. Its agent could be reused, but the container code in it would replace Kestrel's own.
- **QEMU** does everything and has the largest attack surface.
- **Dragonball**, Kata's default, is part of Kata's runtime and not a separate program.
- **Own VMM on `kvm-ioctls`:** the most security-critical part would then be the least tested.

## Shape

```text
node
├─ kestreld                      CRI, CNI, images, overlay mounts
└─ <pod cgroup>/<sandbox ID>
   ├─ relay                      writes logs and exit codes, survives kestreld
   ├─ virtiofsd                  serves /run/kestrel/vm/<sandbox ID>/shared
   └─ cloud-hypervisor           vsock.sock, tap descriptor
      └─ guest
         ├─ init (PID 1)         mounts, adopts orphans
         └─ kestrel-agent        LinuxContainerRuntime, listens on vsock
            ├─ container A
            └─ container B
```

### One VM per pod

Containers of a pod share `localhost`, IPC and volumes, and may share a PID namespace. In one VM all of that works through ordinary namespaces. One VM per container would need a network between the VMs for `localhost`, could share neither IPC nor PIDs, and would pay the overhead several times. Kata does it per pod for the same reason ([docs][kata-virt]).

### Code

| Where | What |
|---|---|
| `crates/kestrel-vm-proto` (new) | Messages and framing. No `unsafe`, builds and is tested on every platform |
| `crates/kestrel-agent` (new) | The guest program: PID 1 and agent. Linux only, static |
| `kestrel-runtime`, module `vm` | `VmContainerRuntime`: starts VMs, speaks to agents, keeps state |
| `kestrel-daemon` | Chooses the runtime for each pod |

### Where the current interfaces do not fit

| Today | Problem | Change |
|---|---|---|
| `RuntimeBackend` is one runtime for the whole daemon ([service.rs:24](../crates/kestrel-daemon/src/service.rs#L24)), and streaming only knows a container ID ([streaming.rs:655](../crates/kestrel-daemon/src/streaming.rs#L655)) | Both kinds of pod run on one node | A routing `ContainerRuntime` that holds both and asks the VM runtime whether it knows the container or pod. Creation goes by the annotation `io.kubernetes.cri.sandbox-id` ([cri.rs:1717](../crates/kestrel-daemon/src/cri.rs#L1717)) |
| The handler must be empty or `kestrel` ([cri.rs:1484](../crates/kestrel-daemon/src/cri.rs#L1484)). `status` lists the same two ([cri.rs:2513](../crates/kestrel-daemon/src/cri.rs#L2513)) | | Accept and list `kestrel-vm` if the node can run it |
| The trait knows no pod, only its namespaces ([lib.rs:402-439](../crates/kestrel-runtime/src/lib.rs#L402-L439)) | A VM must exist before the first container and end after the last | New methods `start_sandbox`, `stop_sandbox`, `remove_sandbox` and `is_sandbox_running`, which by default do nothing and succeed |
| A container runs as long as its host PID does ([engine.rs:709](../crates/kestrel-runtime/src/linux/engine.rs#L709), [state.rs:32](../crates/kestrel-runtime/src/state.rs#L32)) | PIDs in the guest mean nothing on the host. Sending a signal to one would hit a stranger | `pid` stays empty for VM containers. The relay's record decides. `container_pids`, which promises host PIDs ([lib.rs:348](../crates/kestrel-runtime/src/lib.rs#L348)), returns `Unsupported` |
| `network_namespace` and `ipc_namespace` are host paths, `pid_namespace_of` leads to a host process ([spec.rs:410-415](../crates/kestrel-runtime/src/spec.rs#L410-L415), [engine.rs:255](../crates/kestrel-runtime/src/linux/engine.rs#L255)) | None of them exists in the guest | The VM runtime translates them. The agent uses its own namespaces |
| `connect_to_sandbox` returns a `TcpStream` ([lib.rs:456](../crates/kestrel-runtime/src/lib.rs#L456)), as streaming expects ([streaming.rs:949](../crates/kestrel-daemon/src/streaming.rs#L949)) | The way into a VM is a Unix socket | Return an enum of both |
| Creating a container from an image always mounts an overlay ([engine.rs:294](../crates/kestrel-runtime/src/linux/engine.rs#L294)). Bundles do not, but have no exit code or log ([engine.rs:742](../crates/kestrel-runtime/src/linux/engine.rs#L742)) | In the guest, the root is already there, and both are needed | A third way for the agent: a ready root, with a monitor |
| Pod statistics are the sum of the containers ([cri.rs:2386](../crates/kestrel-daemon/src/cri.rs#L2386)) | The VM's own use is missing | Take the pod's totals from the VM's host cgroup |
| Layers in use come from one runtime ([service.rs:40](../crates/kestrel-daemon/src/service.rs#L40)) | **Images of running VM pods would be deleted** | Join the lists of both |

Exec and attach fit as they are: `StreamingExecHandle` and `AttachHandle` hold boxed streams and functions, not descriptors ([lib.rs:84](../crates/kestrel-runtime/src/lib.rs#L84)).

## Guest

**Kernel.** A 6.18 long-term kernel with a small configuration kept in the repository: PVH boot, virtio (PCI, net, vsock, fs, balloon), OverlayFS, all namespaces, cgroup v2, seccomp, `CONFIG_CGROUP_BPF` for the device filter. No loadable modules and no vsock loopback. Whoever distributes a built kernel must also offer its source (GPL-2.0).

**Initramfs.** It holds `kestrel-agent`, statically linked, and empty directories. At boot it copies itself to a tmpfs and switches to it, because the first root file system cannot be used with `pivot_root`, which the runtime needs ([rootfs.rs:312](../crates/kestrel-runtime/src/linux/rootfs.rs#L312)). A disk image instead would add a block device and its attack surface.

**PID 1 and the agent are separate processes.** The runtime waits for its own children by PID ([engine.rs:1315](../crates/kestrel-runtime/src/linux/engine.rs#L1315)). A PID 1 that reaps everything would take their exit codes away. If the agent ends, PID 1 switches the VM off.

**Integrity.** Kernel and initramfs come from a directory that only root can write. `kestreld` checks them against SHA-256 sums in a manifest and records per pod which ones it started with.

### Root file systems

`kestreld` mounts each container's overlay on the host, as today, and binds the result into the pod's shared directory.

Mounting the overlay in the guest, over shared read-only layers, looks attractive, as writes would stay in the VM. It would be **wrong without further work**: Kestrel marks directories that hide the layers below with the attribute `trusted.overlay.opaque` ([layer_fs.rs:208](../crates/kestrel-oci/src/layer_fs.rs#L208)). Reading `trusted.*` takes `CAP_SYS_ADMIN` on the host, which virtiofsd gives up. The guest would not see the marks, and files deleted in an upper layer would come back.

Mounting on the host also keeps the size of the writable layer in the statistics ([cri.rs:1290](../crates/kestrel-daemon/src/cri.rs#L1290)) and the image clean-up working.

**One virtiofsd per pod**, for all roots and volumes. Containers are added after it has started, so later mounts must reach it. The shared directory is therefore a mount of its own with `rshared` propagation. virtiofsd turns its copy into a slave ([source][vfsd-src]), which should receive them. Milestone 1 has to prove that.

## Agent protocol

- **Transport:** vsock, always opened by the host, one connection for each operation. The host listens for nothing from the guest. The agent accepts only peers with CID 2, the host. Containers under the default seccomp profile cannot open vsock at all ([seccomp.rs:174](../crates/kestrel-runtime/src/seccomp.rs#L174)), but unconfined ones can.
- **Format:** a 4-byte length and a protobuf message (`prost` is already a dependency), at most 4 MiB. A request gets one response. For streams, frames follow it with a type: stdin, stdout, stderr, resize, end of input, exit code.
- **No gRPC**, as the trait is synchronous and one connection per operation needs no multiplexing.
- **Version:** the first exchange carries the protocol version and the agent's build. A new `kestreld` must still speak the version before, because VMs outlive its upgrade.
- **Lost connection:** the agent kills the command of an exec whose connection ends, as `cancel` promises today ([lib.rs:79](../crates/kestrel-runtime/src/lib.rs#L79)). Containers go on.

Operations: `Hello`, `ConfigureNetwork`, `CreateContainer`, `StartContainer`, `Signal`, `DeleteContainer`, `Inspect`, `Stats`, `UpdateResources`, `Pause`, `Resume`, `Exec`, `Attach`, `Output`, `ConnectPort`, `Shutdown`.

**Output and exit codes.** A container's output must reach the host while `kestreld` is not running. The relay, one per pod and started like the existing helper ([helper.rs:41](../crates/kestrel-runtime/src/linux/helper.rs#L41)), holds the `Output` connections. It appends to the same files in the host's state directory, and writes the same `exit_code` file, as the monitor does now. Copying logs for kubelet and attaching then work unchanged. If the relay falls behind, the container blocks on its output, as with a full pipe.

## CRI operations

| Operation | With `kestrel-vm` |
|---|---|
| `RunPodSandbox` | As today up to CNI ([cri.rs:705](../crates/kestrel-daemon/src/cri.rs#L705)), but without the host's IPC namespace and pause process. Then tap, virtiofsd, VMM, relay, `Hello`, network. The pod is ready once the agent has answered |
| `StopPodSandbox` | Stop containers, `Shutdown`, kill the VMM after a timeout, then CNI `DEL` ([cri.rs:793](../crates/kestrel-daemon/src/cri.rs#L793)) |
| `RemovePodSandbox` | Also unmount the shared directory and remove the VM's state |
| `PodSandboxStatus` | `is_ready` also asks whether the VM runs ([cri.rs:986](../crates/kestrel-daemon/src/cri.rs#L986)) |
| `CreateContainer` | Overlay and volumes on the host, bound into the shared directory. `CreateContainer` in the guest with translated paths |
| `StartContainer`, `StopContainer` | Agent. If it does not answer, `StopContainer` fails, and only stopping the pod kills the VM |
| `RemoveContainer` | Agent, then unmount on the host. Order matters: the guest must let go first |
| `ContainerStatus`, `List*` | Host records. No call to the guest, so a stuck guest does not block kubelet's list |
| `ExecSync`, `Exec`, `Attach` | Agent streams |
| `PortForward` | `ConnectPort`: the agent connects to `127.0.0.1` in the guest, so programs that listen only there are reached |
| `ContainerStats` | Agent, from the container's cgroup in the guest. Short timeout |
| `UpdateContainerResources` | Cgroup in the guest. More than the VM has is refused |
| `ReopenContainerLog` | Unchanged |
| `Status` | Lists `kestrel-vm` only if the checks below succeed |

The CLI's `run`, `kestrel.runtime.v1` (and with it `MicroWorkload`) and `kestrel-runc` know no pods. They keep using containers.

## Network

CNI stays as it is: `kestreld` creates the network namespace, and plugins put `eth0` into it ([cri.rs:723](../crates/kestrel-daemon/src/cri.rs#L723)). Then, in that namespace:

1. Read `eth0`'s MAC address, MTU, addresses, routes and neighbours over netlink. The CNI result does not have all of them.
2. Create a tap with the same MTU.
3. Connect the two with `tc` redirect filters in both directions.
4. Pass the open tap to the VMM, which then needs neither `/dev/net/tun` nor `CAP_NET_ADMIN`.
5. The agent gives the guest's interface the same MAC address, addresses and routes.

This is Kata's default. Kata found it as fast as macvtap and compatible with more plugins, and has deprecated bridges ([docs][kata-net]). `eth0` keeps its addresses, so CNI `CHECK` and `DEL` see what they expect. Host ports and bandwidth limits act on the host's side.

**Prerequisite:** pod networking has not run with real CNI plugins yet, also without VMs. That must be tested first, or faults of the two cannot be told apart.

## Volumes

- Every mount that kubelet asks for is bound into the shared directory at `volumes/<number>` and, inside the guest, from there into the container.
- **ConfigMaps and Secrets** follow changes after a short delay, as virtiofsd caches attributes. Programs that wait for changes with inotify do not notice them.
- **`emptyDir`** works. With `medium: Memory` it is a tmpfs on the host and counts towards the pod's cgroup.
- **`/dev/shm`** is a tmpfs in the guest, shared by the pod's containers.
- **`/etc/hosts`, `hostname`, `resolv.conf`** are bound like volumes ([sandbox_files.rs:83](../crates/kestrel-daemon/src/sandbox_files.rs#L83)).
- **`hostPath`** is allowed only below directories that the administrator lists (`--vm-host-path`), by default none. kubelet's own pod directory is always allowed.
- Unix sockets of the host do not work through a shared directory.

## Resources

kubelet gives the sum of the containers' limits and the overhead with `RunPodSandbox`. The fields are in Kestrel's protobuf ([api.proto:159](../proto/cri/runtime/v1/api.proto#L159)) but are not read yet.

- **Memory of the guest** = the containers' limits + a reserve for the guest's kernel and agent.
- **Limit of the pod's cgroup**, set by kubelet = the containers' limits + `overhead` of the `RuntimeClass`.
- So `overhead` must cover the reserve, the VMM, virtiofsd and the relay. If it is too small, the host kills the whole VM instead of one process. A pod without `overhead` is therefore refused, unless `kestreld` is told otherwise.
- **vCPUs** = the CPU limits, rounded up, at least 1. The exact limit is enforced by the pod's cgroup.
- **Without limits**, the VM gets a default size, set by an option. kubelet's sum does not show whether some containers have no limit, so the default is also the minimum.
- **Limits of single containers** are enforced by cgroups in the guest.
- **Unused memory:** memory once used stays with the VM. A balloon with `free_page_reporting=on` ([docs][ch-balloon]) lets the guest give it back. Whether that works with the shared memory that virtio-fs needs must be measured.

`deploy/` gets a second `RuntimeClass` with `overhead.podFixed`. Its numbers must be measured in milestone 3. Kubernetes' [example][k8s-overhead] for a VM runtime uses 120 MiB and 250m.

## Restart of `kestreld`

- VMM, virtiofsd and relay are not its children in the sense of systemd only if the unit has `KillMode=process`, which the README already asks for.
- Each step of starting a pod is recorded before it is done, as is the case for CNI ([cri.rs:712](../crates/kestrel-daemon/src/cri.rs#L712)). The record holds the PIDs with start times, the socket directory and the versions of VMM, kernel and agent.
- At start, for each recorded VM: check the processes, then `Hello`, then compare the containers with the records.

| Found | Done |
|---|---|
| All run | Go on |
| VMM gone | Containers count as stopped with exit code 255, as today for unknown codes. The pod is not ready, and kubelet replaces it |
| virtiofsd gone | The guest's files are lost. Kill the VM, then as above |
| Relay gone | Start a new one. Output since then is lost where the agent could not keep it |
| Agent does not answer | Keep the VM, report the pod as not ready |
| Started only halfway | Remove it, as `clean_up_unfinished` does ([cri.rs:612](../crates/kestrel-daemon/src/cri.rs#L612)) |

Sockets are in `/run/kestrel/vm/<sandbox ID>/`, not in the state directory, because the path of a Unix socket may have at most 107 characters.

## Refused at first

With an error that names the reason: `hostNetwork`, `hostPID`, `hostIPC`, privileged containers, devices and device plugins, block volumes, mount propagation other than private, SELinux labels, named AppArmor profiles, `hostPath` outside the allowed directories, limits above the VM's size, images of another architecture, snapshots and live migration.

## Portability

- Nothing changes for those who do not use it. No new program is needed to build or run `kestreld`.
- The protocol crate builds everywhere. The VM runtime is behind `cfg(target_os = "linux")`, as `LinuxContainerRuntime` is. `--simulate` accepts the handler and treats such pods like all others, so the operator and tests on Windows and macOS can use it.
- x86-64 first, then arm64. Upstream has static programs for both.
- At start, `kestreld` checks `/dev/kvm`, the host's kernel version, the programs and their versions, and the guest files. If something is missing, it logs that once, does not list the handler, and answers:

  > runtime handler 'kestrel-vm' is not available on this node: cannot open /dev/kvm: No such file or directory. It needs Linux with KVM; in a virtual machine, nested virtualization must be on.

## Tests

| Level | What | Needs |
|---|---|---|
| Protocol | Round trips, limits, broken and hostile messages. A `cargo-fuzz` target for the decoder | nothing, all platforms |
| Routing | Both kinds of pod in one CRI service, with simulated runtimes | nothing, all platforms |
| Agent without a VM | A launcher that starts the agent as a process in new namespaces, with a Unix socket for vsock and a bind mount for virtio-fs. Covers containers, exec, logs, restart, and each failure in the table above | root on Linux |
| VM | Boot, files, network, killing the VMM and virtiofsd | KVM |
| Escape attempts | A guest that sends wrong IDs, endless output, links and device nodes in its root | KVM |

Tests that need KVM are marked `#[ignore]` and say so. WSL 2 can offer `/dev/kvm`, so they can run on a Windows machine. GitHub's Linux runners can as well, after a [change of permissions][gh-kvm]. A CI job for them would be started by hand, like the others.

## Milestones

**1. One pod in a VM.** Behind `--experimental-vm`, without network. Contains the routing, the new pod methods, the agent with create, start, signal, inspect and output, the initramfs and the relay.
*Done when* a test sends CRI requests for a pod with two containers, the second created after the first has started; `uname -r` in them shows the guest's kernel; their logs and exit codes arrive; and after removal no process, mount, cgroup or file is left. All existing tests still pass.

**2. Confinement.** VMM and virtiofsd in internal containers as in the table above.
*Done when* a test reads their capabilities, seccomp mode, namespaces and open files from `/proc` and compares them with the table, and a guest that tries links, `..` and device nodes gets at nothing outside the shared directory. **Before this, the backend must not be called a security boundary.**

**3. Usable pods.** Network, exec, attach, port forwarding, volumes, resources, statistics.
*Done when* a real kubelet runs a Deployment with a ConfigMap, probes and a Service in both runtime classes; `kubectl exec -it`, `logs`, `attach` and `port-forward` work; a container above its memory limit is killed alone; and the measured overhead is in the `RuntimeClass`.

**4. Failures.** Restart and upgrade.
*Done when* `kestreld` is killed at each recorded step of starting a pod and cleans up; output written meanwhile is complete; every row of the restart table has a test; and a VM with the previous agent is still managed.

**5. Release.** arm64, documentation, reproducible kernel and initramfs, and a process for updating the pinned versions.
*Done when* two builds give the same sums, and a check fails if the pinned VMM is no longer supported.

## Open decisions

1. **What is it for?** Kubernetes pods lead to this design. Short-lived sandboxes without volumes would lead to Firecracker, and should be decided before milestone 1.
2. **Host kernel.** Is 6.8 acceptable as the minimum? Otherwise only Cloud Hypervisor v54 is left, which gets fixes for a few more weeks.
3. **Who builds and ships the guest kernel?** Kestrel (with the duty to offer its source and to follow kernel fixes), or the administrator from the configuration in the repository?
4. **Cloud Hypervisor and virtiofsd:** installed by the administrator in a supported range, or shipped in fixed versions?
5. **Pods without `overhead`:** refuse, as proposed, or start with a warning?
6. **`hostPath`:** closed by default, as proposed, or open as with containers?

## Not verified

- That mounts made later reach virtiofsd. Read from its source, not tried.
- That virtiofsd runs in an internal container. There it needs `--sandbox=chroot`, which its [security notes][vfsd-sec] accept only inside such a container, and a seccomp profile that allows its calls.
- That free page reporting returns memory when guest memory is shared.
- How CNI plugins that attach their own `tc` or eBPF programs inside the pod's namespace get along with the redirect, and whether the host's IPv6 stack sends anything from the duplicate address.
- `subPath` volumes. kubelet resolves them on the host, so they should work, but Kata lists them as [unsupported][kata-limits].
- All overhead and speed. No numbers here are measured.

[ch-adv]: https://github.com/cloud-hypervisor/cloud-hypervisor/security/advisories
[ch-balloon]: https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/balloon.md
[ch-fs]: https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/fs.md
[ch-hotplug]: https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/hotplug.md
[ch-rel]: https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/release-notes.md
[ch-support]: https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/releases.md
[ch-vsock]: https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/vsock.md
[fc-fs]: https://github.com/firecracker-microvm/firecracker/issues/1180
[fc-hotplug]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/device-hotplug.md
[fc-jailer]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md
[fc-kernel]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/kernel-policy.md
[fc-mem]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/memory-hotplug.md
[fc-patch]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/api_requests/patch-block.md
[fc-vsock]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/vsock.md
[gh-kvm]: https://github.blog/changelog/2024-04-02-github-actions-hardware-accelerated-android-virtualization-now-available/
[k8s-overhead]: https://kubernetes.io/docs/concepts/scheduling-eviction/pod-overhead/
[kata-limits]: https://github.com/kata-containers/kata-containers/blob/main/docs/Limitations.md
[kata-net]: https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture/networking.md
[kata-virt]: https://github.com/kata-containers/kata-containers/blob/main/docs/design/virtualization.md
[vfsd]: https://gitlab.com/virtio-fs/virtiofsd/-/blob/main/README.md
[vfsd-sec]: https://gitlab.com/virtio-fs/virtiofsd/-/blob/main/doc/security.md
[vfsd-src]: https://gitlab.com/virtio-fs/virtiofsd/-/blob/main/src/sandbox.rs
