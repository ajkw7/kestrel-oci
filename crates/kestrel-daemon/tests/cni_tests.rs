//! Pods with a network of their own, from the CRI down to the CNI plugins.
#![cfg(target_os = "linux")]

use kestrel_daemon::proto::cri_v1::{
    runtime_service_server::RuntimeService, ContainerConfig, ContainerStatusRequest,
    CreateContainerRequest, Device, DnsConfig, ImageSpec, LinuxContainerConfig,
    LinuxContainerSecurityContext, LinuxPodSandboxConfig, LinuxSandboxSecurityContext,
    ListPodSandboxRequest, Mount, NamespaceMode, NamespaceOption, PodSandboxConfig,
    PodSandboxMetadata, PodSandboxState, PodSandboxStatus, PodSandboxStatusRequest, PortMapping,
    RemovePodSandboxRequest, RunPodSandboxRequest, StartContainerRequest, StatusRequest,
    StopPodSandboxRequest,
};
use kestrel_daemon::{CniConfig, KestrelCriService, RuntimeBackend};
use kestrel_oci::{ContainerConfig as ImageConfig, ImageStore, MockImageFile, MockRegistry};
use kestrel_runtime::{
    ContainerRuntime, LinuxContainerRuntime, OciSpec, SimulatedContainerRuntime,
};
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tonic::{Code, Request, Status};

type TestResult = Result<(), Box<dyn Error>>;

/// Writes down its calls, and gives every pod the address in `$dir/address`. It fails while a file
/// named after it and the command exists.
const PLUGIN: &str = r#"#!/bin/sh
name=${0##*/}
dir=${0%/bin/*}
echo "$CNI_COMMAND $name" >> "$dir/calls"
cat > "$dir/$name.$CNI_COMMAND.stdin"
if [ -e "$dir/$name.$CNI_COMMAND" ]; then echo '{ "code": 11, "msg": "try again" }'; exit 1; fi
if [ "$CNI_COMMAND" = ADD ]; then
    address=$(cat "$dir/address")
    if [ -e "$dir/configure" ] && [ "$name" = main ]; then
        nsenter --net="$CNI_NETNS" ip addr add "$address/32" dev lo || exit 1
    fi
    echo '{ "cniVersion": "1.0.0", "ips": [{ "address": "'$address'/32" }, { "address": "fd00::7/128" }] }'
fi
"#;

struct Test {
    tmp: PathBuf,
    backend: RuntimeBackend,
    cni: CniConfig,
    cri: KestrelCriService,
    image: String,
}

#[allow(clippy::result_large_err)]
impl Test {
    /// With two fake plugins, `main` and `meta`.
    async fn start(tmp: &Path, backend: RuntimeBackend) -> Result<Self, Box<dyn Error>> {
        for dir in ["bin", "conf"] {
            fs::create_dir(tmp.join(dir))?;
        }
        for name in ["main", "meta"] {
            fs::write(tmp.join("bin").join(name), PLUGIN)?;
            fs::set_permissions(
                tmp.join("bin").join(name),
                fs::Permissions::from_mode(0o755),
            )?;
        }
        fs::write(tmp.join("address"), "10.1.2.3")?;
        let list = json!({ "name": "net", "cniVersion": "1.0.0", "plugins": [
            { "type": "main" }, { "type": "meta", "capabilities": { "portMappings": true, "dns": true, "bandwidth": true } },
        ]});
        fs::write(tmp.join("conf/net.conflist"), list.to_string())?;
        let cni = CniConfig {
            conf_dir: tmp.join("conf"),
            bin_dirs: vec![tmp.join("bin")],
            ..CniConfig::default()
        };
        Self::with_cni(tmp, backend, cni).await
    }

    async fn with_cni(
        tmp: &Path,
        backend: RuntimeBackend,
        cni: CniConfig,
    ) -> Result<Self, Box<dyn Error>> {
        let (registry, reg_handle) = MockRegistry::start(false).await?;
        let config = ImageConfig {
            entrypoint: Some(vec!["/program".to_string()]),
            ..ImageConfig::default()
        };
        let layer = vec![MockImageFile::text("etc/hostname", "x")];
        registry
            .publish_image("acme/app", "v1", config, vec![layer])
            .await?;
        let image = format!("{}/acme/app:v1", registry.registry_host());
        let cni = CniConfig {
            netns_dir: tmp.join("netns"),
            ..cni
        };
        let cri = Self::open(tmp, &backend, &cni)?;
        // Creating a container pulls the image. Do it once, while there is a registry.
        kestrel_oci::RegistryClient::new()
            .with_insecure_http(true)
            .pull_image(&image.parse()?, &ImageStore::open(tmp.join("images"))?)
            .await?;
        reg_handle.abort();
        Ok(Self {
            tmp: tmp.to_path_buf(),
            backend,
            cni,
            cri,
            image,
        })
    }

    fn open(
        tmp: &Path,
        backend: &RuntimeBackend,
        cni: &CniConfig,
    ) -> Result<KestrelCriService, Box<dyn Error>> {
        let images = ImageStore::open(tmp.join("images"))?;
        Ok(
            KestrelCriService::new(images, backend.clone(), tmp.join("cri"), true)
                .with_cni(cni.clone()),
        )
    }

    fn restart_daemon(&mut self) -> TestResult {
        self.cri = Self::open(&self.tmp, &self.backend, &self.cni)?;
        Ok(())
    }

    async fn sandbox(
        &self,
        network: NamespaceMode,
        change: fn(&mut PodSandboxConfig),
    ) -> Result<String, Status> {
        let mut config = PodSandboxConfig {
            metadata: Some(PodSandboxMetadata {
                name: "web".to_string(),
                uid: "u-1".to_string(),
                namespace: "default".to_string(),
                attempt: 0,
            }),
            linux: Some(LinuxPodSandboxConfig {
                security_context: Some(LinuxSandboxSecurityContext {
                    namespace_options: Some(namespaces(network)),
                    ..LinuxSandboxSecurityContext::default()
                }),
                ..LinuxPodSandboxConfig::default()
            }),
            ..PodSandboxConfig::default()
        };
        change(&mut config);
        let request = RunPodSandboxRequest {
            config: Some(config),
            runtime_handler: String::new(),
        };
        Ok(self
            .cri
            .run_pod_sandbox(Request::new(request))
            .await?
            .into_inner()
            .pod_sandbox_id)
    }

    async fn status(&self, id: &str) -> Result<PodSandboxStatus, Status> {
        let request = PodSandboxStatusRequest {
            pod_sandbox_id: id.to_string(),
            verbose: false,
        };
        let response = self
            .cri
            .pod_sandbox_status(Request::new(request))
            .await?
            .into_inner();
        response.status.ok_or_else(|| Status::internal("no status"))
    }

    async fn ips(&self, id: &str) -> Result<Vec<String>, Status> {
        let network = self.status(id).await?.network.unwrap_or_default();
        let ips =
            std::iter::once(network.ip).chain(network.additional_ips.into_iter().map(|ip| ip.ip));
        Ok(ips.filter(|ip| !ip.is_empty()).collect())
    }

    async fn is_ready(&self, id: &str) -> Result<bool, Status> {
        Ok(self.status(id).await?.state == PodSandboxState::SandboxReady as i32)
    }

    async fn stop(&self, id: &str) -> Result<(), Status> {
        let request = StopPodSandboxRequest {
            pod_sandbox_id: id.to_string(),
        };
        self.cri
            .stop_pod_sandbox(Request::new(request))
            .await
            .map(drop)
    }

    async fn remove(&self, id: &str) -> Result<(), Status> {
        let request = RemovePodSandboxRequest {
            pod_sandbox_id: id.to_string(),
        };
        self.cri
            .remove_pod_sandbox(Request::new(request))
            .await
            .map(drop)
    }

    async fn sandboxes(&self) -> Result<usize, Status> {
        let request = Request::new(ListPodSandboxRequest::default());
        Ok(self
            .cri
            .list_pod_sandbox(request)
            .await?
            .into_inner()
            .items
            .len())
    }

    /// A container that runs `pod_member` of this file as `role`.
    async fn container(
        &self,
        sandbox: &str,
        network: Option<NamespaceMode>,
        role: &str,
    ) -> Result<String, Status> {
        self.container_with(sandbox, network, role, |_| ()).await
    }

    async fn container_with(
        &self,
        sandbox: &str,
        network: Option<NamespaceMode>,
        role: &str,
        change: impl FnOnce(&mut ContainerConfig),
    ) -> Result<String, Status> {
        let program = std::env::current_exe()?;
        // The program and the libraries it needs, as `ldd` lists them.
        let libraries = Command::new("ldd").arg(&program).output()?;
        let libraries = String::from_utf8_lossy(&libraries.stdout).into_owned();
        let paths = libraries
            .split_whitespace()
            .filter(|word| word.starts_with('/'));
        let mut mounts: Vec<Mount> = paths.map(|path| mount(Path::new(path), path)).collect();
        mounts.push(mount(&program, "/program"));
        let mut config = ContainerConfig {
            image: Some(ImageSpec {
                image: self.image.clone(),
                ..ImageSpec::default()
            }),
            args: ["--exact", "pod_member", "--nocapture"]
                .map(String::from)
                .to_vec(),
            envs: vec![kestrel_daemon::proto::cri_v1::KeyValue {
                key: ROLE.to_string(),
                value: role.to_string(),
            }],
            mounts,
            linux: Some(LinuxContainerConfig {
                resources: None,
                security_context: network.map(|network| LinuxContainerSecurityContext {
                    namespace_options: Some(namespaces(network)),
                    ..LinuxContainerSecurityContext::default()
                }),
            }),
            ..ContainerConfig::default()
        };
        change(&mut config);
        let request = CreateContainerRequest {
            pod_sandbox_id: sandbox.to_string(),
            config: Some(config),
            sandbox_config: None,
        };
        let id = self
            .cri
            .create_container(Request::new(request))
            .await?
            .into_inner()
            .container_id;
        let request = StartContainerRequest {
            container_id: id.clone(),
        };
        self.cri.start_container(Request::new(request)).await?;
        Ok(id)
    }

    /// Run a container to its end and return its exit code.
    async fn exit_code(
        &self,
        sandbox: &str,
        network: Option<NamespaceMode>,
        role: &str,
    ) -> Result<i32, Box<dyn Error>> {
        let id = self.container(sandbox, network, role).await?;
        self.finished(&id).await
    }

    async fn finished(&self, id: &str) -> Result<i32, Box<dyn Error>> {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            let request = ContainerStatusRequest {
                container_id: id.to_string(),
                verbose: false,
            };
            let status = self
                .cri
                .container_status(Request::new(request))
                .await?
                .into_inner()
                .status;
            let status = status.ok_or("no status")?;
            if status.finished_at != 0 {
                return Ok(status.exit_code);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Err(format!("container '{id}' does not end").into())
    }

    /// Run a container that looks around and leaves `/dev/shm/<name>`, and return what it says.
    async fn look(
        &self,
        sandbox: &str,
        name: &str,
        change: impl FnOnce(&mut ContainerConfig),
    ) -> Result<Value, Box<dyn Error>> {
        let role = format!("look {name}");
        let id = self.container_with(sandbox, None, &role, change).await?;
        let exit_code = self.finished(&id).await?;
        let (stdout, stderr) = self.runtime().container_log_paths(&id)?;
        let (stdout, stderr) = (fs::read_to_string(stdout)?, fs::read_to_string(stderr)?);
        let seen = stdout.lines().find_map(|line| line.strip_prefix("seen "));
        match seen {
            Some(seen) if exit_code == 0 => Ok(serde_json::from_str(seen)?),
            _ => Err(format!("{name}: exit code {exit_code}: {stdout}{stderr}").into()),
        }
    }

    /// What a sandbox has in the daemon's state directory.
    fn files(&self, sandbox: &str) -> PathBuf {
        self.tmp.join("cri/sandbox-files").join(sandbox)
    }

    /// Whether anything is mounted below the test's directory, apart from containers.
    fn sandbox_mounts(&self) -> Result<Vec<String>, std::io::Error> {
        let mounts = fs::read_to_string("/proc/self/mountinfo")?;
        let below = self.tmp.join("cri").display().to_string();
        let mounts = mounts.lines().filter(|line| line.contains(&below));
        Ok(mounts.map(String::from).collect())
    }

    /// Run a container that serves `answer` at port 8080, and wait until it does.
    async fn serve(&self, sandbox: &str) -> TestResult {
        let id = self.container(sandbox, None, "serve").await?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let runtime = self.runtime();
            if runtime.container_logs(&id)?.contains("serving") {
                return Ok(());
            }
            if Instant::now() > deadline {
                let (_, stderr) = runtime.container_log_paths(&id)?;
                return Err(format!("no server: {}", fs::read_to_string(stderr)?).into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn runtime(&self) -> &dyn ContainerRuntime {
        match self.backend {
            RuntimeBackend::Simulated(ref rt) => rt.as_ref(),
            RuntimeBackend::Linux(ref rt) => rt.as_ref(),
        }
    }

    /// The commands that plugins got since the last time.
    fn calls(&self) -> String {
        let calls = fs::read_to_string(self.tmp.join("calls")).unwrap_or_default();
        let _ = fs::remove_file(self.tmp.join("calls"));
        calls.trim().replace('\n', ", ")
    }

    fn pins(&self) -> usize {
        fs::read_dir(self.tmp.join("netns")).map_or(0, Iterator::count)
    }
}

fn mount(host: &Path, container: &str) -> Mount {
    Mount {
        container_path: container.to_string(),
        host_path: host.display().to_string(),
        readonly: true,
        ..Mount::default()
    }
}

fn namespaces(network: NamespaceMode) -> NamespaceOption {
    NamespaceOption {
        network: network as i32,
        pid: NamespaceMode::Container as i32,
        ..NamespaceOption::default()
    }
}

const ROLE: &str = "KESTREL_TEST_ROLE";
const CONNECTED: i32 = 40;
const REFUSED: i32 = 41;

/// For `look`.
fn look_around(name: &str) -> Result<Value, Box<dyn Error>> {
    let text = |path: &str| fs::read_to_string(path).map_err(|e| format!("{path}: {e}"));
    let can_write = |path: &str| fs::OpenOptions::new().append(true).open(path).is_ok();
    let mounts = text("/proc/self/mountinfo")?;
    let shm = mounts
        .lines()
        .rfind(|line| line.split(' ').nth(4) == Some("/dev/shm"));
    let mut others = fs::read_dir("/dev/shm")?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, std::io::Error>>()?;
    others.sort();
    let written = fs::write(format!("/dev/shm/{name}"), "x").is_ok();
    Ok(json!({
        "ipc": fs::read_link("/proc/self/ns/ipc")?,
        "shm": shm,
        "shm_mode": fs::metadata("/dev/shm")?.mode() & 0o7777,
        "others": others,
        "written": written,
        "name": text("/proc/sys/kernel/hostname")?,
        "hostname": text("/etc/hostname")?,
        "hosts": text("/etc/hosts")?,
        "resolv.conf": text("/etc/resolv.conf")?,
        "can_write_root": can_write("/etc/probe") || fs::write("/etc/probe", "").is_ok(),
        "can_write_resolv_conf": can_write("/etc/resolv.conf"),
    }))
}

/// Not a test, but what the containers here run: `serve`, `connect` and an address, or `look` and a
/// name.
#[test]
fn pod_member() -> TestResult {
    let Ok(role) = std::env::var(ROLE) else {
        return Ok(());
    };
    if let Some(name) = role.strip_prefix("look ") {
        println!("\nseen {}", look_around(name)?);
        return Ok(());
    }
    let Some(address) = role.strip_prefix("connect ") else {
        let listener = TcpListener::bind("0.0.0.0:8080")?;
        println!("serving");
        loop {
            listener.accept()?;
        }
    };
    let connected = TcpStream::connect_timeout(&address.parse()?, Duration::from_secs(10));
    println!("{address}: {connected:?}");
    std::process::exit(if connected.is_ok() {
        CONNECTED
    } else {
        REFUSED
    });
}

fn simulated(tmp: &TempDir) -> Result<RuntimeBackend, Box<dyn Error>> {
    let runtime = SimulatedContainerRuntime::open(tmp.path().join("runtime"))?;
    Ok(RuntimeBackend::Simulated(Arc::new(runtime)))
}

#[tokio::test]
async fn pods_get_their_addresses_from_plugins() -> TestResult {
    let tmp = TempDir::new()?;
    let mut test = Test::start(tmp.path(), simulated(&tmp)?).await?;
    let id = test
        .sandbox(NamespaceMode::Pod, |config| {
            config.port_mappings = vec![
                PortMapping {
                    container_port: 80,
                    host_port: 8080,
                    ..PortMapping::default()
                },
                PortMapping {
                    container_port: 53,
                    protocol: 1,
                    ..PortMapping::default()
                },
            ];
            config.annotations.insert(
                "kubernetes.io/ingress-bandwidth".to_string(),
                "10M".to_string(),
            );
            config.dns_config = Some(DnsConfig {
                servers: vec!["10.0.0.10".to_string()],
                ..DnsConfig::default()
            });
        })
        .await?;
    assert_eq!(test.calls(), "ADD main, ADD meta");
    assert_eq!(test.ips(&id).await?, ["10.1.2.3", "fd00::7"]);
    let input: Value = serde_json::from_slice(&fs::read(tmp.path().join("meta.ADD.stdin"))?)?;
    let port = json!({ "hostPort": 8080, "containerPort": 80, "protocol": "tcp", "hostIP": "" });
    assert_eq!(input["runtimeConfig"]["portMappings"], json!([port]));
    assert_eq!(
        input["runtimeConfig"]["dns"]["servers"],
        json!(["10.0.0.10"])
    );
    assert_eq!(
        input["runtimeConfig"]["bandwidth"],
        json!({ "ingressRate": 10_000_000, "ingressBurst": u32::MAX })
    );
    let record = tmp.path().join(format!("cri/sandboxes/{id}.json"));
    assert_eq!(fs::metadata(record)?.mode() & 0o777, 0o600);

    // All containers join the pod's namespace, however they ask for it.
    let netns = tmp.path().join("netns").join(&id).display().to_string();
    for network in [None, Some(NamespaceMode::Pod)] {
        let container = test.container(&id, network, "").await?;
        let spec =
            OciSpec::load_from_bundle(&tmp.path().join("runtime/containers").join(container))?;
        assert!(spec
            .linux
            .namespaces
            .iter()
            .any(|ns| ns.path.as_ref() == Some(&netns)));
    }
    for network in [
        NamespaceMode::Node,
        NamespaceMode::Container,
        NamespaceMode::Target,
    ] {
        let refused = test.container(&id, Some(network), "").await;
        assert!(
            refused.is_err_and(|e| e.code() == Code::InvalidArgument),
            "{network:?}"
        );
    }

    // A daemon started later knows all this, and can undo it without the configuration.
    test.restart_daemon()?;
    fs::remove_file(tmp.path().join("conf/net.conflist"))?;
    assert!(test.is_ready(&id).await?);
    assert_eq!(test.ips(&id).await?, ["10.1.2.3", "fd00::7"]);
    fs::write(tmp.path().join("main.DEL"), "")?;
    assert!(test
        .stop(&id)
        .await
        .is_err_and(|e| e.message().contains("try again (code 11)")));
    assert!(!test.is_ready(&id).await?);
    assert!(test.remove(&id).await.is_err());
    assert_eq!(test.calls(), "DEL meta, DEL main, DEL meta, DEL main");
    assert_eq!(test.pins(), 1);
    fs::remove_file(tmp.path().join("main.DEL"))?;
    test.stop(&id).await?;
    assert_eq!(test.calls(), "DEL meta, DEL main");
    assert_eq!((test.pins(), test.ips(&id).await?.len()), (0, 0));

    // Once is enough.
    test.stop(&id).await?;
    test.remove(&id).await?;
    test.remove(&id).await?;
    assert_eq!((test.calls().as_str(), test.sandboxes().await?), ("", 0));
    Ok(())
}

#[tokio::test]
async fn nothing_is_left_of_a_pod_that_failed_to_start() -> TestResult {
    let tmp = TempDir::new()?;
    let test = Test::start(tmp.path(), simulated(&tmp)?).await?;
    fs::write(tmp.path().join("meta.ADD"), "")?;
    let err = test
        .sandbox(NamespaceMode::Pod, |_| ())
        .await
        .err()
        .ok_or("it started")?;
    assert!(
        err.message().contains("'meta' failed to ADD: try again"),
        "{err}"
    );
    assert_eq!(test.calls(), "ADD main, ADD meta, DEL meta, DEL main");
    assert_eq!((test.pins(), test.sandboxes().await?), (0, 0));

    // If cleaning up fails as well, a record remains for kubelet to try again.
    fs::write(tmp.path().join("main.DEL"), "")?;
    assert!(test.sandbox(NamespaceMode::Pod, |_| ()).await.is_err());
    assert_eq!((test.pins(), test.sandboxes().await?), (1, 1));
    let list = test
        .cri
        .list_pod_sandbox(Request::new(ListPodSandboxRequest::default()))
        .await?;
    let left = list.into_inner().items.remove(0);
    assert_eq!(left.state, PodSandboxState::SandboxNotready as i32);
    fs::remove_file(tmp.path().join("main.DEL"))?;
    test.remove(&left.id).await?;
    assert_eq!((test.pins(), test.sandboxes().await?), (0, 0));

    // The same goes for what fails after the network is there.
    fs::remove_file(tmp.path().join("meta.ADD"))?;
    fs::write(tmp.path().join("runtime/pause"), "in the way")?;
    test.calls();
    let failed = test.sandbox(NamespaceMode::Pod, |config| {
        let context = config
            .linux
            .as_mut()
            .and_then(|l| l.security_context.as_mut());
        if let Some(options) = context.and_then(|c| c.namespace_options.as_mut()) {
            options.pid = NamespaceMode::Pod as i32;
        }
    });
    assert!(failed
        .await
        .is_err_and(|e| e.message().contains("pause process")));
    assert_eq!(test.calls(), "ADD main, ADD meta, DEL meta, DEL main");
    assert_eq!((test.pins(), test.sandboxes().await?), (0, 0));
    Ok(())
}

#[tokio::test]
async fn without_a_network_only_host_network_pods_run() -> TestResult {
    let tmp = TempDir::new()?;
    let test = Test::start(tmp.path(), simulated(&tmp)?).await?;
    let network_ready = || async {
        let status = test
            .cri
            .status(Request::new(StatusRequest::default()))
            .await?
            .into_inner();
        let conditions = status.status.unwrap_or_default().conditions;
        assert!(conditions
            .iter()
            .any(|c| c.r#type == "RuntimeReady" && c.status));
        let network = conditions.into_iter().find(|c| c.r#type == "NetworkReady");
        network.ok_or_else(|| Status::internal("no NetworkReady"))
    };
    assert!(network_ready().await?.status);
    let connected = test.sandbox(NamespaceMode::Pod, |_| ()).await?;
    test.calls();

    fs::remove_file(tmp.path().join("conf/net.conflist"))?;
    let condition = network_ready().await?;
    assert!(!condition.status);
    assert_eq!(condition.reason, "NetworkPluginNotReady");
    assert!(
        condition.message.contains("no valid CNI configuration"),
        "{}",
        condition.message
    );
    let err = test
        .sandbox(NamespaceMode::Pod, |_| ())
        .await
        .err()
        .ok_or("it started")?;
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(
        err.message().contains("no valid CNI configuration"),
        "{err}"
    );

    let on_node = test.sandbox(NamespaceMode::Node, |_| ()).await?;
    assert!(test.is_ready(&on_node).await?);
    assert_eq!(test.ips(&on_node).await?.len(), 0);
    // POD is what the pod has: here, the node's.
    let container = test
        .container(&on_node, Some(NamespaceMode::Pod), "")
        .await?;
    let spec = OciSpec::load_from_bundle(&tmp.path().join("runtime/containers").join(container))?;
    let network = kestrel_runtime::NamespaceType::Network;
    assert!(spec.linux.namespaces.iter().all(|ns| ns.ns_type != network));
    test.remove(&on_node).await?;
    assert_eq!(test.calls(), "");

    // After a restart of the node the pins are gone, and the pods with them.
    fs::remove_file(tmp.path().join("netns").join(&connected))?;
    assert!(!test.is_ready(&connected).await?);
    assert!(test.container(&connected, None, "").await.is_err());
    test.remove(&connected).await?;
    assert_eq!(test.calls(), "DEL meta, DEL main");

    // A sandbox recorded before there was CNI has an address that nobody gave it.
    let old = json!({ "id": "kestrel-sb-old", "name": "old", "uid": "u", "namespace": "default",
        "attempt": 0, "hostname": "", "log_directory": "", "labels": {}, "annotations": {},
        "runtime_handler": "", "ready": true, "created_at_ns": 1, "ip": "10.88.0.2" });
    fs::write(
        tmp.path().join("cri/sandboxes/kestrel-sb-old.json"),
        old.to_string(),
    )?;
    assert!(!test.is_ready("kestrel-sb-old").await?);
    assert_eq!(test.ips("kestrel-sb-old").await?.len(), 0);
    test.stop("kestrel-sb-old").await?;
    test.remove("kestrel-sb-old").await?;
    assert_eq!((test.calls().as_str(), test.sandboxes().await?), ("", 0));
    Ok(())
}

#[tokio::test]
async fn containers_get_the_devices_that_kubelet_passes() -> TestResult {
    let tmp = TempDir::new()?;
    let test = Test::start(tmp.path(), simulated(&tmp)?).await?;
    let pod = test.sandbox(NamespaceMode::Pod, |_| ()).await?;
    let create = |container_path: &str, host_path: &str, permissions: &str| {
        let device = Device {
            container_path: container_path.to_string(),
            host_path: host_path.to_string(),
            permissions: permissions.to_string(),
        };
        test.container_with(&pod, None, "", move |config| config.devices.push(device))
    };
    let container = create("/dev/gpu", "/dev/null", "rw").await?;
    let spec = OciSpec::load_from_bundle(&tmp.path().join("runtime/containers").join(container))?;
    let mount = spec.mounts.iter().find(|m| m.destination == "/dev/gpu");
    assert_eq!(mount.map(|m| m.source.as_str()), Some("/dev/null"));
    let rules = spec.linux.device_rules;
    assert_eq!(rules.len(), 1);
    assert_eq!((rules[0].major, rules[0].minor), (Some(1), Some(3)));
    assert!(rules[0].access.write && !rules[0].access.mknod);

    for (container_path, host_path, permissions) in [
        ("/dev/gpu", "/dev/does-not-exist", "rw"),
        ("/dev/gpu", "/etc/passwd", "rw"),
        ("/dev/gpu", "/dev/null", "all"),
        ("gpu", "/dev/null", "rw"),
    ] {
        let refused = create(container_path, host_path, permissions).await;
        assert!(refused.is_err_and(|e| e.code() == Code::InvalidArgument));
    }
    Ok(())
}

#[tokio::test]
async fn requests_cannot_lead_elsewhere() -> TestResult {
    let tmp = TempDir::new()?;
    let test = Test::start(tmp.path(), simulated(&tmp)?).await?;
    let victim = tmp.path().join("cri/victim.json");
    fs::create_dir_all(tmp.path().join("cri/sandboxes"))?;
    fs::write(&victim, "{}")?;
    for id in ["../victim", "", "..", "/etc/passwd"] {
        let refused =
            |result: Result<(), Status>| result.is_err_and(|e| e.code() == Code::InvalidArgument);
        assert!(
            refused(test.stop(id).await) && refused(test.remove(id).await),
            "{id:?}"
        );
        assert!(refused(test.status(id).await.map(drop)), "{id:?}");
    }
    assert!(victim.exists());

    for change in [
        (|c| c.metadata = None) as fn(&mut PodSandboxConfig),
        |c| {
            c.metadata
                .iter_mut()
                .for_each(|m| m.name = "a;K8S_POD_NAMESPACE=b".to_string())
        },
        |c| {
            c.port_mappings = vec![PortMapping {
                container_port: 80,
                host_port: 70_000,
                ..PortMapping::default()
            }]
        },
        |c| {
            c.port_mappings = vec![PortMapping {
                host_port: 80,
                ..PortMapping::default()
            }]
        },
        |c| {
            let host_ip = "localhost".to_string();
            c.port_mappings = vec![PortMapping {
                container_port: 1,
                host_ip,
                ..PortMapping::default()
            }];
        },
        |c| c.hostname = "a\n127.0.0.1 b".to_string(),
        |c| {
            let name = "kubernetes.io/egress-bandwidth".to_string();
            c.annotations.insert(name, "fast".to_string());
        },
        |c| {
            c.dns_config = Some(DnsConfig {
                searches: vec!["a\nnameserver 192.0.2.1".to_string()],
                ..DnsConfig::default()
            });
        },
    ] {
        let refused = test.sandbox(NamespaceMode::Pod, change).await;
        assert!(refused.is_err_and(|e| e.code() == Code::InvalidArgument));
    }
    for network in [NamespaceMode::Container, NamespaceMode::Target] {
        let refused = test.sandbox(network, |_| ()).await;
        assert!(refused.is_err_and(|e| e.code() == Code::InvalidArgument));
    }
    assert_eq!((test.calls().as_str(), test.pins()), ("", 0));
    assert!(!tmp.path().join("cri/sandbox-files").exists());
    Ok(())
}

const INNER: &str = "KESTREL_TEST_IN_NAMESPACES";

/// Run this test again in new namespaces, so that nothing it does reaches the node's network.
/// Returns whether it already is there. `user` asks for a user namespace, which needs no root.
fn enter_namespaces(test: &str, user: bool) -> Result<bool, Box<dyn Error>> {
    if std::env::var_os(INNER).is_some() {
        // For the registry, and for pods on the "node's" network.
        assert!(Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()?
            .success());
        return Ok(true);
    }
    let mut unshare = vec!["--net", "--mount", "--pid", "--fork", "--mount-proc"];
    if user {
        unshare.extend(["--user", "--map-root-user"]);
        // The plugin needs the tools, too.
        let probe = "command -v ip nsenter ldd";
        let available = Command::new("unshare")
            .args(&unshare)
            .args(["sh", "-c", probe])
            .output();
        if !available.is_ok_and(|output| output.status.success()) {
            eprintln!("SKIPPED {test}: needs unprivileged user namespaces, ip, nsenter and ldd");
            return Ok(false);
        }
    }
    let status = Command::new("unshare")
        .args(unshare)
        .arg(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture", "--include-ignored"])
        .env(INNER, "1")
        .status()?;
    assert!(status.success(), "{test} failed inside the namespaces");
    Ok(false)
}

fn linux(tmp: &TempDir) -> Result<RuntimeBackend, Box<dyn Error>> {
    let runtime = LinuxContainerRuntime::open(tmp.path().join("runtime"))?
        .with_helper(env!("CARGO_BIN_EXE_kestreld"));
    Ok(RuntimeBackend::Linux(Arc::new(runtime)))
}

/// In place of the cgroup hierarchy, for tests without root.
fn mount_plain_cgroups() -> TestResult {
    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "cgroup", "/sys/fs/cgroup"])
        .status()?;
    assert!(mounted.success());
    Ok(())
}

#[tokio::test]
async fn containers_get_the_dns_settings_and_names_of_their_pod() -> TestResult {
    if !enter_namespaces(
        "containers_get_the_dns_settings_and_names_of_their_pod",
        true,
    )? {
        return Ok(());
    }
    mount_plain_cgroups()?;
    let tmp = TempDir::new()?;
    let mut test = Test::start(tmp.path(), linux(&tmp)?).await?;
    // Links in the image that lead out of it. On the node, they must lead nowhere.
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside)?;
    fs::write(outside.join("resolv.conf"), "of the node")?;
    for layer in fs::read_dir(tmp.path().join("images/layers"))? {
        let etc = layer?.path().join("etc");
        symlink(outside.join("resolv.conf"), etc.join("resolv.conf"))?;
        let up = "../".repeat(30);
        let hosts = format!("{up}{}", outside.join("hosts").display());
        symlink(hosts, etc.join("hosts"))?;
    }

    let resolv_conf = "search default.svc.cluster.local\nnameserver 10.0.0.10\noptions ndots:5\n";
    let with_dns = |config: &mut PodSandboxConfig| {
        config.hostname = "web-0".to_string();
        config.dns_config = Some(DnsConfig {
            servers: vec!["10.0.0.10".to_string()],
            searches: vec!["default.svc.cluster.local".to_string()],
            options: vec!["ndots:5".to_string()],
        });
    };
    let pod = test.sandbox(NamespaceMode::Pod, with_dns).await?;
    let node_hosts = fs::read_to_string("/etc/hosts")?;
    let node_name = fs::read_to_string("/proc/sys/kernel/hostname")?;

    let seen = test.look(&pod, "a", |_| ()).await?;
    assert_eq!(seen["resolv.conf"], resolv_conf);
    assert_eq!(
        (&seen["name"], &seen["hostname"]),
        (&json!("web-0\n"), &json!("web-0\n"))
    );
    assert_eq!(seen["hosts"], json!(node_hosts));
    assert_eq!(seen["can_write_root"], true);
    // With a root filesystem that is read-only, also after the daemon was restarted.
    test.restart_daemon()?;
    let read_only = |config: &mut ContainerConfig| {
        config.linux = Some(LinuxContainerConfig {
            resources: None,
            security_context: Some(LinuxContainerSecurityContext {
                readonly_rootfs: true,
                ..LinuxContainerSecurityContext::default()
            }),
        });
    };
    let seen = test.look(&pod, "b", read_only).await?;
    assert_eq!(seen["resolv.conf"], resolv_conf);
    assert_eq!(seen["can_write_root"], false);
    assert_eq!(seen["can_write_resolv_conf"], false);
    assert_eq!(seen["written"], true);
    // Kubelet mounts its own `/etc/hosts`.
    let hosts = tmp.path().join("kubelet-hosts");
    fs::write(&hosts, "10.1.2.3 web-0\n")?;
    let own_hosts = |config: &mut ContainerConfig| config.mounts.push(mount(&hosts, "/etc/hosts"));
    let seen = test.look(&pod, "c", own_hosts).await?;
    assert_eq!(seen["hosts"], "10.1.2.3 web-0\n");
    assert_eq!(seen["resolv.conf"], resolv_conf);

    // On the node's network, a pod has the node's name, but its own DNS settings if it asks for any.
    let on_node = test.sandbox(NamespaceMode::Node, with_dns).await?;
    let seen = test.look(&on_node, "a", |_| ()).await?;
    assert_eq!(seen["resolv.conf"], resolv_conf);
    assert_eq!(
        (&seen["name"], &seen["hostname"]),
        (&json!(node_name), &json!(node_name))
    );
    let plain = test.sandbox(NamespaceMode::Node, |_| ()).await?;
    let seen = test.look(&plain, "a", |_| ()).await?;
    let of_node = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    assert_eq!(seen["resolv.conf"], json!(of_node));

    assert_eq!(
        fs::read_to_string(outside.join("resolv.conf"))?,
        "of the node"
    );
    assert_eq!(fs::read_dir(&outside)?.count(), 1);
    test.stop(&pod).await?;
    for id in [&pod, &on_node, &plain] {
        assert!(test.files(id).is_dir());
        test.remove(id).await?;
        assert!(!test.files(id).exists());
    }
    Ok(())
}

#[tokio::test]
async fn containers_of_a_pod_share_ipc_and_shared_memory() -> TestResult {
    if !enter_namespaces("containers_of_a_pod_share_ipc_and_shared_memory", true)? {
        return Ok(());
    }
    mount_plain_cgroups()?;
    let tmp = TempDir::new()?;
    let mut test = Test::start(tmp.path(), linux(&tmp)?).await?;
    let ipc = |mode: NamespaceMode| {
        move |config: &mut ContainerConfig| {
            let options = NamespaceOption {
                ipc: mode as i32,
                ..namespaces(NamespaceMode::Pod)
            };
            config.linux = Some(LinuxContainerConfig {
                resources: None,
                security_context: Some(LinuxContainerSecurityContext {
                    namespace_options: Some(options),
                    ..LinuxContainerSecurityContext::default()
                }),
            });
        }
    };
    let of_node = json!(fs::read_link("/proc/self/ns/ipc")?);

    let pod = test.sandbox(NamespaceMode::Pod, |_| ()).await?;
    let first = test.look(&pod, "first", |_| ()).await?;
    assert_eq!(
        (&first["others"], &first["written"]),
        (&json!([]), &json!(true))
    );
    assert_eq!(first["shm_mode"], 0o1777);
    let shm = first["shm"].as_str().ok_or("no mount at /dev/shm")?;
    for option in ["nosuid", "nodev", "noexec", "size=65536k"] {
        assert!(shm.contains(option), "{shm}");
    }
    assert_ne!(first["ipc"], of_node);
    // Neither depends on a running container or on the daemon.
    test.restart_daemon()?;
    let second = test.look(&pod, "second", ipc(NamespaceMode::Pod)).await?;
    assert_eq!(
        (&second["others"], &second["ipc"]),
        (&json!(["first"]), &first["ipc"])
    );

    // Not shared: with another pod, and with a container that wants its own.
    let other = test.sandbox(NamespaceMode::Pod, |_| ()).await?;
    let seen = test.look(&other, "third", |_| ()).await?;
    assert_eq!(seen["others"], json!([]));
    assert_ne!(seen["ipc"], first["ipc"]);
    let alone = test
        .look(&pod, "alone", ipc(NamespaceMode::Container))
        .await?;
    assert_eq!(
        (&alone["others"], &alone["written"]),
        (&json!([]), &json!(true))
    );
    assert_eq!(alone["shm_mode"], 0o1777);
    assert!(alone["ipc"] != first["ipc"] && alone["ipc"] != of_node);

    // The node's is only for pods that ask for it.
    let refused = test.look(&pod, "x", ipc(NamespaceMode::Node)).await;
    let refused = refused
        .err()
        .ok_or("a container got the node's IPC namespace")?;
    assert!(
        refused.to_string().contains("IPC namespace mode NODE"),
        "{refused}"
    );
    let on_node = test
        .sandbox(NamespaceMode::Pod, |config| {
            let linux = config.linux.iter_mut();
            let context = linux.filter_map(|linux| linux.security_context.as_mut());
            let options = context.filter_map(|context| context.namespace_options.as_mut());
            options.for_each(|options| options.ipc = NamespaceMode::Node as i32);
        })
        .await?;
    // The "node" of this test has a `/dev/shm` of its own.
    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "node-shm", "/dev/shm"])
        .status()?;
    assert!(mounted.success());
    fs::write("/dev/shm/of-node", "")?;
    for mode in [NamespaceMode::Node, NamespaceMode::Pod] {
        let seen = test.look(&on_node, "of-node", ipc(mode)).await?;
        assert_eq!(
            (&seen["others"], &seen["ipc"]),
            (&json!(["of-node"]), &of_node)
        );
    }
    assert!(!test.files(&on_node).join("ipc").exists());

    // The pod's memory is released when it stops, and with it goes the namespace.
    assert_eq!(test.sandbox_mounts()?.len(), 4);
    test.stop(&pod).await?;
    assert_eq!(test.sandbox_mounts()?.len(), 2);
    assert!(!test.is_ready(&pod).await? && test.is_ready(&other).await?);
    test.stop(&pod).await?;
    // As after a restart of the node.
    let files = test.files(&other);
    for path in ["ipc", "shm"] {
        assert!(Command::new("umount")
            .arg(files.join(path))
            .status()?
            .success());
    }
    assert!(!test.is_ready(&other).await?);
    // A pod that cannot be connected leaves nothing.
    fs::write(tmp.path().join("main.ADD"), "")?;
    assert!(test.sandbox(NamespaceMode::Pod, |_| ()).await.is_err());
    for id in [&pod, &other, &on_node] {
        test.remove(id).await?;
    }
    assert_eq!(test.sandbox_mounts()?, Vec::<String>::new());
    assert_eq!(
        fs::read_dir(tmp.path().join("cri/sandbox-files"))?.count(),
        0
    );
    Ok(())
}

/// Real containers in real namespaces, with a fake plugin that only sets an address.
#[tokio::test]
async fn containers_of_a_pod_share_localhost() -> TestResult {
    if !enter_namespaces("containers_of_a_pod_share_localhost", true)? {
        return Ok(());
    }
    mount_plain_cgroups()?;
    let tmp = TempDir::new()?;
    let mut test = Test::start(tmp.path(), linux(&tmp)?).await?;
    fs::write(tmp.path().join("configure"), "")?;

    let pod = test.sandbox(NamespaceMode::Pod, |_| ()).await?;
    assert_eq!(test.ips(&pod).await?[0], "10.1.2.3");
    test.serve(&pod).await?;
    let localhost = "connect 127.0.0.1:8080";
    assert_eq!(test.exit_code(&pod, None, localhost).await?, CONNECTED);
    assert_eq!(
        test.exit_code(&pod, Some(NamespaceMode::Pod), "connect 10.1.2.3:8080")
            .await?,
        CONNECTED
    );
    assert!(
        TcpStream::connect("127.0.0.1:8080").is_err(),
        "the node reaches the pod's localhost"
    );

    // Another pod has another localhost, and one on the node's network has the node's.
    fs::write(tmp.path().join("address"), "10.1.2.4")?;
    let other = test.sandbox(NamespaceMode::Pod, |_| ()).await?;
    assert_eq!(test.ips(&other).await?[0], "10.1.2.4");
    assert_eq!(test.exit_code(&other, None, localhost).await?, REFUSED);
    let on_node = test.sandbox(NamespaceMode::Node, |_| ()).await?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let node = format!("connect {}", listener.local_addr()?);
    assert_eq!(test.exit_code(&on_node, None, &node).await?, CONNECTED);
    assert_eq!(test.exit_code(&other, None, &node).await?, REFUSED);

    // The namespace does not depend on the daemon, nor on any container.
    test.restart_daemon()?;
    assert!(test.is_ready(&pod).await?);
    assert_eq!(test.exit_code(&pod, None, localhost).await?, CONNECTED);

    let pin = tmp.path().join("netns").join(&pod);
    assert!(test.runtime().has_network_namespace(&pin));
    test.stop(&pod).await?;
    assert!(!pin.exists());
    assert!(test
        .runtime()
        .has_network_namespace(&tmp.path().join("netns").join(&other)));
    for id in [&pod, &other, &on_node] {
        test.remove(id).await?;
    }
    assert_eq!((test.pins(), test.sandboxes().await?), (0, 0));
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    assert!(
        !mounts.contains(&tmp.path().join("netns").display().to_string()),
        "{mounts}"
    );
    Ok(())
}

/// With the reference plugins `bridge` and `host-local`, as root, and with the node's cgroups. The
/// README has the command.
#[tokio::test]
#[ignore = "needs root, and CNI plugins in /opt/cni/bin or KESTREL_TEST_CNI_BIN"]
async fn pods_reach_each_other_through_real_plugins() -> TestResult {
    let bin = std::env::var_os("KESTREL_TEST_CNI_BIN").unwrap_or_else(|| "/opt/cni/bin".into());
    let bin = PathBuf::from(bin);
    for plugin in ["bridge", "host-local"] {
        assert!(
            bin.join(plugin).is_file(),
            "there is no {plugin} in {}",
            bin.display()
        );
    }
    if !enter_namespaces("pods_reach_each_other_through_real_plugins", false)? {
        return Ok(());
    }
    let tmp = TempDir::new()?;
    let conf_dir = tmp.path().join("conf");
    let leases = tmp.path().join("leases");
    fs::create_dir(&conf_dir)?;
    let list = json!({ "name": "kestrel-test", "cniVersion": "1.0.0", "plugins": [{
        "type": "bridge", "bridge": "kestrel-test0", "isGateway": true,
        "ipam": { "type": "host-local", "dataDir": leases, "ranges": [[{ "subnet": "10.213.77.0/24" }]] },
    }]});
    fs::write(conf_dir.join("10-test.conflist"), list.to_string())?;
    let cni = CniConfig {
        conf_dir,
        bin_dirs: vec![bin],
        ..CniConfig::default()
    };
    let mut test = Test::with_cni(tmp.path(), linux(&tmp)?, cni).await?;

    let server = test.sandbox(NamespaceMode::Pod, |_| ()).await?;
    let client = test.sandbox(NamespaceMode::Pod, |_| ()).await?;
    let address = test.ips(&server).await?.remove(0);
    assert!(address.starts_with("10.213.77."), "{address}");
    assert_ne!(address, test.ips(&client).await?[0]);
    test.serve(&server).await?;
    let connect = format!("connect {address}:8080");
    assert_eq!(
        test.exit_code(&server, None, "connect 127.0.0.1:8080")
            .await?,
        CONNECTED
    );
    assert_eq!(test.exit_code(&client, None, &connect).await?, CONNECTED);
    assert_eq!(
        test.exit_code(&client, None, "connect 127.0.0.1:8080")
            .await?,
        REFUSED
    );
    TcpStream::connect_timeout(&format!("{address}:8080").parse()?, Duration::from_secs(10))?;

    test.restart_daemon()?;
    for id in [&server, &client] {
        test.stop(id).await?;
        test.stop(id).await?;
        test.remove(id).await?;
    }
    assert_eq!(test.pins(), 0);
    let leased = fs::read_dir(leases.join("kestrel-test"))?.flatten();
    let leased: Vec<_> = leased
        .filter(|f| f.file_name().to_string_lossy().starts_with("10."))
        .collect();
    assert!(
        leased.is_empty(),
        "addresses were not given back: {leased:?}"
    );
    let mut links = String::new();
    fs::File::open("/proc/net/dev")?.read_to_string(&mut links)?;
    assert!(!links.contains("veth"), "{links}");
    Ok(())
}
