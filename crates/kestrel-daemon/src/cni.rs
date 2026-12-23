//! Connects pods to networks by running CNI plugins, as the CNI specification (up to 1.1) asks of a
//! container runtime.
//!
//! Everything here blocks, for as long as the plugins take.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};
use thiserror::Error;
use uuid::Uuid;

/// The versions of the specification that Kestrel knows, oldest first.
const VERSIONS: [&str; 7] = [
    "0.1.0", "0.2.0", "0.3.0", "0.3.1", "0.4.0", "1.0.0", "1.1.0",
];

/// The name of a pod's network interface. Kubernetes expects this one.
const INTERFACE: &str = "eth0";

/// The most a plugin may write.
const MAX_OUTPUT: u64 = 1 << 20;

/// The most of a plugin's message that is passed on.
const MAX_MESSAGE: usize = 1000;

/// Kubelet asks for the network's status every few seconds and waits for the answer.
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);

/// Where to find the CNI configuration and plugins.
#[derive(Debug, Clone)]
pub struct CniConfig {
    /// The first valid file in here, by name, configures the network of all pods.
    pub conf_dir: PathBuf,
    pub bin_dirs: Vec<PathBuf>,
    /// Where the network namespaces of pods are pinned.
    pub netns_dir: PathBuf,
    /// The longest that one run of a plugin may take.
    pub timeout: Duration,
}

impl Default for CniConfig {
    fn default() -> Self {
        Self {
            conf_dir: PathBuf::from("/etc/cni/net.d"),
            bin_dirs: vec![PathBuf::from("/opt/cni/bin")],
            netns_dir: PathBuf::from("/run/netns"),
            timeout: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Error)]
pub(crate) enum CniError {
    #[error("{0}")]
    NoNetwork(String),

    #[error("{0}")]
    InvalidRequest(String),

    #[error("CNI plugin '{plugin}' failed to {command}: {problem}")]
    Plugin {
        plugin: String,
        command: &'static str,
        problem: String,
    },
}

/// A network configuration, with one or more plugins to run in turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Network {
    name: String,
    version: String,
    #[serde(default)]
    disable_check: bool,
    /// Whether to ignore plugins that are configured in files of their own.
    #[serde(skip)]
    only_inlined: bool,
    plugins: Vec<Map<String, Value>>,
}

/// A pod's connection to a network. It holds all that is needed to undo it, whatever has become of
/// the configuration by then.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Attachment {
    network: Network,
    container_id: String,
    /// Where the pod's network namespace is pinned.
    pub netns: PathBuf,
    args: String,
    /// What to pass to plugins that declare the capability of the same name.
    #[serde(default)]
    capability_args: Map<String, Value>,
    /// What the plugins reported, once all have succeeded.
    #[serde(default)]
    result: Option<Value>,
}

/// What Kubernetes calls the pod.
pub(crate) struct PodIdentity<'a> {
    pub sandbox_id: &'a str,
    pub name: &'a str,
    pub namespace: &'a str,
    pub uid: &'a str,
}

/// Whether `name` can neither lead to another directory nor be taken for something else in
/// `CNI_ARGS`. This is what the specification allows for names, and Kubernetes' own are stricter.
fn is_plain_name(name: &str) -> bool {
    name.len() <= 253
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The place of a version among `VERSIONS`.
fn version_index(version: &str) -> Option<usize> {
    VERSIONS.iter().position(|known| *known == version)
}

/// Whether `version` is `minimum`, one of `VERSIONS`, or newer.
fn is_at_least(version: &str, minimum: &str) -> bool {
    version_index(version) >= version_index(minimum)
}

impl Network {
    fn parse(json: &[u8], is_list: bool) -> Result<Self, String> {
        let config: Value = serde_json::from_slice(json).map_err(|e| e.to_string())?;
        let Value::Object(config) = config else {
            return Err("not a JSON object".to_string());
        };
        let name = config
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !is_plain_name(name) {
            return Err(format!("missing or invalid network name '{name}'"));
        }

        // Without a version it is the first one.
        let mut versions = vec![config
            .get("cniVersion")
            .cloned()
            .unwrap_or_else(|| json!(VERSIONS[0]))];
        if let Some(others) = config.get("cniVersions").and_then(Value::as_array) {
            versions.extend(others.iter().cloned());
        }
        let newest = versions
            .iter()
            .filter_map(|v| version_index(v.as_str()?))
            .max();
        let Some(newest) = newest else {
            return Err(format!("unsupported cniVersion {}", versions[0]));
        };

        let plugins = if is_list {
            let plugins = config.get("plugins").and_then(Value::as_array);
            plugins.cloned().unwrap_or_default()
        } else {
            vec![Value::Object(config.clone())]
        };
        if plugins.is_empty() {
            return Err("it lists no plugins".to_string());
        }
        let plugins = plugins
            .into_iter()
            .map(|plugin| match plugin {
                Value::Object(plugin) if is_plain_name(plugin_type(&plugin)) => Ok(plugin),
                Value::Object(plugin) => Err(format!(
                    "missing or invalid plugin type '{}'",
                    plugin_type(&plugin)
                )),
                _ => Err("a plugin is not a JSON object".to_string()),
            })
            .collect::<Result<_, _>>()?;
        let is_set = |key: &str| config.get(key).is_some_and(|v| *v == true || *v == "true");
        Ok(Self {
            name: name.to_string(),
            version: VERSIONS[newest].to_string(),
            disable_check: is_set("disableCheck"),
            only_inlined: !is_list || is_set("loadOnlyInlinedPlugins"),
            plugins,
        })
    }

    /// Load the first valid configuration in `dir`.
    fn load(dir: &Path) -> Result<Self, CniError> {
        let none = |why: String| {
            CniError::NoNetwork(format!(
                "no valid CNI configuration in {}: {why}",
                dir.display()
            ))
        };
        let mut files: Vec<(PathBuf, bool)> = fs::read_dir(dir)
            .map_err(|e| none(e.to_string()))?
            .flatten()
            .filter_map(|entry| {
                let path = entry.path();
                match path.extension()?.to_str()? {
                    "conflist" => Some((path, true)),
                    "conf" | "json" => Some((path, false)),
                    _ => None,
                }
            })
            .collect();
        files.sort();

        let mut problems = Vec::new();
        for (path, is_list) in files {
            let network = fs::read(&path)
                .map_err(|e| e.to_string())
                .and_then(|json| Self::parse(&json, is_list))
                .and_then(|network| network.check_inlined(dir));
            match network {
                Ok(network) => {
                    if !problems.is_empty() {
                        tracing::debug!("skipped CNI configurations: {}", problems.join("; "));
                    }
                    return Ok(network);
                }
                Err(problem) => problems.push(format!("{}: {problem}", path.display())),
            }
        }
        if problems.is_empty() {
            problems.push("there are no .conflist, .conf or .json files".to_string());
        }
        Err(none(problems.join("; ")))
    }

    /// Fail if more plugins belong to the network, in a directory with its name. libcni would run
    /// them, so leaving them out could mean to leave out a firewall.
    fn check_inlined(self, conf_dir: &Path) -> Result<Self, String> {
        let dir = conf_dir.join(&self.name);
        let is_config = |path: PathBuf| path.extension().is_some_and(|e| e == "conf");
        let has_more = fs::read_dir(&dir).is_ok_and(|d| d.flatten().any(|e| is_config(e.path())));
        if has_more && !self.only_inlined {
            return Err(format!(
                "plugins in separate files ({}) are not supported",
                dir.display()
            ));
        }
        Ok(self)
    }

    fn has_capability(&self, name: &str) -> bool {
        self.plugins
            .iter()
            .any(|plugin| plugin_has_capability(plugin, name))
    }
}

fn plugin_type(plugin: &Map<String, Value>) -> &str {
    plugin
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn plugin_has_capability(plugin: &Map<String, Value>, name: &str) -> bool {
    plugin.get("capabilities").and_then(|c| c.get(name)) == Some(&Value::Bool(true))
}

/// What to run plugins for.
struct Run<'a> {
    command: &'static str,
    network: &'a Network,
    attachment: Option<&'a Attachment>,
    /// `CNI_NETNS`. Empty if the namespace is gone.
    netns: &'a Path,
    timeout: Duration,
}

/// Runs the plugins of the networks that `config` leads to.
#[derive(Debug)]
pub(crate) struct Cni {
    config: CniConfig,
    /// For the files that plugins read their configuration from and write their results to.
    scratch: PathBuf,
}

impl Cni {
    pub fn new(mut config: CniConfig, scratch: PathBuf) -> Self {
        // Plugins may work in another directory.
        let absolute = |path: &mut PathBuf| {
            if let Ok(absolute) = std::path::absolute(&path) {
                *path = absolute;
            }
        };
        absolute(&mut config.netns_dir);
        config.bin_dirs.iter_mut().for_each(absolute);
        Self { config, scratch }
    }

    /// Whether pods can be connected, and if not, why.
    pub fn check_ready(&self) -> Result<(), CniError> {
        let network = Network::load(&self.config.conf_dir)?;
        for plugin in &network.plugins {
            self.find_plugin(plugin_type(plugin))?;
        }
        if is_at_least(&network.version, "1.1.0") {
            let run = Run {
                command: "STATUS",
                network: &network,
                attachment: None,
                netns: Path::new(""),
                timeout: self.config.timeout.min(STATUS_TIMEOUT),
            };
            for plugin in &network.plugins {
                self.run_plugin(&run, plugin, None)?;
            }
        }
        Ok(())
    }

    /// Plan to connect a pod to the network configured now.
    pub fn attachment(
        &self,
        pod: &PodIdentity,
        capability_args: Map<String, Value>,
    ) -> Result<Attachment, CniError> {
        for (what, value) in [
            ("sandbox ID", pod.sandbox_id),
            ("pod name", pod.name),
            ("pod namespace", pod.namespace),
            ("pod UID", pod.uid),
        ] {
            if !is_plain_name(value) {
                return Err(CniError::InvalidRequest(format!(
                    "missing or invalid {what} '{value}'"
                )));
            }
        }
        let network = Network::load(&self.config.conf_dir)?;
        for plugin in &network.plugins {
            self.find_plugin(plugin_type(plugin))?;
        }
        for name in capability_args
            .keys()
            .filter(|name| !network.has_capability(name))
        {
            tracing::warn!(
                sandbox = pod.sandbox_id,
                "no plugin of CNI network '{}' supports {name}: the pod runs without",
                network.name
            );
        }
        Ok(Attachment {
            network,
            container_id: pod.sandbox_id.to_string(),
            netns: self.config.netns_dir.join(pod.sandbox_id),
            args: format!(
                "IgnoreUnknown=1;K8S_POD_NAMESPACE={};K8S_POD_NAME={};K8S_POD_INFRA_CONTAINER_ID={};K8S_POD_UID={}",
                pod.namespace, pod.name, pod.sandbox_id, pod.uid
            ),
            capability_args,
            result: None,
        })
    }

    /// Connect the pod, whose network namespace must exist. Returns its addresses. After a failure,
    /// plugins may have left something behind, which `del` removes.
    pub fn add(&self, attachment: &mut Attachment) -> Result<Vec<IpAddr>, CniError> {
        let run = self.run_for("ADD", attachment, &attachment.netns);
        let mut result: Option<Value> = None;
        for plugin in &attachment.network.plugins {
            let failed = |problem: String| plugin_error(plugin, "ADD", problem);
            let output = self.run_plugin(&run, plugin, result.as_ref())?;
            let output = serde_json::from_slice(&output)
                .map_err(|e| failed(format!("malformed result: {e}")))?;
            let output = convert_result(output, &attachment.network.version).map_err(failed)?;
            result = Some(output);
        }
        let ips = pod_ips(result.as_ref().unwrap_or(&Value::Null));
        attachment.result = result;
        ips.map_err(|problem| {
            CniError::NoNetwork(format!(
                "CNI network '{}': {problem}",
                attachment.network.name
            ))
        })
    }

    /// Fail if the pod is no longer connected as it was. Plugins need not be able to tell.
    pub fn check(&self, attachment: &Attachment) -> Result<(), CniError> {
        let network = &attachment.network;
        if network.disable_check || !is_at_least(&network.version, "0.4.0") {
            return Ok(());
        }
        let run = self.run_for("CHECK", attachment, &attachment.netns);
        for plugin in &network.plugins {
            self.run_plugin(&run, plugin, attachment.result.as_ref())?;
        }
        Ok(())
    }

    /// Disconnect the pod. Can be repeated after a failure and after a success.
    pub fn del(&self, attachment: &Attachment, netns_exists: bool) -> Result<(), CniError> {
        let netns = if netns_exists {
            attachment.netns.as_path()
        } else {
            Path::new("")
        };
        let run = self.run_for("DEL", attachment, netns);
        let result = attachment.result.as_ref();
        let result = result.filter(|_| is_at_least(&attachment.network.version, "0.4.0"));
        for plugin in attachment.network.plugins.iter().rev() {
            self.run_plugin(&run, plugin, result)?;
        }
        Ok(())
    }

    fn run_for<'a>(
        &self,
        command: &'static str,
        attachment: &'a Attachment,
        netns: &'a Path,
    ) -> Run<'a> {
        Run {
            command,
            network: &attachment.network,
            attachment: Some(attachment),
            netns,
            timeout: self.config.timeout,
        }
    }

    fn find_plugin(&self, name: &str) -> Result<PathBuf, CniError> {
        let mut candidates = self.config.bin_dirs.iter().map(|dir| dir.join(name));
        candidates.find(|path| path.is_file()).ok_or_else(|| {
            let dirs: Vec<_> = self
                .config
                .bin_dirs
                .iter()
                .map(|d| d.display().to_string())
                .collect();
            CniError::NoNetwork(format!("CNI plugin '{name}' is not in {}", dirs.join(", ")))
        })
    }

    /// Run one plugin and return its output.
    fn run_plugin(
        &self,
        run: &Run,
        plugin: &Map<String, Value>,
        previous: Option<&Value>,
    ) -> Result<Vec<u8>, CniError> {
        let failed = |problem: String| plugin_error(plugin, run.command, problem);

        let mut config = plugin.clone();
        config.insert("name".to_string(), json!(run.network.name));
        config.insert("cniVersion".to_string(), json!(run.network.version));
        if let Some(previous) = previous {
            config.insert("prevResult".to_string(), previous.clone());
        }
        let runtime_config: Map<String, Value> = run
            .attachment
            .into_iter()
            .flat_map(|attachment| &attachment.capability_args)
            .filter(|(name, _)| plugin_has_capability(plugin, name))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        if !runtime_config.is_empty() {
            config.insert("runtimeConfig".to_string(), Value::Object(runtime_config));
        }

        let bin_path =
            std::env::join_paths(&self.config.bin_dirs).map_err(|e| failed(e.to_string()))?;
        let mut command = Command::new(self.find_plugin(plugin_type(plugin))?);
        for name in ["CNI_CONTAINERID", "CNI_NETNS", "CNI_IFNAME", "CNI_ARGS"] {
            command.env_remove(name);
        }
        command
            .env("CNI_COMMAND", run.command)
            .env("CNI_PATH", bin_path);
        if let Some(attachment) = run.attachment {
            command
                .env("CNI_CONTAINERID", &attachment.container_id)
                .env("CNI_NETNS", OsString::from(run.netns))
                .env("CNI_IFNAME", INTERFACE)
                .env("CNI_ARGS", &attachment.args);
        }

        let (status, stdout, stderr) = self
            .run_to_end(
                command,
                Value::Object(config).to_string().as_bytes(),
                run.timeout,
            )
            .map_err(&failed)?;
        if status.success() {
            return Ok(stdout);
        }
        let problem = reported_error(&stdout).unwrap_or_else(|| {
            let stderr = String::from_utf8_lossy(&stderr);
            format!("{status}, without a CNI error; stderr: {}", stderr.trim())
        });
        Err(failed(problem))
    }

    /// Run `command` with `input`. Returns how it ended, its output and its messages.
    ///
    /// These go through files. A container that is created at the same moment inherits copies of our
    /// descriptors until it is started. With pipes, a plugin would not see the end of its input, or
    /// we not that of its output, for as long as that takes.
    fn run_to_end(
        &self,
        mut command: Command,
        input: &[u8],
        timeout: Duration,
    ) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), String> {
        let io = |e: std::io::Error| e.to_string();
        let mut stdin = self.scratch_file().map_err(io)?;
        stdin
            .write_all(input)
            .and_then(|()| stdin.seek(SeekFrom::Start(0)))
            .map_err(io)?;
        let mut outputs = [
            self.scratch_file().map_err(io)?,
            self.scratch_file().map_err(io)?,
        ];
        command
            .stdin(stdin)
            .stdout(Stdio::from(outputs[0].try_clone().map_err(io)?))
            .stderr(Stdio::from(outputs[1].try_clone().map_err(io)?));
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);

        let mut child = spawn(&mut command).map_err(io)?;
        let deadline = Instant::now() + timeout;
        let mut pause = Duration::from_millis(1);
        let status = loop {
            if let Some(status) = child.try_wait().map_err(io)? {
                break status;
            }
            if Instant::now() >= deadline {
                kill(&mut child);
                return Err(format!("no answer within {timeout:?}"));
            }
            if outputs
                .iter()
                .any(|f| f.metadata().is_ok_and(|m| m.len() > MAX_OUTPUT))
            {
                kill(&mut child);
                return Err("it writes too much".to_string());
            }
            sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(50));
        };
        let [stdout, stderr] = outputs.each_mut().map(|file| {
            let mut content = Vec::new();
            file.seek(SeekFrom::Start(0))?;
            file.take(MAX_OUTPUT).read_to_end(&mut content)?;
            Ok(content)
        });
        Ok((status, stdout.map_err(io)?, stderr.map_err(io)?))
    }

    /// A file without a name that only we can read: configurations may hold secrets.
    fn scratch_file(&self) -> std::io::Result<File> {
        fs::create_dir_all(&self.scratch)?;
        let path = self.scratch.join(Uuid::new_v4().simple().to_string());
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&path)?;
        fs::remove_file(&path)?;
        Ok(file)
    }
}

/// Start `command`, also if it is only just being installed: a process forked meanwhile may still
/// have it open for writing.
fn spawn(command: &mut Command) -> std::io::Result<Child> {
    let mut attempts = 0;
    loop {
        match command.spawn() {
            Err(e) if e.kind() == ErrorKind::ExecutableFileBusy && attempts < 20 => {
                attempts += 1;
                sleep(Duration::from_millis(100));
            }
            started => return started,
        }
    }
}

/// Kill a plugin and what it started.
fn kill(child: &mut Child) {
    #[cfg(target_os = "linux")]
    let _ = kestrel_runtime::linux::syscall::kill_process_group(child.id());
    let _ = child.kill();
    let _ = child.wait();
}

fn plugin_error(plugin: &Map<String, Value>, command: &'static str, problem: String) -> CniError {
    let mut problem: String = problem
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_MESSAGE + 1)
        .collect();
    if problem.chars().count() > MAX_MESSAGE {
        problem.push_str("...");
    }
    CniError::Plugin {
        plugin: plugin_type(plugin).to_string(),
        command,
        problem,
    }
}

/// The error that a plugin wrote to its standard output, if it did.
fn reported_error(stdout: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct PluginError {
        code: i64,
        #[serde(default)]
        msg: String,
        #[serde(default)]
        details: String,
    }
    let error: PluginError = serde_json::from_slice(stdout).ok()?;
    let details = if error.details.is_empty() {
        String::new()
    } else {
        format!("; {}", error.details)
    };
    Some(format!("{} (code {}){details}", error.msg, error.code))
}

/// Turn a plugin's result into one of `version`, as the next plugin and `DEL` expect it.
fn convert_result(result: Value, version: &str) -> Result<Value, String> {
    let Value::Object(mut result) = result else {
        return Err("malformed result: not a JSON object".to_string());
    };
    if let Some(own) = result.get("cniVersion") {
        let own = own.as_str().filter(|v| version_index(v).is_some());
        let own = own.ok_or("malformed result: unknown cniVersion")?;
        // Addresses were laid out differently before 0.3.0.
        if is_at_least(own, "0.3.0") != is_at_least(version, "0.3.0") {
            return Err(format!(
                "its result is of version {own}, but {version} was asked for"
            ));
        }
    }
    result.insert("cniVersion".to_string(), json!(version));
    if is_at_least(version, "0.3.0") && !is_at_least(version, "1.0.0") {
        let ips = result.get_mut("ips").and_then(Value::as_array_mut);
        for ip in ips.into_iter().flatten().filter_map(Value::as_object_mut) {
            let is_v6 = ip
                .get("address")
                .and_then(Value::as_str)
                .is_some_and(|a| a.contains(':'));
            ip.entry("version")
                .or_insert_with(|| json!(if is_v6 { "6" } else { "4" }));
        }
    }
    Ok(Value::Object(result))
}

/// The addresses of the pod's interface in a result, in the plugins' order.
fn pod_ips(result: &Value) -> Result<Vec<IpAddr>, String> {
    let mut addresses = Vec::new();
    match result.get("ips") {
        Some(Value::Array(ips)) => {
            for ip in ips {
                // An address need not say whose it is. A bridge, for example, has its own.
                let index = ip.get("interface").and_then(Value::as_u64);
                let is_pods = index.is_none_or(|index| {
                    let index = usize::try_from(index).unwrap_or(usize::MAX);
                    let interface = result.get("interfaces").and_then(|all| all.get(index));
                    interface
                        .and_then(|i| i.get("name"))
                        .is_some_and(|name| name == INTERFACE)
                });
                if is_pods {
                    addresses.push(ip.get("address"));
                }
            }
        }
        None | Some(Value::Null) => {
            // Before version 0.3.0.
            let old = ["ip4", "ip6"]
                .into_iter()
                .filter_map(|family| result.get(family));
            addresses.extend(old.filter(|ip| !ip.is_null()).map(|ip| ip.get("ip")));
        }
        Some(_) => return Err("malformed result: 'ips' is not a list".to_string()),
    }

    let mut ips = Vec::new();
    for address in addresses {
        let address = address.and_then(Value::as_str).unwrap_or_default();
        let ip: IpAddr = address
            .split('/')
            .next()
            .and_then(|ip| ip.parse().ok())
            .ok_or_else(|| format!("malformed result: invalid address '{address}'"))?;
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return Err(format!("{ip} cannot be the address of a pod"));
        }
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    if ips.is_empty() {
        return Err(format!(
            "the plugins gave the pod no address on {INTERFACE}"
        ));
    }
    Ok(ips)
}

#[cfg(all(test, unix))]
mod tests;
