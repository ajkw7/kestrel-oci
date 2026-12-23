use super::*;
use std::error::Error;
use std::os::unix::fs::PermissionsExt;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

/// Records how it was called, and then does what `$dir/<type>.<command>` says, or succeeds.
const PLUGIN: &str = r#"#!/bin/sh
name=${0##*/}
dir=${0%/bin/*}
echo "$CNI_COMMAND $name" >> "$dir/calls"
cat > "$dir/$name.$CNI_COMMAND.stdin"
env | grep ^CNI_ | sort > "$dir/$name.$CNI_COMMAND.env"
if [ -e "$dir/$name.$CNI_COMMAND" ]; then . "$dir/$name.$CNI_COMMAND"; fi
"#;

const RESULT: &str = r#"{ "cniVersion": "1.0.0",
    "interfaces": [{ "name": "br0" }, { "name": "eth0", "sandbox": "/run/netns/x" }],
    "ips": [{ "address": "10.1.2.3/24", "interface": 1 }, { "address": "10.1.2.1/24", "interface": 0 },
            { "address": "fd00::3/64", "interface": 1 }] }"#;

/// Two fake plugins, `first` and `second`, in one network.
struct Fakes {
    dir: TempDir,
    cni: Cni,
}

impl Fakes {
    fn new() -> Result<Self, Box<dyn Error>> {
        let dir = TempDir::new()?;
        let path = dir.path();
        for sub in ["bin", "conf"] {
            fs::create_dir(path.join(sub))?;
        }
        for name in ["first", "second"] {
            let plugin = path.join("bin").join(name);
            fs::write(&plugin, PLUGIN)?;
            fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755))?;
        }
        let cni = Cni::new(
            CniConfig {
                conf_dir: path.join("conf"),
                bin_dirs: vec![path.join("none"), path.join("bin")],
                netns_dir: path.join("netns"),
                timeout: Duration::from_secs(20),
            },
            path.join("scratch"),
        );
        let fakes = Self { dir, cni };
        fakes.configure("1.0.0")?;
        fakes.on("first", "ADD", &format!("cat <<'END'\n{RESULT}\nEND"))?;
        fakes.on("second", "ADD", &format!("cat <<'END'\n{RESULT}\nEND"))?;
        Ok(fakes)
    }

    fn configure(&self, version: &str) -> std::io::Result<()> {
        let list = json!({ "name": "net", "cniVersion": version, "plugins": [
            { "type": "first", "capabilities": { "portMappings": true, "dns": false } },
            { "type": "second", "name": "other", "key": "value" },
        ]});
        fs::write(
            self.dir.path().join("conf/10-net.conflist"),
            list.to_string(),
        )
    }

    fn on(&self, plugin: &str, command: &str, script: &str) -> std::io::Result<()> {
        fs::write(self.dir.path().join(format!("{plugin}.{command}")), script)
    }

    fn attachment(&self) -> Result<Attachment, CniError> {
        let pod = PodIdentity {
            sandbox_id: "sb-1",
            name: "web",
            namespace: "default",
            uid: "u-1",
        };
        let args =
            json!({ "portMappings": [{ "hostPort": 80 }], "dns": { "servers": ["10.0.0.10"] } });
        self.cni
            .attachment(&pod, args.as_object().cloned().unwrap_or_default())
    }

    /// The commands run since the last time.
    fn calls(&self) -> String {
        let file = self.dir.path().join("calls");
        let calls = fs::read_to_string(&file).unwrap_or_default();
        let _ = fs::remove_file(file);
        calls.trim().replace('\n', ", ")
    }

    fn input(&self, plugin: &str, command: &str) -> Result<Value, Box<dyn Error>> {
        let file = self.dir.path().join(format!("{plugin}.{command}.stdin"));
        Ok(serde_json::from_slice(&fs::read(file)?)?)
    }

    fn env(&self, plugin: &str, command: &str) -> std::io::Result<String> {
        fs::read_to_string(self.dir.path().join(format!("{plugin}.{command}.env")))
    }
}

fn message<T>(result: Result<T, CniError>) -> String {
    result.err().map(|e| e.to_string()).unwrap_or_default()
}

#[test]
fn plugins_run_in_a_chain_and_back() -> TestResult {
    let fakes = Fakes::new()?;
    let mut attachment = fakes.attachment()?;
    let ips = fakes.cni.add(&mut attachment)?;
    assert_eq!(ips, ["10.1.2.3".parse::<IpAddr>()?, "fd00::3".parse()?]);
    assert_eq!(fakes.calls(), "ADD first, ADD second");

    let first = fakes.input("first", "ADD")?;
    assert_eq!(
        (&first["name"], &first["cniVersion"]),
        (&json!("net"), &json!("1.0.0"))
    );
    assert_eq!(
        first["runtimeConfig"],
        json!({ "portMappings": [{ "hostPort": 80 }] })
    );
    assert!(first.get("prevResult").is_none());
    let second = fakes.input("second", "ADD")?;
    assert_eq!(
        (&second["name"], &second["key"]),
        (&json!("net"), &json!("value"))
    );
    assert!(second.get("runtimeConfig").is_none());
    let result: Value = serde_json::from_str(RESULT)?;
    assert_eq!(second["prevResult"], result);

    let bin = fakes.dir.path().join("bin");
    let expected = format!(
        "CNI_ARGS=IgnoreUnknown=1;K8S_POD_NAMESPACE=default;K8S_POD_NAME=web;\
         K8S_POD_INFRA_CONTAINER_ID=sb-1;K8S_POD_UID=u-1\nCNI_COMMAND=ADD\nCNI_CONTAINERID=sb-1\n\
         CNI_IFNAME=eth0\nCNI_NETNS={}\nCNI_PATH={}:{}\n",
        fakes.dir.path().join("netns/sb-1").display(),
        fakes.dir.path().join("none").display(),
        bin.display()
    );
    assert_eq!(fakes.env("first", "ADD")?, expected);

    // What is needed for the rest survives a restart of the daemon, and a change of configuration.
    let attachment: Attachment = serde_json::from_str(&serde_json::to_string(&attachment)?)?;
    fs::remove_dir_all(fakes.dir.path().join("conf"))?;
    fakes.cni.check(&attachment)?;
    assert_eq!(fakes.calls(), "CHECK first, CHECK second");
    assert_eq!(fakes.input("first", "CHECK")?["prevResult"], result);
    fakes.cni.del(&attachment, true)?;
    assert_eq!(fakes.calls(), "DEL second, DEL first");
    let input = fakes.input("first", "DEL")?;
    assert_eq!(input["prevResult"], result);
    assert_eq!(input["runtimeConfig"], first["runtimeConfig"]);

    // Again, now that the namespace is gone.
    fakes.cni.del(&attachment, false)?;
    assert_eq!(fakes.calls(), "DEL second, DEL first");
    assert!(fakes.env("first", "DEL")?.contains("CNI_NETNS=\n"));
    // Nothing is left of the files that held the configuration.
    assert_eq!(fs::read_dir(fakes.dir.path().join("scratch"))?.count(), 0);
    Ok(())
}

#[test]
fn failures_are_reported() -> TestResult {
    let fakes = Fakes::new()?;
    let failure = r#"echo '{"cniVersion": "1.0.0", "code": 7, "msg": "no more addresses", "details": "10.1.2.0/24"}'; exit 1"#;
    for (script, expected) in [
        (
            failure,
            "CNI plugin 'second' failed to ADD: no more addresses (code 7); 10.1.2.0/24",
        ),
        (
            "echo oops >&2; exit 3",
            "exit status: 3, without a CNI error; stderr: oops",
        ),
        ("echo '{ \"ips\": '", "malformed result"),
        ("true", "malformed result"),
        ("echo '[]'", "not a JSON object"),
        (
            "echo '{ \"cniVersion\": \"0.2.0\" }'",
            "of version 0.2.0, but 1.0.0 was asked for",
        ),
        ("echo '{ \"cniVersion\": \"9.0.0\" }'", "unknown cniVersion"),
        (
            "echo '{ \"ips\": [{ \"address\": \"10.1.2\" }] }'",
            "invalid address '10.1.2'",
        ),
        (
            "echo '{ \"ips\": [{ \"address\": \"127.0.0.1/8\" }] }'",
            "cannot be the address of a pod",
        ),
        ("echo '{ \"ips\": [] }'", "gave the pod no address"),
        ("echo '{}'", "gave the pod no address"),
        ("exec tr '\\0' x < /dev/zero", "writes too much"),
    ] {
        fakes.on("second", "ADD", script)?;
        let problem = message(fakes.cni.add(&mut fakes.attachment()?));
        assert!(problem.contains(expected), "{script}: {problem}");
        assert_eq!(fakes.calls(), "ADD first, ADD second");
    }

    // The rest of the chain does not run after a failure.
    fakes.on("first", "ADD", failure)?;
    assert!(fakes.cni.add(&mut fakes.attachment()?).is_err());
    assert_eq!(fakes.calls(), "ADD first");
    fakes.on("second", "DEL", failure)?;
    assert!(message(fakes.cni.del(&fakes.attachment()?, true)).contains("failed to DEL"));
    assert_eq!(fakes.calls(), "DEL second");
    Ok(())
}

#[test]
fn a_plugin_that_hangs_is_killed() -> TestResult {
    let mut fakes = Fakes::new()?;
    fakes.cni.config.timeout = Duration::from_millis(1500);
    // Also what it started, which would write the file.
    let late = fakes.dir.path().join("late");
    fakes.on(
        "first",
        "ADD",
        &format!("(sleep 3; touch {}) & sleep 60", late.display()),
    )?;
    let started = Instant::now();
    let problem = message(fakes.cni.add(&mut fakes.attachment()?));
    assert!(
        problem.contains("'first' failed to ADD: no answer within 1.5s"),
        "{problem}"
    );
    assert!(started.elapsed() < Duration::from_secs(20));
    if cfg!(target_os = "linux") {
        sleep(Duration::from_secs(3));
        assert!(!late.exists());
    }
    Ok(())
}

#[test]
fn versions_differ_in_their_results() -> TestResult {
    let fakes = Fakes::new()?;
    let v4: IpAddr = "10.1.2.3".parse()?;

    fakes.configure("0.4.0")?;
    let mut attachment = fakes.attachment()?;
    assert_eq!(fakes.cni.add(&mut attachment)?[0], v4);
    let previous = &fakes.input("second", "ADD")?["prevResult"];
    assert_eq!(previous["cniVersion"], "0.4.0");
    assert_eq!(
        (
            &previous["ips"][0]["version"],
            &previous["ips"][2]["version"]
        ),
        (&json!("4"), &json!("6"))
    );

    // Before 0.4.0 there is no CHECK, and DEL gets no result.
    fakes.configure("0.3.1")?;
    let mut attachment = fakes.attachment()?;
    fakes.cni.add(&mut attachment)?;
    fakes.calls();
    fakes.cni.check(&attachment)?;
    fakes.cni.del(&attachment, true)?;
    assert_eq!(fakes.calls(), "DEL second, DEL first");
    assert!(fakes.input("first", "DEL")?.get("prevResult").is_none());

    fakes.configure("0.2.0")?;
    let old = "echo '{ \"cniVersion\": \"0.2.0\", \"ip4\": { \"ip\": \"10.1.2.3/24\" } }'";
    fakes.on("first", "ADD", old)?;
    fakes.on("second", "ADD", old)?;
    assert_eq!(fakes.cni.add(&mut fakes.attachment()?)?, [v4]);
    Ok(())
}

#[test]
fn the_first_valid_configuration_counts() -> TestResult {
    let dir = TempDir::new()?;
    let conf = dir.path();
    let load = || Network::load(conf);
    assert!(message(Network::load(&conf.join("missing"))).contains("no valid CNI configuration"));
    assert!(message(load()).contains("there are no .conflist"));

    for (i, (extension, invalid, problem)) in [
        ("conflist", "{", "EOF"),
        (
            "conflist",
            r#"{ "name": "a", "cniVersion": "1.0.0", "plugins": [] }"#,
            "no plugins",
        ),
        (
            "conflist",
            r#"{ "name": "a", "cniVersion": "2.0.0", "plugins": [{ "type": "x" }] }"#,
            "unsupported",
        ),
        (
            "conflist",
            r#"{ "name": "../a", "plugins": [{ "type": "x" }] }"#,
            "network name '../a'",
        ),
        (
            "conf",
            r#"{ "name": "a", "type": "../../bin/sh" }"#,
            "plugin type '../../bin/sh'",
        ),
        ("conf", r#"{ "name": "a" }"#, "plugin type ''"),
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(conf.join(format!("{i}.{extension}")), invalid)?;
        let problems = message(load());
        assert!(problems.contains(problem), "{problems}");
    }
    fs::write(conf.join("7.bak"), r#"{ "name": "backup", "type": "x" }"#)?;
    fs::write(
        conf.join("9.conflist"),
        r#"{ "name": "later", "plugins": [{ "type": "x" }] }"#,
    )?;
    fs::write(
        conf.join("8.conf"),
        r#"{ "name": "single", "cniVersion": "0.3.1", "type": "bridge" }"#,
    )?;
    let network = load()?;
    assert_eq!(
        (network.name.as_str(), network.version.as_str()),
        ("single", "0.3.1")
    );
    assert_eq!(plugin_type(&network.plugins[0]), "bridge");

    // The newest version that both sides know.
    let list = r#"{ "name": "many", "cniVersion": "0.4.0", "cniVersions": ["1.0.0", "1.1.0", "7.0.0"],
                    "disableCheck": true, "plugins": [{ "type": "x" }] }"#;
    fs::write(conf.join("00.conflist"), list)?;
    let network = load()?;
    assert_eq!(
        (network.version.as_str(), network.disable_check),
        ("1.1.0", true)
    );

    // Plugins in files of their own are not left out silently.
    fs::create_dir(conf.join("many"))?;
    fs::write(conf.join("many/firewall.conf"), "{}")?;
    assert_eq!(load()?.name, "single");
    Ok(())
}

#[test]
fn requests_cannot_inject_arguments() -> TestResult {
    let fakes = Fakes::new()?;
    let good = || PodIdentity {
        sandbox_id: "sb",
        name: "web.a-b",
        namespace: "default",
        uid: "u",
    };
    assert!(fakes.cni.attachment(&good(), Map::new()).is_ok());
    for bad in [
        "",
        "a;K8S_POD_NAME=b",
        "a=b",
        "../a",
        "a\n",
        "a b",
        "-a",
        "..",
    ] {
        for pod in [
            PodIdentity {
                sandbox_id: bad,
                ..good()
            },
            PodIdentity {
                name: bad,
                ..good()
            },
            PodIdentity {
                namespace: bad,
                ..good()
            },
            PodIdentity { uid: bad, ..good() },
        ] {
            let refused = fakes.cni.attachment(&pod, Map::new());
            assert!(
                matches!(refused, Err(CniError::InvalidRequest(_))),
                "{bad:?} was accepted"
            );
        }
    }
    Ok(())
}

#[test]
fn readiness_needs_a_configuration_with_its_plugins() -> TestResult {
    let fakes = Fakes::new()?;
    fakes.cni.check_ready()?;
    assert_eq!(fakes.calls(), "");

    // From 1.1 on, plugins can be asked.
    fakes.configure("1.1.0")?;
    fakes.cni.check_ready()?;
    assert_eq!(fakes.calls(), "STATUS first, STATUS second");
    assert!(!fakes.env("first", "STATUS")?.contains("CNI_NETNS"));
    fakes.on(
        "second",
        "STATUS",
        r#"echo '{ "code": 50, "msg": "agent is down" }'; exit 1"#,
    )?;
    assert!(message(fakes.cni.check_ready()).contains("agent is down (code 50)"));

    fs::remove_file(fakes.dir.path().join("bin/first"))?;
    assert!(message(fakes.cni.check_ready()).contains("'first' is not in"));
    assert!(matches!(fakes.attachment(), Err(CniError::NoNetwork(_))));
    Ok(())
}
