use super::*;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn dns(servers: &[&str], searches: &[&str], options: &[&str]) -> DnsConfig {
    let owned = |words: &[&str]| words.iter().copied().map(String::from).collect();
    DnsConfig {
        servers: owned(servers),
        searches: owned(searches),
        options: owned(options),
    }
}

#[test]
fn resolv_conf_says_what_the_pod_asked_for() -> TestResult {
    let config = dns(
        &["10.0.0.10", "fd00::a", "fe80::1%eth0"],
        &["default.svc.cluster.local", "."],
        &["ndots:5", "edns0"],
    );
    assert_eq!(
        resolv_conf(Some(&config))?.ok_or("no content")?,
        "search default.svc.cluster.local .\nnameserver 10.0.0.10\nnameserver fd00::a\n\
         nameserver fe80::1%eth0\noptions ndots:5 edns0\n"
    );
    assert_eq!(
        resolv_conf(Some(&dns(&["10.0.0.10"], &[], &[])))?.ok_or("no content")?,
        "nameserver 10.0.0.10\n"
    );
    // The node's is used then.
    assert_eq!(resolv_conf(None)?, None);
    assert_eq!(resolv_conf(Some(&DnsConfig::default()))?, None);
    Ok(())
}

#[test]
fn nothing_can_be_added_to_resolv_conf() {
    let evil = "a\nnameserver 6.6.6.6";
    for config in [
        dns(&["10.0.0.10\nnameserver 6.6.6.6"], &[], &[]),
        dns(&["fe80::1%eth0\noptions x"], &[], &[]),
        dns(&["fe80::1%"], &[], &[]),
        dns(&["10.0.0.1%eth0"], &[], &[]),
        dns(&["dns.example.com"], &[], &[]),
        dns(&[""], &[], &[]),
        dns(&[], &[evil], &[]),
        dns(&[], &["a b"], &[]),
        dns(&[], &["a\rb"], &[]),
        dns(&[], &["a\0b"], &[]),
        dns(&[], &["a\u{2028}b"], &[]),
        dns(&[], &[""], &[]),
        dns(&[], &[], &[evil]),
        dns(&[], &[], &["ndots:5\t"]),
    ] {
        assert!(resolv_conf(Some(&config)).is_err(), "{config:?}");
    }
}

#[test]
fn hostnames_are_one_word() {
    let longest = "a".repeat(64);
    for name in ["web-0", "web.example.com", "a_b", &longest] {
        assert!(is_hostname(name), "{name}");
    }
    let too_long = "a".repeat(65);
    for name in ["", "a b", "a\n127.0.0.1 b", "a/b", "ä", &too_long] {
        assert!(!is_hostname(name), "{name:?}");
    }
    assert!(is_hostname(&node_hostname()));
}

fn destinations(mounts: &[MountSpec]) -> Vec<&str> {
    mounts.iter().map(|m| m.destination.as_str()).collect()
}

#[test]
fn requested_mounts_take_precedence() -> TestResult {
    let tmp = TempDir::new()?;
    let files = SandboxFiles::new(tmp.path().join("sandbox"));
    let mounts = |requested: &[(&Path, &str)], shm| {
        let mut mounts: Vec<_> = requested
            .iter()
            .map(|(source, destination)| bind(source, destination, &["bind"]))
            .collect();
        files.add_etc(&mut mounts, false);
        files.add_shm(&mut mounts, shm);
        mounts
    };
    let all = [
        "/etc/hostname",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/dev/shm",
    ];
    assert_eq!(destinations(&mounts(&[], Shm::Pod)), all);

    let (file, empty) = (tmp.path().join("file"), tmp.path().join("empty"));
    fs::write(&file, "")?;
    fs::create_dir(&empty)?;
    // However the path is spelled.
    let kubelet = mounts(
        &[(&file, "/etc//x/../hosts/"), (&empty, "dev/shm")],
        Shm::Own,
    );
    assert_eq!(
        destinations(&kubelet),
        [
            "/etc//x/../hosts/",
            "dev/shm",
            "/etc/hostname",
            "/etc/resolv.conf"
        ]
    );
    // None hides one below it.
    let below = mounts(&[(&empty, "/dev/shm/cache"), (&empty, "/data")], Shm::Pod);
    assert_eq!(
        destinations(&below),
        [
            "/data",
            "/etc/hostname",
            "/etc/hosts",
            "/etc/resolv.conf",
            "/dev/shm",
            "/dev/shm/cache"
        ]
    );

    // Nothing is created in a volume of the pod's, or in a directory of the node's.
    let etc = tmp.path().join("etc");
    fs::create_dir(&etc)?;
    fs::write(etc.join("hosts"), "")?;
    let volumes = mounts(&[(&etc, "/etc"), (&empty, "/dev")], Shm::Pod);
    assert_eq!(destinations(&volumes), ["/etc", "/dev", "/etc/hosts"]);
    // A mount at the root is ignored by the runtime.
    assert_eq!(mounts(&[(&empty, "/")], Shm::Pod).len(), 5);
    Ok(())
}

#[test]
fn read_only_containers_cannot_change_the_files() -> TestResult {
    let tmp = TempDir::new()?;
    let files = SandboxFiles::new(tmp.path().join("sandbox"));
    for readonly in [true, false] {
        let mut mounts = Vec::new();
        files.add_etc(&mut mounts, readonly);
        files.add_shm(&mut mounts, Shm::Pod);
        for mount in mounts {
            let is_readonly = mount.options.iter().any(|option| option == "ro");
            // Programs expect to write to shared memory in any case.
            assert_eq!(is_readonly, readonly && mount.destination != "/dev/shm");
        }
    }
    Ok(())
}

#[test]
fn files_are_created_and_removed() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("sandbox");
    let files = SandboxFiles::new(dir.clone());
    files.create("web-0", Some("nameserver 10.0.0.10\n".to_string()))?;
    assert_eq!(fs::read_to_string(dir.join("hostname"))?, "web-0\n");
    assert_eq!(
        fs::read_to_string(dir.join("resolv.conf"))?,
        "nameserver 10.0.0.10\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata(&dir)?.mode() & 0o777, 0o700);
        for name in ETC_FILES {
            assert_eq!(fs::metadata(dir.join(name))?.mode() & 0o777, 0o644);
        }
    }
    files.remove()?;
    assert!(!dir.exists());
    files.remove()?;

    files.create("web-0", None)?;
    for name in ["hosts", "resolv.conf"] {
        if let Ok(of_node) = fs::read(Path::new("/etc").join(name)) {
            assert_eq!(fs::read(dir.join(name))?, of_node);
        }
    }
    Ok(())
}
