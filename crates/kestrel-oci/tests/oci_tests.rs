#![allow(clippy::unwrap_used, clippy::expect_used)]

use flate2::write::GzEncoder;
use flate2::Compression;
use kestrel_oci::store::unpack_tar_safely;
use kestrel_oci::{
    resolve_command, BearerChallenge, ContainerConfig, ImageRef, ImageStore, MockImageFile,
    MockRegistry, OciError, Reference, RegistryClient, StoredImageMetadata,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::str::FromStr;
use tar::{Builder, Header};
use tempfile::TempDir;

#[test]
fn parses_and_canonicalizes_image_refs() -> Result<(), OciError> {
    let alpine = ImageRef::from_str("alpine")?;
    assert_eq!(alpine.registry, "registry-1.docker.io");
    assert_eq!(alpine.repository, "library/alpine");
    assert_eq!(alpine.reference, Reference::Tag("latest".to_string()));
    assert_eq!(
        alpine.to_string(),
        "registry-1.docker.io/library/alpine:latest"
    );

    let tagged = ImageRef::from_str("alpine:3.20")?;
    assert_eq!(tagged.reference, Reference::Tag("3.20".to_string()));

    let user_repo = ImageRef::from_str("myorg/webapp")?;
    assert_eq!(user_repo.registry, "registry-1.docker.io");
    assert_eq!(user_repo.repository, "myorg/webapp");

    let ghcr = ImageRef::from_str("ghcr.io/kestrel/agent:v1.2")?;
    assert_eq!(ghcr.registry, "ghcr.io");
    assert_eq!(ghcr.repository, "kestrel/agent");
    assert_eq!(ghcr.reference, Reference::Tag("v1.2".to_string()));

    let local = ImageRef::from_str(
        "localhost:5000/myimg@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )?;
    assert_eq!(local.registry, "localhost:5000");
    assert_eq!(local.repository, "myimg");
    assert!(local.is_localhost());
    assert!(matches!(local.reference, Reference::Digest(_)));

    assert!(ImageRef::from_str("").is_err());
    assert!(ImageRef::from_str("alpine:").is_err());
    Ok(())
}

#[test]
fn parses_bearer_challenge_header() {
    let hdr = r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#;
    let challenge = BearerChallenge::parse(hdr);
    assert!(challenge.is_some());
    if let Some(c) = challenge {
        assert_eq!(c.realm, "https://auth.docker.io/token");
        assert_eq!(c.service.as_deref(), Some("registry.docker.io"));
        assert_eq!(c.scope.as_deref(), Some("repository:library/alpine:pull"));
    }
    assert!(BearerChallenge::parse("Basic realm=\"test\"").is_none());
}

#[test]
fn resolves_entrypoint_and_cmd() {
    let cfg = ContainerConfig {
        entrypoint: Some(vec!["/bin/app".to_string()]),
        cmd: Some(vec!["--serve".to_string()]),
        ..ContainerConfig::default()
    };
    assert_eq!(
        resolve_command(&cfg, None, None),
        vec!["/bin/app", "--serve"]
    );
    assert_eq!(
        resolve_command(&cfg, None, Some(&["--port=8080".to_string()])),
        vec!["/bin/app", "--port=8080"]
    );
    assert_eq!(
        resolve_command(
            &cfg,
            Some(&["/bin/sh".to_string()]),
            Some(&["-c".to_string()])
        ),
        vec!["/bin/sh", "-c"]
    );
}

#[test]
fn rejects_tar_path_traversal() -> Result<(), Box<dyn std::error::Error>> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = Builder::new(&mut tar_buf);
        let mut header = Header::new_gnu();
        let data = b"pwned";
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        // Set raw path with traversal directly in header bytes.
        let path_bytes = b"../../etc/passwd";
        header.as_gnu_mut().expect("gnu header").name[..path_bytes.len()]
            .copy_from_slice(path_bytes);
        header.set_cksum();
        builder.append(&header, &data[..])?;
        builder.finish()?;
    }

    let tmp = TempDir::new()?;
    let res = unpack_tar_safely(tar_buf.as_slice(), tmp.path());
    assert!(matches!(res, Err(OciError::UnsafeTarEntry(_))));
    Ok(())
}

#[cfg(unix)]
enum TarItem<'a> {
    Dir(&'a str, u32),
    File(&'a str, u32, &'a str),
    Symlink(&'a str, &'a str),
    Hardlink(&'a str, &'a str),
}

#[cfg(unix)]
fn layer_tar(items: &[TarItem<'_>]) -> Result<Vec<u8>, std::io::Error> {
    use tar::EntryType;
    let mut buf = Vec::new();
    {
        let mut builder = Builder::new(&mut buf);
        for item in items {
            let (path, mode, kind, data, link) = match *item {
                TarItem::Dir(p, m) => (p, m, EntryType::Directory, "", None),
                TarItem::File(p, m, d) => (p, m, EntryType::Regular, d, None),
                TarItem::Symlink(p, t) => (p, 0o777, EntryType::Symlink, "", Some(t)),
                TarItem::Hardlink(p, t) => (p, 0o644, EntryType::Link, "", Some(t)),
            };
            let mut header = Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(data.len() as u64);
            header.set_mode(mode);
            header.set_uid(0);
            header.set_gid(0);
            if let Some(t) = link {
                header.set_link_name_literal(t)?;
            }
            header.set_path(path)?;
            header.set_cksum();
            builder.append(&header, data.as_bytes())?;
        }
        builder.finish()?;
    }
    Ok(buf)
}

#[cfg(unix)]
#[test]
fn never_writes_through_symlinks() -> Result<(), Box<dyn std::error::Error>> {
    use TarItem::{Dir, File, Hardlink, Symlink};
    let tmp = TempDir::new()?;
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside)?;
    fs::write(outside.join("secret"), "host")?;
    let abs = outside.display().to_string();
    let abs_secret = outside.join("secret").display().to_string();

    let rejected: Vec<Vec<TarItem<'_>>> = vec![
        // `s/s/../..` looks two levels deep but resolves to the parent of the layer.
        vec![
            Symlink("s", "."),
            Symlink("l", "s/s/../.."),
            File("l/outside/pwned", 0o644, "x"),
        ],
        vec![Symlink("l", &abs), File("l/pwned", 0o644, "x")],
        vec![Symlink("l", &abs), Dir("l/pwned", 0o755)],
        vec![Symlink("l", &abs), Symlink("l/pwned", "x")],
        vec![Symlink("l", &abs), File("l/.wh.secret", 0o644, "")],
        vec![Symlink("l", &abs), File("l/.wh..wh..opq", 0o644, "")],
        vec![Symlink("l", &abs), Hardlink("stolen", "l/secret")],
        vec![Hardlink("stolen", "../outside/secret")],
        vec![File(".wh...", 0o644, "")],
    ];
    for (i, items) in rejected.iter().enumerate() {
        let layer = tmp.path().join(format!("layer{i}"));
        fs::create_dir(&layer)?;
        let res = unpack_tar_safely(layer_tar(items)?.as_slice(), &layer);
        assert!(
            matches!(res, Err(OciError::UnsafeTarEntry(_))),
            "case {i}: {res:?}"
        );
    }

    // An entry replacing a link replaces the link itself, not what it points at.
    let layer = tmp.path().join("replace");
    fs::create_dir(&layer)?;
    let items = [
        Symlink("f", &abs_secret),
        File("f", 0o644, "mine"),
        Symlink("d", &abs),
        Dir("d", 0o700),
    ];
    unpack_tar_safely(layer_tar(&items)?.as_slice(), &layer)?;
    assert_eq!(fs::read_to_string(layer.join("f"))?, "mine");
    assert!(fs::symlink_metadata(layer.join("d"))?.is_dir());

    assert_eq!(fs::read_dir(&outside)?.count(), 1);
    assert_eq!(fs::read_to_string(outside.join("secret"))?, "host");
    Ok(())
}

#[cfg(unix)]
#[test]
fn directory_modes_are_not_applied_through_a_replacing_link(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    use TarItem::{Dir, Symlink};
    let tmp = TempDir::new()?;
    let victim = tmp.path().join("host/etc");
    fs::create_dir_all(&victim)?;
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o700))?;
    let host = tmp.path().join("host").display().to_string();

    let layer = tmp.path().join("layer");
    fs::create_dir(&layer)?;
    let items = [Dir("d", 0o755), Dir("d/etc", 0o777), Symlink("d", &host)];
    unpack_tar_safely(layer_tar(&items)?.as_slice(), &layer)?;

    assert!(fs::symlink_metadata(layer.join("d"))?.is_symlink());
    assert_eq!(fs::metadata(&victim)?.permissions().mode() & 0o777, 0o700);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn unpacks_modes_links_and_whiteouts() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use TarItem::{Dir, File, Hardlink, Symlink};
    let tmp = TempDir::new()?;
    let root = tmp.path();
    let items = [
        Dir("bin", 0o555),
        File("bin/busybox", 0o4755, "elf"),
        Hardlink("bin/sh", "bin/busybox"),
        Hardlink("bin/ls", "/bin/busybox"),
        Symlink("etc-mtab", "/proc/mounts"),
        Symlink("up", "../../../etc/passwd"),
        Dir("tmp", 0o1777),
        File("etc/.wh.gone", 0o644, ""),
        File("var/.wh..wh..opq", 0o644, ""),
        File("var/kept", 0o644, "kept"),
        // A directory that is deleted and recreated must hide the old contents.
        File(".wh.opt", 0o644, ""),
        File("opt/new", 0o644, "new"),
    ];
    unpack_tar_safely(layer_tar(&items)?.as_slice(), root)?;

    let mode = |p: &str| fs::symlink_metadata(root.join(p)).map(|m| m.mode() & 0o7777);
    // The owner's write bit is added when not running as root.
    assert_eq!(mode("bin")? & 0o577, 0o555);
    assert_eq!(mode("bin/busybox")?, 0o4755);
    assert_eq!(mode("tmp")?, 0o1777);

    let inode = |p: &str| fs::symlink_metadata(root.join(p)).map(|m| m.ino());
    assert_eq!(inode("bin/sh")?, inode("bin/busybox")?);
    assert_eq!(inode("bin/ls")?, inode("bin/busybox")?);
    assert_eq!(
        fs::read_link(root.join("etc-mtab"))?.to_str(),
        Some("/proc/mounts")
    );
    assert_eq!(
        fs::read_link(root.join("up"))?.to_str(),
        Some("../../../etc/passwd")
    );

    let gone = fs::symlink_metadata(root.join("etc/gone"))?;
    assert!(gone.file_type().is_char_device() && gone.rdev() == 0);
    assert!(!root.join("etc/.wh.gone").exists());
    assert_eq!(fs::read_to_string(root.join("var/kept"))?, "kept");
    assert_eq!(fs::read_to_string(root.join("opt/new"))?, "new");
    // Root sets an attribute of overlayfs, others keep the OCI marker.
    for dir in ["var", "opt"] {
        let dir = root.join(dir);
        let is_opaque = dir.join(".wh..wh..opq").exists()
            || has_xattr(&dir, c"trusted.overlay.opaque")?
            || has_xattr(&dir, c"user.overlay.opaque")?;
        assert!(is_opaque, "{} is not opaque", dir.display());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn has_xattr(path: &Path, name: &std::ffi::CStr) -> std::io::Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: both strings are NUL-terminated, and with a size of 0 nothing is written.
    let size = unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
    Ok(size >= 0)
}

/// Append an entry with extended attributes and, for devices, a number.
#[cfg(target_os = "linux")]
fn append_special(
    builder: &mut Builder<&mut Vec<u8>>,
    path: &str,
    kind: tar::EntryType,
    device: (u32, u32),
    xattrs: &[(&str, &[u8])],
) -> Result<(), std::io::Error> {
    builder.append_pax_extensions(xattrs.iter().copied())?;
    let mut header = Header::new_gnu();
    header.set_entry_type(kind);
    header.set_size(0);
    header.set_mode(0o640);
    header.set_uid(0);
    header.set_gid(0);
    header.set_device_major(device.0)?;
    header.set_device_minor(device.1)?;
    header.set_path(path)?;
    if kind.is_hard_link() {
        header.set_link_name("dev/disk")?;
    }
    header.set_cksum();
    builder.append(&header, &[][..])
}

/// What needs root must not make a pull by another user fail.
#[cfg(target_os = "linux")]
#[test]
fn what_needs_root_is_left_out_without_it() -> Result<(), Box<dyn std::error::Error>> {
    use kestrel_oci::SkippedKind::{Capabilities, SpecialFile};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use tar::EntryType;
    let tmp = TempDir::new()?;
    if fs::metadata(tmp.path())?.uid() == 0 {
        eprintln!("SKIPPED what_needs_root_is_left_out_without_it: running as root");
        return Ok(());
    }
    // cap_dac_override,cap_fowner=ep, whose value contains a newline.
    let caps = [
        1, 0, 0, 2, 0x0a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let caps: &[(&str, &[u8])] = &[
        ("SCHILY.xattr.security.capability", &caps),
        ("SCHILY.xattr.user.overlay.opaque", b"y"),
        ("path", b"bin/a-name-only-in-the-pax-header"),
    ];
    let mut buf = Vec::new();
    let mut tar = Builder::new(&mut buf);
    append_special(&mut tar, "dev/disk", EntryType::Block, (8, 0), &[])?;
    append_special(&mut tar, "dev/link", EntryType::Link, (0, 0), &[])?;
    append_special(&mut tar, "dev/huge", EntryType::Char, (4096, 0), &[])?;
    append_special(&mut tar, "run/pipe", EntryType::Fifo, (0, 0), &[])?;
    append_special(&mut tar, "run/.wh.pipe", EntryType::Fifo, (0, 0), &[])?;
    append_special(&mut tar, "etc/gone", EntryType::Char, (0, 0), &[])?;
    append_special(&mut tar, "bin/tool", EntryType::Regular, (0, 0), caps)?;
    // Neither may be created through a link, nor fail the pull as they did not before.
    let mut link = Header::new_gnu();
    link.set_entry_type(EntryType::Symlink);
    link.set_size(0);
    tar.append_link(&mut link, "out", "/tmp")?;
    append_special(&mut tar, "out/pipe", EntryType::Fifo, (0, 0), &[])?;
    append_special(&mut tar, "last", EntryType::Regular, (0, 0), &[])?;
    tar.finish()?;
    drop(tar);

    let skipped = unpack_tar_safely(buf.as_slice(), tmp.path())?;
    let skipped: Vec<_> = skipped
        .iter()
        .map(|s| (s.path.to_str().unwrap_or("?"), s.kind))
        .collect();
    assert_eq!(
        skipped,
        [
            ("dev/disk", SpecialFile),
            ("dev/link", SpecialFile),
            ("dev/huge", SpecialFile),
            ("run/.wh.pipe", SpecialFile),
            ("bin/a-name-only-in-the-pax-header", Capabilities),
            ("out/pipe", SpecialFile),
        ]
    );
    let kind = |path: &str| fs::symlink_metadata(tmp.path().join(path)).map(|m| m.file_type());
    assert!(kind("run/pipe")?.is_fifo());
    assert!(kind("etc/gone")?.is_char_device());
    assert!(kind("bin/a-name-only-in-the-pax-header")?.is_file());
    assert!(kind("last")?.is_file());
    assert!(kind("dev/disk").is_err() && kind("dev/link").is_err() && kind("dev/huge").is_err());
    Ok(())
}

#[tokio::test]
async fn pulls_image_from_mock_registry_with_bearer_auth() -> Result<(), Box<dyn std::error::Error>>
{
    let (registry, handle) = MockRegistry::start(true).await?;
    let cfg = ContainerConfig {
        entrypoint: Some(vec!["/bin/hello".to_string()]),
        env: Some(vec!["APP=kestrel".to_string()]),
        ..ContainerConfig::default()
    };

    registry
        .publish_image(
            "demo/hello",
            "v1",
            cfg,
            vec![
                vec![MockImageFile::text("etc/os-release", "KestrelOS 1.0\n")],
                vec![MockImageFile::text("app/version.txt", "1.0.0\n")],
            ],
        )
        .await?;

    let tmp = TempDir::new()?;
    let store = ImageStore::open(tmp.path())?;
    let client = RegistryClient::new().with_insecure_http(true);
    let img_ref = ImageRef::from_str(&format!("{}/demo/hello:v1", registry.registry_host()))?;

    let meta = client.pull_image(&img_ref, &store).await?;
    assert_eq!(meta.layer_digests.len(), 2);
    assert_eq!(meta.lower_dirs.len(), 2);
    // Topmost layer must be first in lower_dirs.
    assert!(meta.lower_dirs[0].join("app/version.txt").exists());
    assert!(meta.lower_dirs[1].join("etc/os-release").exists());
    assert_eq!(
        fs::read_to_string(meta.lower_dirs[0].join("app/version.txt"))?,
        "1.0.0\n"
    );

    // Second pull reuses cached blobs and metadata.
    let meta2 = client.pull_image(&img_ref, &store).await?;
    assert_eq!(meta2.manifest_digest, meta.manifest_digest);

    let listed = store.list_images()?;
    assert_eq!(listed.len(), 1);

    // Tamper blob test on a fresh store & new image.
    let _ = registry
        .publish_image(
            "demo/bad",
            "v1",
            ContainerConfig::default(),
            vec![vec![MockImageFile::text("a.txt", "good")]],
        )
        .await?;
    let bad_ref = ImageRef::from_str(&format!("{}/demo/bad:v1", registry.registry_host()))?;
    let good_meta = client.pull_image(&bad_ref, &store).await?;
    registry
        .tamper_blob(&good_meta.layer_digests[0], b"corrupted".to_vec())
        .await;

    let tmp2 = TempDir::new()?;
    let store2 = ImageStore::open(tmp2.path())?;
    let err = client.pull_image(&bad_ref, &store2).await;
    assert!(matches!(err, Err(OciError::DigestMismatch { .. })));

    store.remove_image(&img_ref, no_containers)?;
    assert!(store.get_image(&img_ref).is_err());

    handle.abort();
    Ok(())
}

#[tokio::test]
async fn pinned_digest_is_verified() -> Result<(), Box<dyn std::error::Error>> {
    let (registry, handle) = MockRegistry::start(false).await?;
    let files = |text: &str| vec![vec![MockImageFile::text("app/version", text)]];
    let good = registry
        .publish_image(
            "acme/pinned",
            "v1",
            ContainerConfig::default(),
            files("good"),
        )
        .await?;
    let other = registry
        .publish_image(
            "acme/pinned",
            "v2",
            ContainerConfig::default(),
            files("other"),
        )
        .await?;
    let tmp = TempDir::new()?;
    let store = ImageStore::open(tmp.path())?;
    let client = RegistryClient::new();
    let host = registry.registry_host();

    let pinned = ImageRef::from_str(&format!("{host}/acme/pinned@{good}"))?;
    assert_eq!(
        client.pull_image(&pinned, &store).await?.manifest_digest,
        good
    );

    // A registry answering with a different, valid manifest must not get away with it.
    let bytes = reqwest::get(format!("http://{host}/v2/acme/pinned/manifests/{other}"))
        .await?
        .bytes()
        .await?;
    registry
        .tamper_manifest("acme/pinned", &good, bytes.to_vec())
        .await;
    let res = client.pull_image(&pinned, &store).await;
    assert!(matches!(res, Err(OciError::DigestMismatch { expected, .. }) if expected == good));
    handle.abort();
    Ok(())
}

#[test]
fn default_platform_is_the_hosts() {
    let want = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    assert_eq!(kestrel_oci::Platform::default().architecture, want);
}

fn no_containers() -> Result<Vec<PathBuf>, OciError> {
    Ok(Vec::new())
}

/// A store with an image per entry of `images`, which lists the texts its layers are made of.
async fn store_with(
    images: &[(&str, &[&str])],
) -> Result<(TempDir, ImageStore, Vec<(ImageRef, StoredImageMetadata)>), Box<dyn std::error::Error>>
{
    let (registry, handle) = MockRegistry::start(false).await?;
    let tmp = TempDir::new()?;
    let store = ImageStore::open(tmp.path().join("images"))?;
    let mut pulled = Vec::new();
    for (tag, layers) in images {
        let layers = layers
            .iter()
            .map(|text| vec![MockImageFile::text("file", *text)])
            .collect();
        registry
            .publish_image("acme/app", tag, ContainerConfig::default(), layers)
            .await?;
        let image = ImageRef::from_str(&format!("{}/acme/app:{tag}", registry.registry_host()))?;
        let meta = RegistryClient::new().pull_image(&image, &store).await?;
        pulled.push((image, meta));
    }
    handle.abort();
    Ok((tmp, store, pulled))
}

/// The names in the directories for blobs and layers.
fn stored(store: &ImageStore) -> Result<Vec<String>, std::io::Error> {
    let mut names = Vec::new();
    for dir in ["blobs/sha256", "layers"] {
        for entry in fs::read_dir(store.root().join(dir))? {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn is_complete(store: &ImageStore, meta: &StoredImageMetadata) -> Result<bool, OciError> {
    let mut complete = store.has_blob(&meta.config_digest)?;
    for digest in &meta.layer_digests {
        complete &= store.has_blob(digest)? && store.layer_dir(digest)?.join("file").exists();
    }
    Ok(complete)
}

#[tokio::test]
async fn removing_the_only_image_frees_its_files() -> Result<(), Box<dyn std::error::Error>> {
    let (_tmp, store, images) = store_with(&[("v1", &["base", "app"])]).await?;
    assert_eq!(stored(&store)?.len(), 5);
    store.remove_image(&images[0].0, no_containers)?;
    assert_eq!(stored(&store)?, [""; 0]);
    let again = store.remove_image(&images[0].0, no_containers);
    assert!(matches!(again, Err(OciError::ImageNotFound(_))));
    Ok(())
}

#[tokio::test]
async fn removing_an_image_keeps_what_others_share() -> Result<(), Box<dyn std::error::Error>> {
    let (_tmp, store, images) = store_with(&[
        ("a", &["base", "a"]),
        ("b", &["base", "b"]),
        ("b2", &["base", "b"]),
    ])
    .await?;
    let [(a, a_meta), (b, b_meta), (_, b2_meta)] = &images[..] else {
        return Err("three images".into());
    };
    assert_eq!(b_meta.manifest_digest, b2_meta.manifest_digest);
    store.remove_image(a, no_containers)?;
    assert!(is_complete(&store, b_meta)?);
    assert!(!store.has_blob(&a_meta.config_digest)?);
    assert!(!store.has_blob(&a_meta.layer_digests[1])?);
    assert!(!store.layer_dir(&a_meta.layer_digests[1])?.exists());

    // Another tag needs all of it.
    let before = stored(&store)?;
    store.remove_image(b, no_containers)?;
    assert_eq!(stored(&store)?, before);
    assert!(is_complete(&store, b2_meta)?);
    store.remove_image_by_digest(&b2_meta.manifest_digest, no_containers)?;
    assert_eq!(stored(&store)?, [""; 0]);
    Ok(())
}

#[tokio::test]
async fn removing_an_image_keeps_layers_in_use() -> Result<(), Box<dyn std::error::Error>> {
    let (_tmp, store, images) = store_with(&[("v1", &["base", "app"])]).await?;
    let (image, meta) = &images[0];
    let used = &meta.lower_dirs[0];
    store.remove_image(image, || Ok::<_, OciError>(vec![used.clone()]))?;
    let name = used
        .file_name()
        .ok_or("no name")?
        .to_string_lossy()
        .into_owned();
    assert_eq!(stored(&store)?, [name]);
    assert_eq!(fs::read_to_string(used.join("file"))?, "app");
    let _ = store.remove_image(image, no_containers);
    assert_eq!(stored(&store)?, [""; 0]);
    Ok(())
}

#[tokio::test]
async fn nothing_is_freed_if_needs_are_unknown() -> Result<(), Box<dyn std::error::Error>> {
    let (_tmp, store, images) =
        store_with(&[("a", &["a"]), ("b", &["b"]), ("c", &["c"]), ("d", &["d"])]).await?;
    let all = stored(&store)?;
    let damaged = plain_ref_path(&store, &images[0].0);
    let good = fs::read_to_string(&damaged)?;

    let bad_digest = good.replace(&images[0].1.config_digest, "sha256:../../refs");
    for (content, image) in [("{", &images[1].0), (bad_digest.as_str(), &images[2].0)] {
        fs::write(&damaged, content)?;
        store.remove_image(image, no_containers)?;
        assert!(store.get_image(image).is_err());
        assert_eq!(stored(&store)?, all);
    }
    fs::write(&damaged, &good)?;
    store.remove_image(&images[3].0, || Err("a container's layers are unknown"))?;
    assert_eq!(stored(&store)?, all);

    // Once everything can be read, the next removal frees what these left.
    assert!(store.remove_image(&images[3].0, no_containers).is_err());
    assert_eq!(stored(&store)?.len(), 3);
    assert!(is_complete(&store, &images[0].1)?);
    Ok(())
}

#[tokio::test]
async fn nothing_is_freed_during_a_pull() -> Result<(), Box<dyn std::error::Error>> {
    let (_tmp, store, images) = store_with(&[("v1", &["base", "app"])]).await?;
    let (image, meta) = &images[0];
    // Another process has a store of its own.
    let other = ImageStore::open(store.root())?;
    let pull = other.hold().await?;
    let also = other.hold().await?;
    store.remove_image(image, no_containers)?;
    assert!(is_complete(&store, meta)?);
    drop((pull, also));
    let _ = store.remove_image(image, no_containers);
    assert_eq!(stored(&store)?, [""; 0]);
    Ok(())
}

/// A blob of a layer with the files `a` and `b`, which are compressed separately.
fn two_member_layer(store: &ImageStore) -> Result<String, Box<dyn std::error::Error>> {
    let mut builder = tar::Builder::new(Vec::new());
    for name in ["a", "b"] {
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, name, name.as_bytes())?;
    }
    let tar = builder.into_inner()?;
    let mut blob = Vec::new();
    for part in [&tar[..1024], &tar[1024..]] {
        let mut encoder = GzEncoder::new(&mut blob, Compression::default());
        encoder.write_all(part)?;
        encoder.finish()?;
    }
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&blob)));
    store.write_verified_blob(&digest, blob.as_slice())?;
    Ok(digest)
}

#[test]
fn layers_can_consist_of_several_gzip_members() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let store = ImageStore::open(tmp.path())?;
    let digest = two_member_layer(&store)?;
    let dir = store.extract_layer(&digest, true)?;
    assert_eq!(fs::read_to_string(dir.join("a"))?, "a");
    assert_eq!(fs::read_to_string(dir.join("b"))?, "b");
    Ok(())
}

#[tokio::test]
async fn layers_of_earlier_versions_are_unpacked_again() -> Result<(), Box<dyn std::error::Error>> {
    let (_tmp, store, images) = store_with(&[("v1", &["base", "app"])]).await?;
    let (image, pulled) = &images[0];
    // Nothing to do for a layer that this version has unpacked.
    assert_eq!(&store.renew_layers(pulled.clone()), pulled);

    // The topmost layer was unpacked by an earlier version, in part. The blob of the one below is gone.
    let digest = two_member_layer(&store)?;
    let old = |digest: &str| -> Result<PathBuf, Box<dyn std::error::Error>> {
        let name = format!("{}-v4", ImageStore::parse_sha256_hex(digest)?);
        let dir = store.root().join("layers").join(name);
        fs::create_dir_all(&dir)?;
        Ok(dir)
    };
    let base = &pulled.layer_digests[0];
    fs::remove_file(store.blob_path(base)?)?;
    fs::remove_dir_all(store.layer_dir(base)?)?;
    let stored = StoredImageMetadata {
        layer_digests: vec![base.clone(), digest.clone()],
        lower_dirs: vec![old(&digest)?, old(base)?],
        ..pulled.clone()
    };
    store.save_image_metadata(image, &stored)?;

    let renewed = store.renew_layers(stored.clone());
    assert_eq!(renewed.lower_dirs, [store.layer_dir(&digest)?, old(base)?]);
    assert!(renewed.lower_dirs[0].join("b").exists());
    assert_eq!(store.get_image(image)?, renewed);
    store.remove_image(image, no_containers)?;
    assert!(!stored.lower_dirs[0].exists());

    // An image that was removed meanwhile does not come back.
    let digest = two_member_layer(&store)?;
    let gone = StoredImageMetadata {
        layer_digests: vec![digest.clone()],
        lower_dirs: vec![old(&digest)?],
        ..pulled.clone()
    };
    assert_ne!(store.renew_layers(gone.clone()), gone);
    assert!(store.get_image(image).is_err());
    Ok(())
}

#[tokio::test]
async fn removal_frees_leftovers_and_nothing_else() -> Result<(), Box<dyn std::error::Error>> {
    let (tmp, store, images) = store_with(&[("old", &["old"]), ("v1", &["base", "app"])]).await?;
    let (blobs, layers) = (
        store.root().join("blobs/sha256"),
        store.root().join("layers"),
    );
    // The old image was pulled by an earlier version, which named layers differently.
    let (old, old_meta) = &images[0];
    let v2 = layers.join(format!("{}-v2", "a".repeat(64)));
    fs::create_dir(&v2)?;
    store.save_image_metadata(
        old,
        &StoredImageMetadata {
            lower_dirs: vec![v2.clone()],
            ..old_meta.clone()
        },
    )?;

    let unfinished = ".tmp-67e55044-10b1-426f-9247-bb680e5fe0c8";
    fs::write(blobs.join(unfinished), "x")?;
    fs::write(blobs.join("b".repeat(64)), "x")?;
    fs::write(
        store.root().join("refs").join(format!("{unfinished}.json")),
        "{",
    )?;
    for name in [
        unfinished.to_string(),
        "b".repeat(64),
        format!("{}-v2", "b".repeat(64)),
    ] {
        fs::create_dir_all(layers.join(name).join("dir"))?;
    }
    // Not from the store.
    fs::write(blobs.join("notes"), "x")?;
    fs::create_dir(layers.join("lost+found"))?;
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside)?;
    fs::write(outside.join("file"), "x")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, layers.join("c".repeat(64)))?;

    store.remove_image(&images[1].0, no_containers)?;
    assert!(is_complete(&store, old_meta)?);
    assert!(v2.exists());
    assert!(outside.join("file").exists());
    let expected = if cfg!(unix) { 7 } else { 6 };
    assert_eq!(stored(&store)?.len(), expected, "{:?}", stored(&store)?);
    assert!(blobs.join("notes").exists() && layers.join("lost+found").exists());
    assert_eq!(store.list_images()?.len(), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pulls_survive_concurrent_removals() -> Result<(), Box<dyn std::error::Error>> {
    let (registry, handle) = MockRegistry::start(false).await?;
    let tmp = TempDir::new()?;
    let mut tasks = Vec::new();
    for tag in ["a", "b"] {
        let layers = ["base", tag].map(|text| vec![MockImageFile::text("file", text)]);
        registry
            .publish_image("acme/app", tag, ContainerConfig::default(), layers.into())
            .await?;
        let image = ImageRef::from_str(&format!("{}/acme/app:{tag}", registry.registry_host()))?;
        let store = ImageStore::open(tmp.path())?;
        tasks.push(tokio::spawn(async move {
            for _ in 0..40 {
                let meta = RegistryClient::new().pull_image(&image, &store).await?;
                assert!(is_complete(&store, &meta)?);
                store.remove_image(&image, no_containers)?;
            }
            Ok::<_, OciError>(())
        }));
    }
    for task in tasks {
        task.await??;
    }
    handle.abort();
    Ok(())
}

/// Where the first version kept a reference, and looks for it.
fn plain_ref_path(store: &ImageStore, image: &ImageRef) -> PathBuf {
    let is_kept = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    let name = image.to_string().replace(|c| !is_kept(c), "_");
    store.root().join("refs").join(format!("{name}.json"))
}

/// The name that no other reference has.
fn unique_ref_path(store: &ImageStore, image: &ImageRef) -> PathBuf {
    let name = format!("{}.json", image.sanitize_key());
    store.root().join("refs").join(name)
}

fn references(store: &ImageStore) -> Result<Vec<String>, OciError> {
    Ok(store
        .list_images()?
        .into_iter()
        .map(|meta| meta.reference)
        .collect())
}

#[tokio::test]
async fn similar_references_are_kept_apart() -> Result<(), Box<dyn std::error::Error>> {
    let (_tmp, store, images) = store_with(&[("a", &["a"]), ("b", &["b"])]).await?;
    let names = [
        "localhost:5000/x/y:v1".to_string(),
        "localhost:5000/x_y:v1".to_string(),
        "localhost:5000/x_y:V1".to_string(),
        "localhost:5000/x_y_v1:latest".to_string(),
    ];
    let mut saved = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let image = ImageRef::from_str(name)?;
        let meta = StoredImageMetadata {
            reference: image.to_string(),
            ..images[i % 2].1.clone()
        };
        store.save_image_metadata(&image, &meta)?;
        saved.push((image, meta));
    }
    for (image, _) in &images {
        store.remove_image(image, no_containers)?;
    }
    for (image, meta) in &saved {
        assert_eq!(&store.get_image(image)?, meta);
    }
    assert_eq!(store.list_images()?.len(), 4);

    store.remove_image(&saved[0].0, no_containers)?;
    assert!(matches!(
        store.get_image(&saved[0].0),
        Err(OciError::ImageNotFound(_))
    ));
    store.remove_image(&saved[2].0, no_containers)?;
    for (image, meta) in [&saved[1], &saved[3]] {
        assert_eq!(&store.get_image(image)?, meta);
        assert!(is_complete(&store, meta)?);
    }
    assert!(!store.has_blob(&saved[0].1.config_digest)?);
    Ok(())
}

#[tokio::test]
async fn references_have_the_name_that_the_first_version_knows(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_tmp, store, images) = store_with(&[("a", &["a"]), ("b", &["b"]), ("c", &["c"])]).await?;
    for (image, meta) in &images {
        let saved: StoredImageMetadata =
            serde_json::from_slice(&fs::read(plain_ref_path(&store, image))?)?;
        assert_eq!(&saved, meta);
        assert!(!unique_ref_path(&store, image).exists());
        assert_eq!(&store.get_image(image)?, meta);
    }
    let [(a, a_meta), (b, b_meta), (c, c_meta)] = &images[..] else {
        return Err("three images".into());
    };
    assert_eq!(store.list_images()?.len(), 3);
    store.remove_image(a, no_containers)?;
    assert!(!store.has_blob(&a_meta.config_digest)?);
    assert!(is_complete(&store, b_meta)? && is_complete(&store, c_meta)?);

    // The version in between used the other name only. Pulling again changes that back.
    fs::rename(plain_ref_path(&store, b), unique_ref_path(&store, b))?;
    assert_eq!(&store.get_image(b)?, b_meta);
    store.save_image_metadata(b, b_meta)?;
    assert!(plain_ref_path(&store, b).exists() && !unique_ref_path(&store, b).exists());
    assert_eq!(references(&store)?, [b.to_string(), c.to_string()]);
    store.remove_image(b, no_containers)?;
    assert!(matches!(
        store.get_image(b),
        Err(OciError::ImageNotFound(_))
    ));
    assert!(is_complete(&store, c_meta)?);
    store.remove_image_by_digest(&c_meta.manifest_digest, no_containers)?;
    assert_eq!(stored(&store)?, [""; 0]);
    assert_eq!(fs::read_dir(store.root().join("refs"))?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn long_references_can_be_saved() -> Result<(), Box<dyn std::error::Error>> {
    let (_tmp, store, images) = store_with(&[("a", &["a"])]).await?;
    let image = ImageRef::from_str(&format!("localhost:5000/{}name:v1", "long/".repeat(60)))?;
    assert!(matches!(
        store.get_image(&image),
        Err(OciError::ImageNotFound(_))
    ));
    let meta = StoredImageMetadata {
        reference: image.to_string(),
        ..images[0].1.clone()
    };
    store.save_image_metadata(&image, &meta)?;
    assert_eq!(store.get_image(&image)?, meta);
    store.remove_image(&image, no_containers)?;
    assert!(matches!(
        store.get_image(&image),
        Err(OciError::ImageNotFound(_))
    ));
    Ok(())
}

/// Different references can have the same plain name.
#[tokio::test]
async fn a_plain_file_belongs_to_the_reference_in_it() -> Result<(), Box<dyn std::error::Error>> {
    let (_tmp, store, images) = store_with(&[("a", &["a"]), ("b", &["b"])]).await?;
    let (owner, other) = (
        ImageRef::from_str("localhost:5000/x/y:v1")?,
        ImageRef::from_str("localhost:5000/x_y:v1")?,
    );
    let named = |image: &ImageRef, i: usize| StoredImageMetadata {
        reference: image.to_string(),
        ..images[i].1.clone()
    };
    let (owner_meta, other_meta) = (named(&owner, 0), named(&other, 1));
    assert_eq!(
        plain_ref_path(&store, &owner),
        plain_ref_path(&store, &other)
    );
    store.save_image_metadata(&owner, &owner_meta)?;

    assert!(matches!(
        store.get_image(&other),
        Err(OciError::ImageNotFound(_))
    ));
    let removed = store.remove_image(&other, no_containers);
    assert!(matches!(removed, Err(OciError::ImageNotFound(_))));
    store.save_image_metadata(&other, &other_meta)?;
    assert_eq!(store.get_image(&owner)?, owner_meta);
    assert_eq!(store.get_image(&other)?, other_meta);
    for (image, _) in &images {
        store.remove_image(image, no_containers)?;
    }
    store.remove_image(&other, no_containers)?;
    assert_eq!(references(&store)?, [owner.to_string()]);
    assert!(is_complete(&store, &owner_meta)?);
    Ok(())
}

/// Files are renamed while others look for them.
#[tokio::test]
async fn references_are_found_while_they_are_saved() -> Result<(), Box<dyn std::error::Error>> {
    let (_tmp, store, images) = store_with(&[("a", &["a"])]).await?;
    let (image, meta) = &images[0];
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let saving = scope.spawn(|| {
            let saved = (0..50).try_for_each(|_| store.save_image_metadata(image, meta));
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            saved
        });
        while !done.load(std::sync::atomic::Ordering::Relaxed) {
            assert_eq!(&store.get_image(image)?, meta);
            assert_eq!(store.list_images()?, std::slice::from_ref(meta));
        }
        saving.join().map_err(|_| "saving panicked")??;
        Ok(())
    })
}

/// As after a crash between writing a file and giving it the plain name.
#[tokio::test]
async fn an_outdated_plain_file_does_not_come_back() -> Result<(), Box<dyn std::error::Error>> {
    let (_tmp, store, images) = store_with(&[("a", &["a"]), ("b", &["b"])]).await?;
    let image = &images[0].0;
    let current = StoredImageMetadata {
        reference: image.to_string(),
        ..images[1].1.clone()
    };
    let old = serde_json::to_string(&images[0].1)?;
    store.remove_image(&images[1].0, no_containers)?;
    let by_name = || store.remove_image(image, no_containers);
    let by_digest = || store.remove_image_by_digest(&current.manifest_digest, no_containers);
    for remove in [&by_name as &dyn Fn() -> Result<(), OciError>, &by_digest] {
        store.save_image_metadata(image, &current)?;
        fs::rename(
            plain_ref_path(&store, image),
            unique_ref_path(&store, image),
        )?;
        fs::write(plain_ref_path(&store, image), &old)?;
        assert_eq!(store.get_image(image)?, current);
        assert_eq!(store.list_images()?, std::slice::from_ref(&current));
        remove()?;
        assert!(store.list_images()?.is_empty());
        assert!(matches!(
            store.get_image(image),
            Err(OciError::ImageNotFound(_))
        ));
    }

    // A damaged one is replaced, too, and does not keep the store from being cleaned for ever.
    fs::write(plain_ref_path(&store, image), "{")?;
    assert!(store.get_image(image).is_err());
    store.save_image_metadata(image, &current)?;
    assert_eq!(store.list_images()?, std::slice::from_ref(&current));
    Ok(())
}

/// What a power failure can leave of files that were not written back, or a failing disk.
#[tokio::test]
async fn pulling_replaces_damaged_blobs() -> Result<(), Box<dyn std::error::Error>> {
    let (registry, handle) = MockRegistry::start(false).await?;
    let layers = vec![vec![MockImageFile::text("file", "base")]];
    registry
        .publish_image("acme/app", "v1", ContainerConfig::default(), layers)
        .await?;
    let image = ImageRef::from_str(&format!("{}/acme/app:v1", registry.registry_host()))?;
    let tmp = TempDir::new()?;
    let store = ImageStore::open(tmp.path())?;
    let client = RegistryClient::new();
    let meta = client.pull_image(&image, &store).await?;

    for digest in [&meta.config_digest, &meta.layer_digests[0]] {
        let path = store.blob_path(digest)?;
        let good = fs::read(&path)?;
        let zeros = vec![0; good.len()];
        for damaged in [&good[..0], &good[..good.len() / 2], &zeros] {
            fs::write(&path, damaged)?;
            fs::remove_dir_all(&meta.lower_dirs[0])?;
            let again = client.pull_image(&image, &store).await;
            let again = again.map_err(|err| format!("{} bytes left: {err}", damaged.len()))?;
            assert_eq!(again.config, meta.config);
            assert_eq!(fs::read(&path)?, good);
            assert!(is_complete(&store, &meta)?);
        }
        // Without the registry, too, damage is noticed before a layer is made of it.
        fs::write(&path, &zeros)?;
    }
    fs::remove_dir_all(&meta.lower_dirs[0])?;
    let extracted = store.extract_layer(&meta.layer_digests[0], true);
    assert!(
        matches!(extracted, Err(OciError::DigestMismatch { .. })),
        "{extracted:?}"
    );
    assert!(!meta.lower_dirs[0].exists());
    handle.abort();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn removal_deletes_read_only_directories() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    let (tmp, store, images) = store_with(&[("v1", &["app"])]).await?;
    if fs::metadata(tmp.path())?.uid() == 0 {
        eprintln!("SKIPPED removal_deletes_read_only_directories: running as root");
        return Ok(());
    }
    let chmod = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside)?;
    fs::write(outside.join("file"), "x")?;
    chmod(&outside, 0o555)?;

    // Left by a pull as root of a user namespace, where modes do not matter.
    let layer = &images[0].1.lower_dirs[0];
    fs::create_dir_all(layer.join("usr/lib/hidden"))?;
    fs::write(layer.join("usr/lib/file"), "x")?;
    symlink(&outside, layer.join("usr/lib/link"))?;
    symlink(outside.join("file"), layer.join("usr/lib/file-link"))?;
    for (dir, mode) in [
        ("usr/lib/hidden", 0),
        ("usr/lib", 0o555),
        ("usr", 0o555),
        ("", 0o555),
    ] {
        chmod(&layer.join(dir), mode)?;
    }
    let removed = store.remove_image(&images[0].0, no_containers);
    let left = stored(&store)?;
    let mode = fs::metadata(&outside)?.mode() & 0o777;
    // Otherwise the test's own directory could not be deleted.
    chmod(&outside, 0o755)?;
    assert_eq!(mode, 0o555);
    assert!(outside.join("file").exists());
    removed?;
    assert_eq!(left, [""; 0]);
    Ok(())
}
