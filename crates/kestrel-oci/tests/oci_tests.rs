#![allow(clippy::unwrap_used, clippy::expect_used)]

use kestrel_oci::store::unpack_tar_safely;
use kestrel_oci::{
    resolve_command, BearerChallenge, ContainerConfig, ImageRef, ImageStore, MockImageFile,
    MockRegistry, OciError, Reference, RegistryClient,
};
use std::fs;
use std::str::FromStr;
use tar::{Builder, Header};
use tempfile::TempDir;

#[test]
fn parses_and_canonicalizes_image_refs() -> Result<(), OciError> {
    let alpine = ImageRef::from_str("alpine")?;
    assert_eq!(alpine.registry, "registry-1.docker.io");
    assert_eq!(alpine.repository, "library/alpine");
    assert_eq!(alpine.reference, Reference::Tag("latest".to_string()));
    assert_eq!(alpine.to_string(), "registry-1.docker.io/library/alpine:latest");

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
    assert_eq!(resolve_command(&cfg, None, None), vec!["/bin/app", "--serve"]);
    assert_eq!(
        resolve_command(&cfg, None, Some(&["--port=8080".to_string()])),
        vec!["/bin/app", "--port=8080"]
    );
    assert_eq!(
        resolve_command(&cfg, Some(&["/bin/sh".to_string()]), Some(&["-c".to_string()])),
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

#[tokio::test]
async fn pulls_image_from_mock_registry_with_bearer_auth() -> Result<(), Box<dyn std::error::Error>> {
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

    store.remove_image(&img_ref)?;
    assert!(store.get_image(&img_ref).is_err());

    handle.abort();
    Ok(())
}
