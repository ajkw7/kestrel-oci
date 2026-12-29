#![no_main]

//! Unpacks layers built from arbitrary entries, and checks that nothing outside the layer's
//! directory was created, changed or linked to.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use arbitrary::Arbitrary;
use kestrel_oci::store::unpack_tar_safely;
use libfuzzer_sys::fuzz_target;
use tar::{Builder, EntryType, Header};

/// Few names, so that entries often refer to each other.
#[derive(Arbitrary, Debug, Clone, Copy)]
enum Part {
    A,
    B,
    Up,
    Here,
    Empty,
    Outside,
    Secret,
    WhiteoutA,
    WhiteoutUp,
    Opaque,
}

impl Part {
    fn name(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
            Self::Up => "..",
            Self::Here => ".",
            Self::Empty => "",
            Self::Outside => "outside",
            Self::Secret => "secret",
            Self::WhiteoutA => ".wh.a",
            Self::WhiteoutUp => ".wh...",
            Self::Opaque => ".wh..wh..opq",
        }
    }
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum Root {
    Relative,
    /// `/`, which must mean the root of the layer.
    Slash,
    /// The absolute path of the directory around the layer.
    Host,
}

/// Names that are likely to matter together. `HOST` is the directory around the layer.
const NAMES: [&str; 20] = [
    "a",
    "b",
    "a/b",
    "b/a",
    "a/secret",
    "b/secret",
    "a/outside/secret",
    "/a",
    "./a/",
    ".",
    "a/../b",
    "..",
    "../outside",
    "../outside/secret",
    "HOST/outside",
    "HOST/outside/secret",
    "a/.wh.secret",
    "a/.wh..wh..opq",
    ".wh.a",
    ".wh...",
];

#[derive(Arbitrary, Debug)]
enum Name {
    Known(u8),
    Built { root: Root, parts: Vec<Part> },
}

impl Name {
    fn text(&self, host: &Path) -> String {
        let host = host.display().to_string();
        match self {
            Self::Known(i) => NAMES[usize::from(*i) % NAMES.len()].replace("HOST", &host),
            Self::Built { root, parts } => {
                let parts: Vec<&str> = parts.iter().take(6).map(|p| p.name()).collect();
                let parts = parts.join("/");
                match root {
                    Root::Relative => parts,
                    Root::Slash => format!("/{parts}"),
                    Root::Host => format!("{host}/{parts}"),
                }
            }
        }
    }
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum Kind {
    File,
    Dir,
    Symlink,
    Hardlink,
    Fifo,
    Other(u8),
}

#[derive(Arbitrary, Debug)]
struct Item {
    kind: Kind,
    path: Name,
    link: Name,
    mode: u16,
    data: Vec<u8>,
    pax: Option<Pax>,
}

/// Extended headers in front of an entry: its path, its link and anything else.
#[derive(Arbitrary, Debug)]
struct Pax {
    path: Option<Name>,
    link: Option<Name>,
    raw: Vec<u8>,
}

fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let rest = format!(" {key}={value}\n");
    let mut len = rest.len() + 1;
    while len != rest.len() + len.to_string().len() {
        len = rest.len() + len.to_string().len();
    }
    format!("{len}{rest}").into_bytes()
}

fn append(
    tar: &mut Builder<Vec<u8>>,
    kind: EntryType,
    path: &str,
    link: &str,
    mode: u16,
    data: &[u8],
) {
    let mut header = Header::new_gnu();
    header.set_entry_type(kind);
    header.set_size(data.len() as u64);
    header.set_mode(u32::from(mode));
    header.set_uid(0);
    header.set_gid(0);
    // Written straight into the header, as `set_path` refuses the paths that matter here.
    let old = header.as_old_mut();
    for (field, text) in [(&mut old.name, path), (&mut old.linkname, link)] {
        for (to, from) in field.iter_mut().zip(text.bytes()) {
            *to = from;
        }
    }
    header.set_cksum();
    let _ = tar.append(&header, data);
}

/// What the layer starts with. Attacks usually need a link first, and one that is there from the
/// beginning leaves only the second step to be found.
#[derive(Arbitrary, Debug)]
enum Start {
    Empty,
    LinkToOutside,
    LinkToAbsoluteOutside,
    LinkToSecret,
    LinkToLink,
}

impl Start {
    fn links(&self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Empty => &[],
            Self::LinkToOutside => &[("a", "../outside")],
            Self::LinkToAbsoluteOutside => &[("a", "HOST/outside")],
            Self::LinkToSecret => &[("a", "../outside/secret")],
            Self::LinkToLink => &[("b", "../outside"), ("a", "b")],
        }
    }
}

fn build(start: &Start, items: &[Item], host: &Path) -> Option<Vec<u8>> {
    let mut tar = Builder::new(Vec::new());
    for (path, link) in start.links() {
        let link = link.replace("HOST", &host.display().to_string());
        append(&mut tar, EntryType::Symlink, path, &link, 0o777, &[]);
    }
    for item in items.iter().take(12) {
        if let Some(pax) = &item.pax {
            let mut records = Vec::new();
            for (key, name) in [("path", &pax.path), ("linkpath", &pax.link)] {
                if let Some(name) = name {
                    records.extend(pax_record(key, &name.text(host)));
                }
            }
            records.extend(pax.raw.iter().take(512));
            append(&mut tar, EntryType::XHeader, "pax", "", 0o644, &records);
        }
        let kind = match item.kind {
            Kind::File => EntryType::Regular,
            Kind::Dir => EntryType::Directory,
            Kind::Symlink => EntryType::Symlink,
            Kind::Hardlink => EntryType::Link,
            Kind::Fifo => EntryType::Fifo,
            Kind::Other(byte) => EntryType::new(byte),
        };
        let data = &item.data[..item.data.len().min(1024)];
        append(
            &mut tar,
            kind,
            &item.path.text(host),
            &item.link.text(host),
            item.mode,
            data,
        );
    }
    tar.into_inner().ok()
}

/// Lets the temporary directory be deleted, whatever modes the layer has set.
fn make_deletable(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            make_deletable(&entry.path());
        }
    }
}

fuzz_target!(|input: (Start, Vec<Item>)| {
    let (start, items) = input;
    let tmp = tempfile::tempdir().expect("temporary directory");
    let host = tmp.path();
    let outside = host.join("outside");
    let secret = outside.join("secret");
    let layer = host.join("layer");
    fs::create_dir(&outside).expect("outside");
    fs::write(&secret, "host").expect("secret");
    fs::create_dir(&layer).expect("layer");
    let state = || {
        let of = |path: &Path| {
            let meta = fs::symlink_metadata(path).expect("still there");
            (
                meta.mode(),
                meta.uid(),
                meta.nlink(),
                meta.mtime(),
                meta.mtime_nsec(),
            )
        };
        (of(&outside), of(&secret))
    };
    let before = state();

    if let Some(tar) = build(&start, &items, host) {
        let _ = unpack_tar_safely(tar.as_slice(), &layer);
    }

    assert_eq!(state(), before, "something outside the layer was changed");
    assert_eq!(fs::read(&secret).expect("secret"), b"host");
    let names = |dir: &Path| {
        let mut names: Vec<_> = fs::read_dir(dir)
            .expect("directory")
            .map(|e| e.expect("entry").file_name())
            .collect();
        names.sort();
        names
    };
    assert_eq!(names(host), ["layer", "outside"]);
    assert_eq!(names(&outside), ["secret"]);
    make_deletable(&layer);
});
