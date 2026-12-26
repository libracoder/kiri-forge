use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
#[cfg(target_os = "linux")]
use std::io::Write as _;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use flate2::{Compression, read::MultiGzDecoder, write::GzEncoder};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use crate::context::{Control, FilterOpt, Root, WalkError, walk_root};
use crate::ports::{Digest, Error};

pub(crate) const MAX_ARCHIVE_BYTES: u64 = 10 * 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct MountArchive {
    pub id: String,
    #[serde(with = "digest_serde")]
    pub digest: Digest,
    pub size: u64,
}

mod digest_serde {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        digest: &Digest,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(digest.as_str())
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Digest, D::Error> {
        Digest::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

pub(crate) fn validate_archive(archive: &MountArchive) -> Result<(), Error> {
    if archive.id.is_empty() || archive.id.len() > 8192 || archive.size > MAX_ARCHIVE_BYTES {
        return Err(Error::Refused(
            "invalid GitHub mount cache descriptor".into(),
        ));
    }
    Ok(())
}

pub(crate) fn cache_path(root: &Path, id: &str, engine: bool) -> PathBuf {
    let digest = Digest::of(id.as_bytes());
    let hex = digest.hex();
    root.join(if engine { &hex[..24] } else { hex })
}

pub(crate) fn exists(root: &Path, id: &str, engine: bool) -> Result<bool, Error> {
    match fs::symlink_metadata(cache_path(root, id, engine)) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(Error::Refused("cache mount root is not a directory".into())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn lock(
    root: &Path,
    id: &str,
    exclusive: bool,
    timeout: Duration,
) -> Result<File, Error> {
    crate::standalone::create_private_dir(root)?;
    let locks = root.join(".locks");
    crate::standalone::create_private_dir(&locks)?;
    let path = locks.join(format!("{}.snapshot", Digest::of(id.as_bytes()).hex()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::Refused("invalid cache mount lock".into()));
    }
    let op = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    let deadline = Instant::now() + timeout;
    loop {
        // The descriptor is a regular lock file owned by this process.
        if unsafe { libc::flock(file.as_raw_fd(), op | libc::LOCK_NB) } == 0 {
            return Ok(file);
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if e.kind() != io::ErrorKind::WouldBlock {
            return Err(e.into());
        }
        if Instant::now() >= deadline {
            return Err(Error::Refused("cache mount snapshot lock timed out".into()));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub(crate) fn snapshot(
    root: &Path,
    work: &Path,
    id: &str,
    engine: bool,
) -> Result<Option<(MountArchive, crate::private::Spool)>, Error> {
    let _lock = lock(root, id, true, Duration::from_secs(600))?;
    if !exists(root, id, engine)? {
        return Ok(None);
    }
    let source = cache_path(root, id, engine);
    let (spool, mut file) = crate::private::file(work, "gha-snapshot")?;
    archive_operation("snapshot", &source, spool.path())?;
    file.seek(SeekFrom::Start(0))?;
    let size = file.metadata()?.len();
    if size > MAX_ARCHIVE_BYTES {
        return Err(Error::Refused(
            "cache mount archive exceeds size limit".into(),
        ));
    }
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    let archive = MountArchive {
        id: id.into(),
        digest: Digest::from_hash(&hasher.finalize()),
        size,
    };
    validate_archive(&archive)?;
    Ok(Some((archive, spool)))
}

pub(crate) fn restore(
    root: &Path,
    archive: &MountArchive,
    source: &Path,
    engine: bool,
) -> Result<(), Error> {
    validate_archive(archive)?;
    let file = File::open(source)?;
    if file.metadata()?.len() != archive.size {
        return Err(Error::Mismatch("cache mount archive size mismatch".into()));
    }
    let _lock = lock(root, &archive.id, true, Duration::from_secs(600))?;
    if exists(root, &archive.id, engine)? {
        return Ok(());
    }
    let stage = crate::private::dir(root, "gha-restore")?;
    struct Guard(PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = Guard(stage.clone());
    archive_operation("restore", &stage, source)?;
    let target = cache_path(root, &archive.id, engine);
    if exists(root, &archive.id, engine)? {
        return Ok(());
    }
    fs::rename(&stage, target)?;
    crate::standalone::write_atomic(
        &root.join(".locks").join(format!(
            "{}.seeded",
            Digest::of(archive.id.as_bytes()).hex()
        )),
        b"1",
    )?;
    Ok(())
}

fn archive_operation(operation: &str, directory: &Path, archive: &Path) -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    {
        use std::process::{Command, Stdio};
        let mut child = Command::new(crate::sandbox::cache_archive_binary()?)
            .arg(crate::sandbox::SANDBOX_ARG)
            .env("KIRI_SANDBOX_RESULT_FD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let payload = serde_json::json!({"cache_archive": {"operation": operation, "directory": directory, "archive": archive}});
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(payload.to_string().as_bytes())?;
        }
        let output = child.wait_with_output()?;
        let reply: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| Error::Refused("cache mount archive helper failed".into()))?;
        if !output.status.success() || reply["ok"].as_bool() != Some(true) {
            return Err(Error::Refused(
                reply["error"]
                    .as_str()
                    .unwrap_or("cache mount archive helper failed")
                    .into(),
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    perform(operation, directory, archive)
}

pub(crate) fn perform(operation: &str, directory: &Path, archive: &Path) -> Result<(), Error> {
    match operation {
        "snapshot" => write_archive(directory, archive),
        "restore" => {
            let result = read_archive(directory, archive);
            #[cfg(target_os = "linux")]
            if result.is_err() {
                crate::sandbox::force_remove_all(directory);
            }
            result
        }
        _ => Err(Error::Refused(
            "invalid cache mount archive operation".into(),
        )),
    }
}

fn tar_header(
    root: &Root,
    path: &[u8],
    kind: tar::EntryType,
    size: u64,
) -> Result<tar::Header, Error> {
    let stat = root.lstat(path)?;
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_mode((u64::from(stat.st_mode) & 0o7777) as u32);
    header.set_uid(stat.st_uid as u64);
    header.set_gid(stat.st_gid as u64);
    header.set_mtime(stat.st_mtime.max(0) as u64);
    header.set_size(size);
    Ok(header)
}

fn write_archive(directory: &Path, archive: &Path) -> Result<(), Error> {
    let root = Root::open(directory, None, &[]).map_err(|e| Error::Refused(e.to_string()))?;
    let file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(archive)?;
    let mut builder = tar::Builder::new(GzEncoder::new(file, Compression::default()));
    builder.follow_symlinks(false);
    let mut header = tar_header(&root, b"", tar::EntryType::Directory, 0)?;
    builder.append_data(&mut header, ".", io::empty())?;
    let mut total = 0u64;
    let mut entries = 0usize;
    let mut error = None;
    let result = walk_root(&root, &FilterOpt::default(), |entry| {
        let operation = (|| -> Result<(), Error> {
            entries += 1;
            if entries > MAX_ENTRIES {
                return Err(Error::Refused("cache mount has too many entries".into()));
            }
            let path = entry.rel_path();
            match entry.kind {
                crate::context::Kind::Dir => {
                    let mut header = tar_header(&root, &entry.path, tar::EntryType::Directory, 0)?;
                    builder.append_data(&mut header, path, io::empty())?;
                }
                crate::context::Kind::Symlink => {
                    let link = root.readlink(&entry.path)?;
                    safe_link(path, Path::new(std::ffi::OsStr::from_bytes(&link)))?;
                    validate_link_chain(&root, path)?;
                    let mut header = tar_header(&root, &entry.path, tar::EntryType::Symlink, 0)?;
                    builder.append_link(
                        &mut header,
                        path,
                        Path::new(std::ffi::OsStr::from_bytes(&link)),
                    )?;
                }
                crate::context::Kind::File if entry.raw_mode & 0o170000 == 0o100000 => {
                    let mut file = root.open_file(path)?;
                    let meta = file.metadata()?;
                    if !meta.is_file() || meta.dev() != entry.dev || meta.ino() != entry.ino {
                        return Err(Error::Refused(
                            "cache mount file changed while archiving".into(),
                        ));
                    }
                    total = total
                        .checked_add(meta.len())
                        .filter(|n| *n <= MAX_ARCHIVE_BYTES)
                        .ok_or_else(|| Error::Refused("cache mount exceeds size limit".into()))?;
                    let mut header =
                        tar_header(&root, &entry.path, tar::EntryType::Regular, meta.len())?;
                    builder.append_data(&mut header, path, &mut file)?;
                }
                _ => {
                    return Err(Error::Refused(
                        "cache mount contains a device, socket, or FIFO".into(),
                    ));
                }
            }
            Ok(())
        })();
        if let Err(e) = operation {
            error = Some(e);
            return Err(WalkError::Callback("cache mount archive failed".into()));
        }
        Ok(Control::Continue)
    });
    if let Some(e) = error {
        return Err(e);
    }
    result.map_err(|e| Error::Refused(e.to_string()))?;
    builder.into_inner()?.finish()?;
    Ok(())
}

fn safe_path(path: &Path) -> Result<PathBuf, Error> {
    if path.is_absolute() || path.as_os_str().as_bytes().len() > crate::context::MAX_PATH {
        return Err(Error::Refused("invalid cache mount archive path".into()));
    }
    let mut clean = PathBuf::new();
    for part in path.components() {
        match part {
            Component::Normal(name) => clean.push(name),
            Component::CurDir => {}
            _ => {
                return Err(Error::Refused(
                    "cache mount archive path leaves its root".into(),
                ));
            }
        }
    }
    Ok(clean)
}

fn safe_link(path: &Path, target: &Path) -> Result<(), Error> {
    if target.is_absolute() {
        return Err(Error::Refused("cache mount symlink leaves its root".into()));
    }
    let mut depth = path.parent().map_or(0, |p| p.components().count());
    for component in target.components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => depth -= 1,
            _ => return Err(Error::Refused("cache mount symlink leaves its root".into())),
        }
    }
    Ok(())
}

fn validate_link_chain(root: &Root, path: &Path) -> Result<(), Error> {
    let mut pending: std::collections::VecDeque<_> = path
        .components()
        .map(|c| c.as_os_str().to_os_string())
        .collect();
    let mut current = PathBuf::new();
    let mut followed = 0;
    while let Some(part) = pending.pop_front() {
        if part == "." {
            continue;
        }
        if part == ".." {
            if !current.pop() {
                return Err(Error::Refused(
                    "cache mount link chain leaves its root".into(),
                ));
            }
            continue;
        }
        current.push(part);
        let stat = match root.lstat(current.as_os_str().as_bytes()) {
            Ok(stat) => stat,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if stat.st_mode & libc::S_IFMT != libc::S_IFLNK {
            continue;
        }
        followed += 1;
        if followed > 40 {
            return Err(Error::Refused(
                "cache mount link chain is cyclic or too deep".into(),
            ));
        }
        let target = root.readlink(current.as_os_str().as_bytes())?;
        let target = Path::new(std::ffi::OsStr::from_bytes(&target));
        if target.is_absolute() {
            return Err(Error::Refused(
                "cache mount link chain leaves its root".into(),
            ));
        }
        current.pop();
        pending = target
            .components()
            .map(|c| c.as_os_str().to_os_string())
            .chain(pending)
            .collect();
    }
    Ok(())
}

fn metadata(path: &Path, header: &tar::Header, symlink: bool) -> Result<(), Error> {
    let uid = u32::try_from(header.uid()?)
        .map_err(|_| Error::Refused("invalid cache mount owner".into()))?;
    let gid = u32::try_from(header.gid()?)
        .map_err(|_| Error::Refused("invalid cache mount group".into()))?;
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::Refused("invalid cache mount path".into()))?;
    // Mapped namespace root preserves container IDs; unprivileged hosts retain their own owner.
    if unsafe { libc::geteuid() } == 0 && unsafe { libc::lchown(cpath.as_ptr(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if !symlink {
        fs::set_permissions(path, fs::Permissions::from_mode(header.mode()? & 0o7777))?;
    }
    let seconds = i64::try_from(header.mtime()?)
        .map_err(|_| Error::Refused("invalid cache mount timestamp".into()))?;
    let time = libc::timespec {
        tv_sec: seconds,
        tv_nsec: 0,
    };
    if unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            cpath.as_ptr(),
            [time, time].as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn read_archive(directory: &Path, archive: &Path) -> Result<(), Error> {
    let mut reader =
        tar::Archive::new(MultiGzDecoder::new(File::open(archive)?).take(MAX_ARCHIVE_BYTES + 1));
    let mut seen = BTreeSet::new();
    let mut files = BTreeSet::new();
    let mut directories = Vec::new();
    let mut links = Vec::new();
    let mut total = 0u64;
    for (index, entry) in reader.entries()?.enumerate() {
        if index >= MAX_ENTRIES {
            return Err(Error::Refused(
                "cache mount archive has too many entries".into(),
            ));
        }
        let mut entry = entry?;
        let path = safe_path(&entry.path()?)?;
        if !seen.insert(path.clone()) {
            return Err(Error::Refused("duplicate cache mount archive path".into()));
        }
        let header = entry.header().clone();
        let kind = header.entry_type();
        let size = header.size()?;
        total = total
            .checked_add(size)
            .filter(|n| *n <= MAX_ARCHIVE_BYTES)
            .ok_or_else(|| Error::Refused("cache mount archive exceeds size limit".into()))?;
        let dest = directory.join(&path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        if kind.is_dir() {
            if !path.as_os_str().is_empty() {
                fs::create_dir_all(&dest)?;
            }
            directories.push((dest, header));
        } else if path.as_os_str().is_empty() {
            return Err(Error::Refused(
                "cache mount archive root is not a directory".into(),
            ));
        } else if kind.is_file() {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&dest)?;
            if io::copy(&mut entry, &mut file)? != size {
                return Err(Error::Mismatch("truncated cache mount archive file".into()));
            }
            metadata(&dest, &header, false)?;
            files.insert(path);
        } else if kind.is_hard_link() {
            let link = entry
                .link_name()?
                .ok_or_else(|| Error::Refused("cache mount hardlink has no target".into()))?;
            let link = safe_path(&link)?;
            if !files.contains(&link) {
                return Err(Error::Refused(
                    "cache mount hardlink target is not a staged regular file".into(),
                ));
            }
            fs::hard_link(directory.join(link), &dest)?;
            files.insert(path);
        } else if kind.is_symlink() {
            let link = entry
                .link_name()?
                .ok_or_else(|| Error::Refused("cache mount symlink has no target".into()))?
                .into_owned();
            safe_link(&path, &link)?;
            links.push((path, link, header));
        } else {
            return Err(Error::Refused(
                "cache mount archive contains a special file".into(),
            ));
        }
    }
    let mut decoded = reader.into_inner();
    let mut trailing = [0u8; 8192];
    loop {
        let n = decoded.read(&mut trailing)?;
        if n == 0 {
            break;
        }
        if trailing[..n].iter().any(|b| *b != 0) {
            return Err(Error::Refused(
                "cache mount archive has trailing data".into(),
            ));
        }
    }
    if decoded.limit() == 0 {
        return Err(Error::Refused(
            "cache mount archive exceeds size limit".into(),
        ));
    }
    for (path, link, _) in &links {
        std::os::unix::fs::symlink(link, directory.join(path))?;
    }
    let root = Root::open(directory, None, &[]).map_err(|e| Error::Refused(e.to_string()))?;
    for (path, _, header) in links {
        validate_link_chain(&root, &path)?;
        metadata(&directory.join(path), &header, true)?;
    }
    directories.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
    for (path, header) in directories {
        metadata(&path, &header, false)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("gha-mount-unit-{}", crate::private::random_hex(8)));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn archive_round_trip_preserves_files_modes_links_and_whiteout_names() {
        let temp = Temp::new();
        let source = temp.0.join("source");
        let dest = temp.0.join("dest");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&dest).unwrap();
        fs::create_dir(source.join("dir")).unwrap();
        fs::write(source.join("dir/file"), b"payload").unwrap();
        fs::write(source.join(".wh.literal"), b"ordinary-file").unwrap();
        fs::set_permissions(source.join("dir/file"), fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink("file", source.join("dir/link")).unwrap();
        let archive = temp.0.join("archive");
        File::create(&archive).unwrap();
        write_archive(&source, &archive).unwrap();
        read_archive(&dest, &archive).unwrap();
        assert_eq!(fs::read(dest.join("dir/file")).unwrap(), b"payload");
        assert_eq!(
            fs::read(dest.join(".wh.literal")).unwrap(),
            b"ordinary-file"
        );
        assert_eq!(
            fs::metadata(dest.join("dir/file")).unwrap().mode() & 0o777,
            0o640
        );
        assert_eq!(
            fs::read_link(dest.join("dir/link")).unwrap(),
            Path::new("file")
        );
        let second = temp.0.join("second");
        File::create(&second).unwrap();
        write_archive(&source, &second).unwrap();
        assert_eq!(fs::read(&archive).unwrap(), fs::read(&second).unwrap());
    }

    #[test]
    fn archives_refuse_escaping_links_special_files_and_duplicates() {
        let temp = Temp::new();
        for (index, kind, name, link) in [
            (0, tar::EntryType::Symlink, "link", "/etc/passwd"),
            (1, tar::EntryType::Symlink, "link", "../outside"),
            (2, tar::EntryType::Link, "link", "missing"),
            (3, tar::EntryType::Fifo, "fifo", ""),
        ] {
            let archive = temp.0.join(format!("archive-{index}"));
            let mut builder = tar::Builder::new(GzEncoder::new(
                File::create(&archive).unwrap(),
                Compression::default(),
            ));
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_mode(0o600);
            header.set_size(0);
            if link.is_empty() {
                builder.append_data(&mut header, name, io::empty()).unwrap();
            } else {
                builder.append_link(&mut header, name, link).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
            let dest = temp.0.join(format!("dest-{index}"));
            fs::create_dir(&dest).unwrap();
            assert!(read_archive(&dest, &archive).is_err());
        }
        let source = temp.0.join("unsafe-source");
        fs::create_dir(&source).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", source.join("escape")).unwrap();
        let archive = temp.0.join("unsafe-archive");
        File::create(&archive).unwrap();
        assert!(write_archive(&source, &archive).is_err());
    }

    #[test]
    fn composed_symlinks_cannot_escape_and_cycles_are_refused() {
        let temp = Temp::new();
        let source = temp.0.join("source");
        fs::create_dir(&source).unwrap();
        fs::create_dir(source.join("nested")).unwrap();
        fs::create_dir(source.join("c")).unwrap();
        std::os::unix::fs::symlink("../c", source.join("nested/route")).unwrap();
        std::os::unix::fs::symlink("route/../../outside", source.join("nested/escape")).unwrap();
        std::os::unix::fs::symlink("route/../nested", source.join("nested/safe")).unwrap();
        std::os::unix::fs::symlink("cycle-b", source.join("cycle-a")).unwrap();
        std::os::unix::fs::symlink("cycle-a", source.join("cycle-b")).unwrap();
        let root = Root::open(&source, None, &[]).unwrap();
        assert!(validate_link_chain(&root, Path::new("nested/safe")).is_ok());
        assert!(validate_link_chain(&root, Path::new("nested/escape")).is_err());
        assert!(validate_link_chain(&root, Path::new("cycle-a")).is_err());
        let archive = temp.0.join("archive");
        File::create(&archive).unwrap();
        assert!(write_archive(&source, &archive).is_err());
        let mut builder = tar::Builder::new(GzEncoder::new(
            File::create(&archive).unwrap(),
            Compression::default(),
        ));
        for (name, target) in [
            ("nested/route", "../c"),
            ("nested/escape", "route/../../outside"),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_mode(0o777);
            header.set_size(0);
            builder.append_link(&mut header, name, target).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
        let dest = temp.0.join("dest");
        fs::create_dir(&dest).unwrap();
        assert!(read_archive(&dest, &archive).is_err());
    }

    #[test]
    fn snapshot_lock_waits_for_live_mounts_and_backend_names_are_stable() {
        let temp = Temp::new();
        let guard = lock(&temp.0, "cache", false, Duration::from_millis(100)).unwrap();
        assert!(lock(&temp.0, "cache", true, Duration::from_millis(20)).is_err());
        drop(guard);
        assert!(lock(&temp.0, "cache", true, Duration::from_millis(100)).is_ok());
        assert_eq!(
            cache_path(&temp.0, "cache", false)
                .file_name()
                .unwrap()
                .len(),
            64
        );
        assert_eq!(
            cache_path(&temp.0, "cache", true)
                .file_name()
                .unwrap()
                .len(),
            24
        );
    }

    #[test]
    fn paths_and_links_are_confined() {
        for path in ["/etc/passwd", "../x", "a/../../x"] {
            assert!(safe_path(Path::new(path)).is_err());
        }
        assert!(safe_link(Path::new("a/link"), Path::new("../file")).is_ok());
        assert!(safe_link(Path::new("link"), Path::new("../file")).is_err());
        assert!(safe_link(Path::new("a/link"), Path::new("/etc/passwd")).is_err());
    }
}
