//! Files written the way the crate means them: a part that is never opened through a link planted at
//! its name, made for its owner alone, and a rename that is synced before and after.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Opens the part of a download for appending, made new (for its owner alone on Unix) when it is not
/// there. A link, or anything but a regular file, at its name is refused: a planted link would send
/// the bytes elsewhere. A file made here is made with `create_new`, which never follows a link.
pub(crate) fn open_part(path: &Path, mode: u32) -> io::Result<File> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => OpenOptions::new().append(true).open(path),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a part is a regular file: a link or a folder is not opened",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => create_new(path, mode),
        Err(e) => Err(e),
    }
}

/// A file made new at `path`, `mode` before the umask on Unix; never through a link.
pub(crate) fn create_new(path: &Path, mode: u32) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path)
}

/// Syncs what the part holds, renames it to `dest`, then syncs the folder of `dest` so that the rename
/// outlives a crash (best effort for the folder: some systems cannot open one).
pub(crate) fn commit(part: &Path, dest: &Path) -> io::Result<()> {
    OpenOptions::new().write(true).open(part)?.sync_all()?;
    std::fs::rename(part, dest)?;
    sync_folder(dest);
    Ok(())
}

/// Syncs the folder that holds `path`, ignoring what a system refuses.
pub(crate) fn sync_folder(path: &Path) {
    if let Some(folder) = path.parent() {
        let folder = if folder.as_os_str().is_empty() {
            Path::new(".")
        } else {
            folder
        };
        if let Ok(dir) = File::open(folder) {
            let _ = dir.sync_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn folder(name: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("lantern-fsafe-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn a_part_that_is_a_link_is_refused_and_its_target_is_left_alone() {
        let dir = folder("link");
        let victim = dir.join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let part = dir.join("a.part");
        std::os::unix::fs::symlink(&victim, &part).unwrap();
        assert!(open_part(&part, 0o600).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_part_is_the_owners_alone_and_keeps_its_bytes_when_resumed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = folder("mode");
        let part = dir.join("a.part");
        open_part(&part, 0o600).unwrap().write_all(b"01").unwrap();
        open_part(&part, 0o600).unwrap().write_all(b"23").unwrap();
        assert_eq!(std::fs::read(&part).unwrap(), b"0123");
        assert_eq!(
            std::fs::metadata(&part).unwrap().permissions().mode() & 0o077,
            0
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn commit_renames_the_part() {
        let dir = folder("commit");
        let (part, dest) = (dir.join("a.part"), dir.join("a"));
        open_part(&part, 0o600).unwrap().write_all(b"data").unwrap();
        commit(&part, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"data");
        assert!(!part.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn create_new_refuses_a_name_that_is_taken() {
        let dir = folder("new");
        let path = dir.join("f");
        create_new(&path, 0o644).unwrap();
        assert!(create_new(&path, 0o644).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
