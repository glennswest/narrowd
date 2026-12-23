use std::collections::HashMap;
use std::path::{Path, PathBuf};

use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode, Version,
};
use russh_sftp::server::StatusReply;
use tokio::fs::{self, File as TokioFile, ReadDir};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom};

const MAX_SFTP_READ_LEN: u32 = 1 << 20;

enum HandleState {
    File {
        file: TokioFile,
    },
    Dir {
        path: PathBuf,
        entries: Box<ReadDir>,
    },
}

pub struct LocalSftp {
    root_dir: PathBuf,
    handles: HashMap<String, HandleState>,
    next_handle_id: u64,
}

impl LocalSftp {
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            handles: HashMap::new(),
            next_handle_id: 0,
        }
    }

    fn make_handle(&mut self) -> String {
        self.next_handle_id += 1;
        format!("h{}", self.next_handle_id)
    }

    fn resolve_path(&self, path: &str) -> PathBuf {
        // The kernel resolves `..` after any symlink before it, so the path is
        // passed on as it was given. An absolute path replaces the base.
        self.root_dir.join(path)
    }

    fn ok_status(id: u32) -> Status {
        Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        }
    }
}

impl russh_sftp::server::Handler for LocalSftp {
    type Error = StatusReply;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported.into()
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let path = self.resolve_path(&filename);
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut std_options: std::fs::OpenOptions = pflags.into();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut std_options, creation_mode(&attrs, 0o666));
        #[cfg(not(unix))]
        let _ = attrs;
        let std_file = std_options.open(&path).map_err(io_error_to_status)?;
        let file = TokioFile::from_std(std_file);

        let handle = self.make_handle();
        self.handles
            .insert(handle.clone(), HandleState::File { file });

        Ok(Handle { id, handle })
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        self.handles
            .remove(&handle)
            .ok_or_else(|| StatusCode::NoSuchFile.with_message("unknown SFTP handle"))?;
        Ok(Self::ok_status(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let HandleState::File { file } = self
            .handles
            .get_mut(&handle)
            .ok_or_else(|| StatusCode::NoSuchFile.with_message("unknown SFTP handle"))?
        else {
            return Err(StatusCode::Failure.with_message("handle is not a file"));
        };

        file.seek(SeekFrom::Start(offset))
            .await
            .map_err(io_error_to_status)?;
        let effective_len = len.min(MAX_SFTP_READ_LEN);
        let mut buffer = vec![0_u8; effective_len as usize];
        let read = file.read(&mut buffer).await.map_err(io_error_to_status)?;
        if read == 0 {
            return Err(StatusCode::Eof.into());
        }
        buffer.truncate(read);

        Ok(Data { id, data: buffer })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let HandleState::File { file } = self
            .handles
            .get_mut(&handle)
            .ok_or_else(|| StatusCode::NoSuchFile.with_message("unknown SFTP handle"))?
        else {
            return Err(StatusCode::Failure.with_message("handle is not a file"));
        };

        file.seek(SeekFrom::Start(offset))
            .await
            .map_err(io_error_to_status)?;
        file.write_all(&data).await.map_err(io_error_to_status)?;
        file.flush().await.map_err(io_error_to_status)?;

        Ok(Self::ok_status(id))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let path = self.resolve_path(&path);
        let metadata = fs::symlink_metadata(path)
            .await
            .map_err(io_error_to_status)?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&metadata),
        })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let attrs = match self
            .handles
            .get_mut(&handle)
            .ok_or_else(|| StatusCode::NoSuchFile.with_message("unknown SFTP handle"))?
        {
            HandleState::File { file } => {
                let metadata = file.metadata().await.map_err(io_error_to_status)?;
                FileAttributes::from(&metadata)
            }
            HandleState::Dir { path, .. } => {
                let metadata = fs::metadata(path).await.map_err(io_error_to_status)?;
                FileAttributes::from(&metadata)
            }
        };

        Ok(Attrs { id, attrs })
    }

    #[cfg(unix)]
    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        set_path_attributes(&self.resolve_path(&path), &attrs).map_err(io_error_to_status)?;
        Ok(Self::ok_status(id))
    }

    #[cfg(unix)]
    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        match self
            .handles
            .get(&handle)
            .ok_or_else(|| StatusCode::NoSuchFile.with_message("unknown SFTP handle"))?
        {
            HandleState::File { file } => {
                let file = file.try_clone().await.map_err(io_error_to_status)?;
                set_file_attributes(&file.into_std().await, &attrs)
            }
            HandleState::Dir { path, .. } => set_path_attributes(path, &attrs),
        }
        .map_err(io_error_to_status)?;
        Ok(Self::ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let path = self.resolve_path(&path);
        let entries = Box::new(fs::read_dir(&path).await.map_err(io_error_to_status)?);
        let handle = self.make_handle();
        self.handles
            .insert(handle.clone(), HandleState::Dir { path, entries });
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        let HandleState::Dir { entries, .. } = self
            .handles
            .get_mut(&handle)
            .ok_or_else(|| StatusCode::NoSuchFile.with_message("unknown SFTP handle"))?
        else {
            return Err(StatusCode::Failure.with_message("handle is not a directory"));
        };

        match entries.next_entry().await.map_err(io_error_to_status)? {
            Some(entry) => {
                let metadata = entry.metadata().await.map_err(io_error_to_status)?;
                let filename = entry.file_name().to_string_lossy().into_owned();
                Ok(Name {
                    id,
                    files: vec![File::new(filename, FileAttributes::from(&metadata))],
                })
            }
            None => Err(StatusCode::Eof.into()),
        }
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        let path = self.resolve_path(&filename);
        fs::remove_file(path).await.map_err(io_error_to_status)?;
        Ok(Self::ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let path = self.resolve_path(&path);
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, creation_mode(&attrs, 0o777));
        #[cfg(not(unix))]
        let _ = attrs;
        builder.create(path).map_err(io_error_to_status)?;
        Ok(Self::ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let path = self.resolve_path(&path);
        fs::remove_dir(path).await.map_err(io_error_to_status)?;
        Ok(Self::ok_status(id))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let path = self.resolve_path(&path);
        let display = match fs::canonicalize(&path).await {
            Ok(canonical) => canonical,
            // As OpenSSH does, allow the last component to be missing.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                    return Err(io_error_to_status(error));
                };
                fs::canonicalize(parent)
                    .await
                    .map_err(io_error_to_status)?
                    .join(name)
            }
            Err(error) => return Err(io_error_to_status(error)),
        };

        Ok(Name {
            id,
            files: vec![File::dummy(display.to_string_lossy().into_owned())],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let path = self.resolve_path(&path);
        let metadata = fs::metadata(path).await.map_err(io_error_to_status)?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&metadata),
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        let oldpath = self.resolve_path(&oldpath);
        let newpath = self.resolve_path(&newpath);
        rename_new(&oldpath, &newpath).map_err(io_error_to_status)?;
        Ok(Self::ok_status(id))
    }

    async fn readlink(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let path = self.resolve_path(&path);
        let target = fs::read_link(path).await.map_err(io_error_to_status)?;
        Ok(Name {
            id,
            files: vec![File::dummy(target.to_string_lossy().into_owned())],
        })
    }

    async fn symlink(
        &mut self,
        _id: u32,
        targetpath: String,
        linkpath: String,
    ) -> Result<Status, Self::Error> {
        // OpenSSH sends the target first, the reverse of the draft, and keeps it
        // so for compatibility (its PROTOCOL file, section 4.1). Its sftp is
        // the client in use. The target is stored as given: a relative one is
        // relative to the link.
        let linkpath = self.resolve_path(&linkpath);

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(targetpath, linkpath).map_err(io_error_to_status)?;
            Ok(Self::ok_status(_id))
        }

        #[cfg(not(unix))]
        {
            let _ = (linkpath, targetpath);
            Err(StatusCode::OpUnsupported.into())
        }
    }
}

#[cfg(unix)]
fn creation_mode(attrs: &FileAttributes, default: u32) -> u32 {
    attrs.permissions.map_or(default, |mode| mode & 0o7777)
}

/// The attributes in the order in which OpenSSH's sftp-server sets them.
#[cfg(unix)]
fn set_file_attributes(file: &std::fs::File, attrs: &FileAttributes) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, UNIX_EPOCH};

    if let Some(size) = attrs.size {
        file.set_len(size)?;
    }
    if let Some(mode) = attrs.permissions {
        file.set_permissions(std::fs::Permissions::from_mode(mode & 0o7777))?;
    }
    if let (Some(atime), Some(mtime)) = (attrs.atime, attrs.mtime) {
        let time = |seconds: u32| UNIX_EPOCH + Duration::from_secs(seconds.into());
        file.set_times(
            std::fs::FileTimes::new()
                .set_accessed(time(atime))
                .set_modified(time(mtime)),
        )?;
    }
    if attrs.uid.is_some() || attrs.gid.is_some() {
        std::os::unix::fs::fchown(file, attrs.uid, attrs.gid)?;
    }
    Ok(())
}

/// As `set_file_attributes`, without the need to open what the path names.
#[cfg(unix)]
fn set_path_attributes(path: &Path, attrs: &FileAttributes) -> std::io::Result<()> {
    use nix::fcntl::AT_FDCWD;
    use nix::sys::stat::{UtimensatFlags, utimensat};
    use nix::sys::time::TimeSpec;
    use std::os::unix::fs::PermissionsExt;

    if let Some(size) = attrs.size {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .set_len(size)?;
    }
    if let Some(mode) = attrs.permissions {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o7777))?;
    }
    if let (Some(atime), Some(mtime)) = (attrs.atime, attrs.mtime) {
        utimensat(
            AT_FDCWD,
            path,
            &TimeSpec::new(atime.into(), 0),
            &TimeSpec::new(mtime.into(), 0),
            UtimensatFlags::FollowSymlink,
        )?;
    }
    if attrs.uid.is_some() || attrs.gid.is_some() {
        std::os::unix::fs::chown(path, attrs.uid, attrs.gid)?;
    }
    Ok(())
}

/// SSH_FXP_RENAME fails when the new name exists (draft-ietf-secsh-filexfer-02
/// section 6.5).
fn rename_new(old: &Path, new: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        use rustix::io::Errno;

        match renameat_with(CWD, old, CWD, new, RenameFlags::NOREPLACE) {
            // The filesystem or kernel lacks RENAME_NOREPLACE.
            Err(Errno::INVAL | Errno::NOSYS) => {}
            result => return result.map_err(Into::into),
        }
    }
    if std::fs::symlink_metadata(old)?.is_dir() {
        if std::fs::symlink_metadata(new).is_ok() {
            return Err(std::io::ErrorKind::AlreadyExists.into());
        }
        return std::fs::rename(old, new);
    }
    // link(2) never replaces a name, so this stays atomic for files.
    std::fs::hard_link(old, new)?;
    std::fs::remove_file(old)
}

fn io_error_to_status(error: std::io::Error) -> StatusReply {
    match error.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile.with_message(error.to_string()),
        std::io::ErrorKind::PermissionDenied => {
            StatusCode::PermissionDenied.with_message(error.to_string())
        }
        std::io::ErrorKind::AlreadyExists => StatusCode::Failure.with_message(error.to_string()),
        std::io::ErrorKind::UnexpectedEof => StatusCode::Eof.with_message(error.to_string()),
        _ => StatusCode::Failure.with_message(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use russh_sftp::server::Handler;
    use tempfile::TempDir;

    #[tokio::test]
    async fn read_caps_large_client_lengths() {
        let tempdir = TempDir::new().unwrap();
        let file_path = tempdir.path().join("large.bin");
        let content_len = MAX_SFTP_READ_LEN as usize + 4096;
        let content = vec![b'x'; content_len];
        std::fs::write(&file_path, &content).unwrap();

        let mut sftp = LocalSftp::new(tempdir.path().to_path_buf());
        let handle = sftp
            .open(
                1,
                "large.bin".to_string(),
                OpenFlags::READ,
                FileAttributes::default(),
            )
            .await
            .unwrap()
            .handle;

        let data = sftp.read(2, handle, 0, u32::MAX).await.unwrap();

        assert_eq!(data.data.len(), MAX_SFTP_READ_LEN as usize);
        assert!(data.data.iter().all(|byte| *byte == b'x'));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn attributes_are_set_by_path_and_by_handle() {
        use std::os::unix::fs::MetadataExt;

        let tempdir = TempDir::new().unwrap();
        let mut sftp = LocalSftp::new(tempdir.path().to_path_buf());
        let attrs = |mode, size, time| FileAttributes {
            permissions: Some(mode),
            size: Some(size),
            atime: Some(time),
            mtime: Some(time + 1),
            ..FileAttributes::empty()
        };
        let path = tempdir.path().join("file");
        std::fs::write(&path, "content").unwrap();
        let state = || {
            let found = std::fs::metadata(&path).unwrap();
            (
                found.mode() & 0o7777,
                found.size(),
                found.atime(),
                found.mtime(),
            )
        };
        sftp.setstat(1, "file".to_string(), attrs(0o000, 4, 1_000))
            .await
            .unwrap();
        assert_eq!(state(), (0o000, 4, 1_000, 1_001));
        let mode_only = FileAttributes {
            permissions: Some(0o100_640),
            ..FileAttributes::empty()
        };
        // Its owner cannot open the file now.
        sftp.setstat(2, "file".to_string(), mode_only)
            .await
            .unwrap();
        assert_eq!(state(), (0o640, 4, 1_000, 1_001));

        let handle = sftp
            .open(
                3,
                "file".to_string(),
                OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        sftp.fsetstat(4, handle, attrs(0o600, 2, 2_000))
            .await
            .unwrap();
        assert_eq!(state(), (0o600, 2, 2_000, 2_001));
        assert!(
            sftp.fsetstat(5, "h99".to_string(), attrs(0o600, 0, 0))
                .await
                .is_err()
        );
        assert!(
            sftp.setstat(6, "absent".to_string(), attrs(0o600, 0, 0))
                .await
                .is_err()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn creation_modes_are_applied() {
        use std::os::unix::fs::PermissionsExt;

        let tempdir = TempDir::new().unwrap();
        let mut sftp = LocalSftp::new(tempdir.path().to_path_buf());
        let attrs = |mode| FileAttributes {
            permissions: Some(mode),
            ..FileAttributes::empty()
        };
        sftp.open(
            1,
            "secret".to_string(),
            OpenFlags::WRITE | OpenFlags::CREATE,
            attrs(0o600),
        )
        .await
        .unwrap();
        sftp.mkdir(2, "private".to_string(), attrs(0o700))
            .await
            .unwrap();
        for (name, expected) in [("secret", 0o600), ("private", 0o700)] {
            let metadata = std::fs::metadata(tempdir.path().join(name)).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o7777, expected, "{name}");
        }
    }

    #[tokio::test]
    async fn rename_never_replaces() {
        let tempdir = TempDir::new().unwrap();
        let mut sftp = LocalSftp::new(tempdir.path().to_path_buf());
        std::fs::write(tempdir.path().join("a"), "a").unwrap();
        std::fs::write(tempdir.path().join("b"), "b").unwrap();
        assert!(
            sftp.rename(1, "a".to_string(), "b".to_string())
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(tempdir.path().join("b")).unwrap(), b"b");
        sftp.rename(2, "a".to_string(), "c".to_string())
            .await
            .unwrap();
        assert_eq!(std::fs::read(tempdir.path().join("c")).unwrap(), b"a");
        assert!(!tempdir.path().join("a").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn links_and_parent_components_keep_their_meaning() {
        let tempdir = TempDir::new().unwrap();
        let root = tempdir.path();
        let mut sftp = LocalSftp::new(root.to_path_buf());
        std::fs::create_dir_all(root.join("real/inner")).unwrap();
        std::fs::write(root.join("real/file"), "real").unwrap();
        std::fs::write(root.join("file"), "top").unwrap();

        // The argument order of OpenSSH: target, then link.
        sftp.symlink(1, "../file".to_string(), "real/link".to_string())
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_link(root.join("real/link")).unwrap(),
            Path::new("../file")
        );

        // `alias/..` is real/, not the directory that holds alias.
        std::os::unix::fs::symlink("real/inner", root.join("alias")).unwrap();
        let attrs = sftp.stat(2, "alias/../file".to_string()).await.unwrap();
        assert_eq!(attrs.attrs.size, Some(4));
        let name = sftp.realpath(3, "alias/../new".to_string()).await.unwrap();
        let expected = std::fs::canonicalize(root).unwrap().join("real/new");
        assert_eq!(name.files[0].filename, expected.to_string_lossy());
    }
}
