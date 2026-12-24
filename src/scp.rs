//! The remote end of the old copy protocol, `scp -t` and `scp -f`.
//!
//! `scp -O`, and clients older than OpenSSH 9, have the user's shell start `scp`
//! on the server. This is that program for a system without another one. It copies
//! nothing by itself between two places.

use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, FileTimes, OpenOptions};
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use nix::fcntl::OFlag;
use nix::sys::stat::Mode;

/// A name has at most 255 bytes, and an error message is not much longer.
const MAX_LINE: u64 = 8192;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Options {
    receive: bool,
    send: bool,
    recursive: bool,
    preserve: bool,
    directory: bool,
}

/// Whether this program was started under the name `scp`.
pub fn is_requested(program: Option<&OsStr>) -> bool {
    program.is_some_and(|program| Path::new(program).file_name() == Some(OsStr::new("scp")))
}

/// Run as `scp`, and give the exit status.
pub fn main(arguments: impl Iterator<Item = OsString>) -> i32 {
    let (options, paths) = match parse(arguments) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("scp: {err:#}");
            return 1;
        }
    };
    let umask = nix::sys::stat::umask(Mode::empty());
    nix::sys::stat::umask(umask);
    let mut copy = Copy {
        input: io::stdin().lock(),
        output: io::BufWriter::with_capacity(64 * 1024, io::stdout().lock()),
        options,
        umask: umask.bits() as u32,
        failed: false,
    };
    let result = if options.receive {
        copy.receive_all(&paths[0])
    } else {
        copy.send_all(&paths)
    };
    if let Err(err) = result {
        // The other side may have ended first.
        let _ = copy.report(2, &format!("{err:#}"));
        return 1;
    }
    i32::from(copy.failed)
}

fn parse(arguments: impl Iterator<Item = OsString>) -> Result<(Options, Vec<PathBuf>)> {
    let mut options = Options::default();
    let mut paths = Vec::new();
    let mut only_paths = false;
    for argument in arguments {
        let bytes = argument.as_bytes();
        if only_paths || !paths.is_empty() || bytes.len() < 2 || bytes[0] != b'-' {
            paths.push(PathBuf::from(argument));
            continue;
        }
        if bytes == b"--" {
            only_paths = true;
            continue;
        }
        for flag in &bytes[1..] {
            match flag {
                b't' => options.receive = true,
                b'f' => options.send = true,
                b'r' => options.recursive = true,
                b'p' => options.preserve = true,
                b'd' => options.directory = true,
                b'v' | b'q' => {}
                _ => bail!("unknown option in {}", argument.display()),
            }
        }
    }
    if options.receive == options.send {
        bail!("this is only the server's side of scp; it needs -t or -f");
    }
    if paths.is_empty() || (options.receive && paths.len() != 1) {
        bail!("wrong number of paths");
    }
    Ok((options, paths))
}

struct Copy<R, W: Write> {
    input: R,
    output: W,
    options: Options,
    umask: u32,
    failed: bool,
}

/// What a `C` or `D` line says.
struct Entry {
    mode: u32,
    size: u64,
    name: OsString,
}

fn parse_entry(line: &[u8]) -> Result<Entry> {
    let mut parts = line.splitn(3, |byte| *byte == b' ');
    let mut part = || parts.next().context("incomplete line");
    let mode = std::str::from_utf8(part()?)?;
    if mode.len() != 4 {
        bail!("invalid mode");
    }
    let mode = u32::from_str_radix(mode, 8).context("invalid mode")?;
    let size = std::str::from_utf8(part()?)?;
    let size = size.parse().context("invalid size")?;
    let name = part()?;
    // The client decides what it sends, but not a place outside the target.
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0)
    {
        bail!("unexpected file name {:?}", String::from_utf8_lossy(name));
    }
    Ok(Entry {
        mode,
        size,
        name: OsString::from_vec(name.to_vec()),
    })
}

fn parse_times(line: &[u8]) -> Result<FileTimes> {
    let numbers = std::str::from_utf8(line)?
        .split(' ')
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .context("invalid times")?;
    let [modified, modified_micros, accessed, accessed_micros] = numbers[..] else {
        bail!("invalid times");
    };
    let time = |seconds, micros: u64| {
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(seconds))
            .and_then(|time| time.checked_add(Duration::from_micros(micros.min(999_999))))
            .context("invalid times")
    };
    Ok(FileTimes::new()
        .set_modified(time(modified, modified_micros)?)
        .set_accessed(time(accessed, accessed_micros)?))
}

impl<R: BufRead, W: Write> Copy<R, W> {
    fn accept(&mut self) -> Result<()> {
        self.output.write_all(&[0])?;
        Ok(self.output.flush()?)
    }

    /// Tell the other side, which shows it to the user. 1 is an error with one
    /// file, 2 ends the copy.
    fn report(&mut self, kind: u8, message: &str) -> Result<()> {
        self.failed = true;
        let message = message.replace(['\n', '\r'], " ");
        self.output.write_all(&[kind])?;
        writeln!(self.output, "scp: {message}")?;
        Ok(self.output.flush()?)
    }

    fn report_path(&mut self, path: &Path, err: &anyhow::Error) -> Result<()> {
        self.report(1, &format!("{}: {err:#}", path.display()))
    }

    fn line(&mut self) -> Result<Vec<u8>> {
        let mut line = Vec::new();
        self.input
            .by_ref()
            .take(MAX_LINE)
            .read_until(b'\n', &mut line)?;
        if line.pop() != Some(b'\n') {
            bail!("the connection ended, or a line is too long");
        }
        Ok(line)
    }

    fn byte(&mut self) -> Result<Option<u8>> {
        let mut byte = [0];
        match self.input.read_exact(&mut byte) {
            Ok(()) => Ok(Some(byte[0])),
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// Whether the other side accepted the last step.
    fn accepted(&mut self) -> Result<bool> {
        match self.byte()? {
            Some(0) => Ok(true),
            Some(1) => {
                self.line()?;
                self.failed = true;
                Ok(false)
            }
            Some(2) => bail!("the other side ended the copy"),
            Some(_) => bail!("protocol error"),
            None => bail!("lost connection"),
        }
    }

    fn receive_all(&mut self, target: &Path) -> Result<()> {
        if self.options.directory && !target.is_dir() {
            bail!("{}: Not a directory", target.display());
        }
        self.receive(target, 0)
    }

    /// Everything up to the end of this directory, or of the input.
    fn receive(&mut self, target: &Path, depth: usize) -> Result<()> {
        let into_directory = target.is_dir();
        let mut times = None;
        self.accept()?;
        loop {
            let Some(kind) = self.byte()? else {
                if depth > 0 {
                    bail!("lost connection");
                }
                return Ok(());
            };
            let line = self.line()?;
            match kind {
                1 => self.failed = true,
                2 => bail!("the other side ended the copy"),
                b'E' if depth > 0 => return self.accept(),
                b'T' => {
                    times = Some(parse_times(&line)?);
                    self.accept()?;
                }
                b'C' | b'D' => {
                    let entry = parse_entry(&line)?;
                    let path = if into_directory {
                        target.join(&entry.name)
                    } else {
                        target.to_path_buf()
                    };
                    let times = times.take();
                    if kind == b'C' {
                        self.receive_file(&path, &entry, times)?;
                    } else {
                        self.receive_directory(&path, &entry, times, depth)?;
                    }
                }
                _ => bail!("protocol error"),
            }
        }
    }

    /// The mode a new file or directory gets.
    fn final_mode(&self, mode: u32) -> u32 {
        if self.options.preserve {
            mode & 0o7777
        } else {
            mode & 0o777 & !self.umask
        }
    }

    fn receive_directory(
        &mut self,
        path: &Path,
        entry: &Entry,
        times: Option<FileTimes>,
        depth: usize,
    ) -> Result<()> {
        if !self.options.recursive {
            bail!("a directory without -r");
        }
        if depth > 1000 {
            bail!("directories are too deep");
        }
        // The user has to be able to fill it.
        let made = DirBuilder::new()
            .mode(entry.mode & 0o777 | 0o700)
            .create(path);
        let created = made.is_ok();
        match made {
            Err(err) if !(err.kind() == ErrorKind::AlreadyExists && path.is_dir()) => {
                // The other side goes on with what comes after this directory.
                return self.report_path(path, &err.into());
            }
            _ => {}
        }
        self.receive(path, depth + 1)?;
        let finished = (|| {
            if let Some(times) = times {
                File::open(path)?.set_times(times)?;
            }
            if created || self.options.preserve {
                fs::set_permissions(
                    path,
                    fs::Permissions::from_mode(self.final_mode(entry.mode)),
                )?;
            }
            io::Result::Ok(())
        })();
        match finished {
            Ok(()) => Ok(()),
            // `receive` has answered for the directory. Only the exit status is left.
            Err(err) => {
                eprintln!("scp: {}: {err}", path.display());
                self.failed = true;
                Ok(())
            }
        }
    }

    fn receive_file(&mut self, path: &Path, entry: &Entry, times: Option<FileTimes>) -> Result<()> {
        let existed = path.exists();
        let opened = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(entry.mode & 0o777 | 0o200)
            .open(path);
        let mut file = match opened {
            Ok(file) => file,
            Err(err) => return self.report_path(path, &err.into()),
        };
        self.accept()?;

        // All of the data has to be read, whether it can be stored or not.
        let mut problem = None;
        let mut left = entry.size;
        while left > 0 {
            let data = self.input.fill_buf()?;
            if data.is_empty() {
                bail!("lost connection");
            }
            let count = data.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            if problem.is_none() {
                problem = file.write_all(&data[..count]).err();
            }
            self.input.consume(count);
            left -= count as u64;
        }
        let finished = (|| {
            if let Some(err) = problem {
                return Err(err);
            }
            if file.metadata()?.is_file() {
                file.set_len(entry.size)?;
                if !existed || self.options.preserve {
                    let mode = self.final_mode(entry.mode);
                    file.set_permissions(fs::Permissions::from_mode(mode))?;
                }
                if let Some(times) = times {
                    file.set_times(times)?;
                }
            }
            Ok(())
        })();
        // The sender says whether it could read all of the file.
        self.accepted()?;
        match finished {
            Ok(()) => self.accept(),
            Err(err) => self.report_path(path, &err.into()),
        }
    }

    fn send_all(&mut self, paths: &[PathBuf]) -> Result<()> {
        self.accepted()?;
        for path in paths {
            self.send(path, 0)?;
        }
        Ok(())
    }

    fn send(&mut self, path: &Path, depth: usize) -> Result<()> {
        let found = (|| -> Result<_> {
            let name = match path.file_name() {
                Some(name) => name.to_owned(),
                // Such as `..`, or `/`.
                None => fs::canonicalize(path)?
                    .file_name()
                    .unwrap_or(OsStr::new("root"))
                    .to_owned(),
            };
            if name.as_bytes().contains(&b'\n') {
                return Err(anyhow!("a name with a line break cannot be sent"));
            }
            // Opening a pipe would wait for a writer.
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(OFlag::O_NONBLOCK.bits())
                .open(path)?;
            let about = file.metadata()?;
            if about.is_dir() && !self.options.recursive {
                return Err(anyhow!("not a regular file"));
            }
            if about.is_dir() && depth > 1000 {
                return Err(anyhow!("directories are too deep"));
            }
            if !about.is_dir() && !about.is_file() {
                return Err(anyhow!("not a regular file"));
            }
            Ok((name, file, about))
        })();
        let (name, file, about) = match found {
            Ok(found) => found,
            Err(err) => return self.report_path(path, &err),
        };
        if self.options.preserve {
            writeln!(
                self.output,
                "T{} 0 {} 0",
                about.mtime().max(0),
                about.atime().max(0)
            )?;
            self.output.flush()?;
            if !self.accepted()? {
                return Ok(());
            }
        }
        let (kind, size) = if about.is_dir() {
            ('D', 0)
        } else {
            ('C', about.len())
        };
        write!(self.output, "{kind}{:04o} {size} ", about.mode() & 0o7777)?;
        self.output.write_all(name.as_bytes())?;
        self.output.write_all(b"\n")?;
        self.output.flush()?;
        if !self.accepted()? {
            return Ok(());
        }
        if about.is_dir() {
            self.send_directory(path, depth)
        } else {
            self.send_file(path, file, size)
        }
    }

    fn send_directory(&mut self, path: &Path, depth: usize) -> Result<()> {
        match fs::read_dir(path) {
            Ok(entries) => {
                for entry in entries {
                    match entry {
                        Ok(entry) => self.send(&entry.path(), depth + 1)?,
                        Err(err) => {
                            self.report_path(path, &err.into())?;
                            break;
                        }
                    }
                }
            }
            Err(err) => self.report_path(path, &err.into())?,
        }
        self.output.write_all(b"E\n")?;
        self.output.flush()?;
        self.accepted()?;
        Ok(())
    }

    fn send_file(&mut self, path: &Path, mut file: File, size: u64) -> Result<()> {
        // The size is promised, so a file that became shorter is filled up.
        let mut problem = None;
        let mut left = size;
        let mut buffer = vec![0; 64 * 1024];
        while left > 0 {
            let want = buffer
                .len()
                .min(usize::try_from(left).unwrap_or(usize::MAX));
            let count = if problem.is_some() {
                want
            } else {
                match file.read(&mut buffer[..want]) {
                    Ok(0) => {
                        problem = Some(anyhow!("the file became shorter"));
                        buffer.fill(0);
                        want
                    }
                    Ok(count) => count,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => {
                        problem = Some(err.into());
                        buffer.fill(0);
                        want
                    }
                }
            };
            self.output.write_all(&buffer[..count])?;
            left -= count as u64;
        }
        match problem {
            None => self.accept()?,
            Some(err) => self.report_path(path, &err)?,
        }
        self.accepted()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn options(flags: &str) -> Options {
        let arguments = [flags, "path"].map(OsString::from);
        parse(arguments.into_iter()).unwrap().0
    }

    /// What was answered, and whether the copy failed.
    fn receive(flags: &str, target: &Path, input: &[u8]) -> (Vec<u8>, Result<bool>) {
        let mut output = Vec::new();
        let mut copy = Copy {
            input,
            output: &mut output,
            options: options(flags),
            umask: 0o022,
            failed: false,
        };
        let result = copy.receive_all(target).map(|()| copy.failed);
        (output, result)
    }

    fn send(flags: &str, paths: &[PathBuf], answers: &[u8]) -> (Vec<u8>, Result<bool>) {
        let mut output = Vec::new();
        let mut copy = Copy {
            input: answers,
            output: &mut output,
            options: options(flags),
            umask: 0o022,
            failed: false,
        };
        let result = copy.send_all(paths).map(|()| copy.failed);
        (output, result)
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o7777
    }

    #[test]
    fn options_are_the_ones_that_clients_send() {
        let parsed = |text: &str| parse(text.split(' ').map(OsString::from));
        let (found, paths) = parsed("-v -r -p -d -t -- -odd").unwrap();
        assert!(found.receive && found.recursive && found.preserve && found.directory);
        assert_eq!(paths, [PathBuf::from("-odd")]);
        assert_eq!(parsed("-rf a b").unwrap().1.len(), 2);
        for bad in ["a b", "-t", "-t a b", "-tf a", "-x -t a", "-f"] {
            assert!(parsed(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn receives_files_and_directories() {
        let root = TempDir::new().unwrap();
        let input = b"T1000000000 0 1000000001 0\nD0750 0 dir\nC0664 5 one\nhello\0\
            C0400 0 empty\n\0E\n";
        let (answers, result) = receive("-rt", root.path(), input);
        assert!(!result.unwrap());
        assert_eq!(answers, [0; 8]);
        let dir = root.path().join("dir");
        assert_eq!(fs::read(dir.join("one")).unwrap(), b"hello");
        assert_eq!(mode(&dir.join("one")), 0o644);
        assert_eq!(mode(&dir.join("empty")), 0o400);
        assert_eq!(mode(&dir), 0o750);
        assert_eq!(fs::metadata(&dir).unwrap().mtime(), 1_000_000_000);

        // An existing file gets shorter and keeps its mode, unless -p is given.
        let one = dir.join("one");
        let (_, result) = receive("-t", &one, b"C0600 2 other\nhi\0");
        assert!(!result.unwrap());
        assert_eq!(fs::read(&one).unwrap(), b"hi");
        assert_eq!(mode(&one), 0o644);
        receive("-pt", &one, b"T5 0 6 0\nC0666 2 other\nhi\0")
            .1
            .unwrap();
        assert_eq!(
            (mode(&one), fs::metadata(&one).unwrap().mtime()),
            (0o666, 5)
        );
    }

    #[test]
    fn nothing_is_written_outside_the_target() {
        let root = TempDir::new().unwrap();
        let target = root.path().join("target");
        fs::create_dir(&target).unwrap();
        for name in ["../out", "..", ".", "", "/tmp/out", "a/b", "a\0b"] {
            for kind in ["C0644 2", "D0755 0"] {
                let input = format!("{kind} {name}\nhi\0");
                let (_, result) = receive("-rt", &target, input.as_bytes());
                assert!(result.is_err(), "{kind} {name:?}");
            }
        }
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[test]
    fn broken_input_ends_the_copy() {
        let root = TempDir::new().unwrap();
        for input in [
            "C0644 5 short\nhi",
            "C0644 -1 name\n",
            "C644 1 name\n",
            "Cxxxx 1 name\n",
            "C0644 1\n",
            "D0755 0 dir\n",
            "D0755 0 dir\nC0644 0 a\n\0",
            "T1 2 3\n",
            "E\n",
            "Z\n",
            "C0644 1 no line end",
        ] {
            let flags = if input.contains("dir\nC") {
                "-rt"
            } else {
                "-t"
            };
            assert!(
                receive(flags, root.path(), input.as_bytes()).1.is_err(),
                "{input:?}"
            );
        }
        let long = [b"C0644 1 ".as_slice(), &[b'a'; 10_000], b"\n"].concat();
        assert!(receive("-t", root.path(), &long).1.is_err());
        let missing = root.path().join("missing");
        assert!(receive("-dt", &missing, b"").1.is_err());
    }

    #[test]
    fn a_file_that_cannot_be_written_does_not_stop_the_others() {
        let root = TempDir::new().unwrap();
        fs::create_dir(root.path().join("taken")).unwrap();
        // The client sends no data after a refusal.
        let input = b"C0644 2 taken\nC0644 2 good\nhi\0";
        let (answers, result) = receive("-t", root.path(), input);
        assert!(result.unwrap());
        assert!(answers.starts_with(b"\0\x01scp: "), "{answers:?}");
        assert!(answers.ends_with(b"\n\0\0"), "{answers:?}");
        assert_eq!(fs::read(root.path().join("good")).unwrap(), b"hi");
    }

    #[test]
    fn sends_files_and_directories() {
        let root = TempDir::new().unwrap();
        let dir = root.path().join("dir");
        fs::create_dir(&dir).unwrap();
        let file = dir.join("file");
        fs::write(&file, "hello").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let (sent, result) = send("-f", std::slice::from_ref(&file), &[0; 3]);
        assert!(!result.unwrap());
        assert_eq!(sent, b"C0640 5 file\nhello\0");
        let (sent, result) = send("-rf", std::slice::from_ref(&dir), &[0; 5]);
        assert!(!result.unwrap());
        assert_eq!(sent, b"D0755 0 dir\nC0640 5 file\nhello\0E\n");

        File::open(&file)
            .unwrap()
            .set_times(parse_times(b"7 0 8 0").unwrap())
            .unwrap();
        let (sent, _) = send("-pf", std::slice::from_ref(&file), &[0; 4]);
        assert_eq!(sent, b"T7 0 8 0\nC0640 5 file\nhello\0");

        // A directory without -r and a missing file are reported; the next is sent.
        let paths = [dir, root.path().join("missing"), file];
        let (sent, result) = send("-f", &paths, &[0; 3]);
        assert!(result.unwrap());
        assert_eq!(sent.iter().filter(|byte| **byte == 1).count(), 2);
        assert!(sent.ends_with(b"C0640 5 file\nhello\0"));
        // The client refuses the file, or is gone.
        let refused = send("-f", &paths[2..], b"\0\x01no\n");
        assert!(refused.1.unwrap());
        assert_eq!(refused.0, b"C0640 5 file\n");
        assert!(send("-f", &paths[2..], b"\0").1.is_err());
    }
}
