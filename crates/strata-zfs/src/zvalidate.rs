use std::ffi::OsStr;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, ChildStderr, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

// Fallback UID/GID for nobody/nogroup (65534 on NixOS and most Linux distributions).
const NOBODY: u32 = 65534;
const MAX_STDERR: u64 = 4096;

fn nobody() -> (u32, u32) {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    passwd
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() > 3 && f[0] == "nobody").then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?)))?
        })
        .unwrap_or((NOBODY, NOBODY))
}

pub fn find_binary() -> PathBuf {
    if let Some(p) = std::env::var_os("STRATA_ZVALIDATE")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("strata-zvalidate");
        if sibling.is_file() {
            return sibling;
        }
        if dir.file_name() == Some(OsStr::new("deps"))
            && let Some(parent) = dir.parent()
        {
            let candidate = parent.join("strata-zvalidate");
            if candidate.is_file() {
                return candidate;
            }
        }
        if dir.file_name() == Some(OsStr::new("out"))
            && let Some(build_dir) = dir.ancestors().find(|p| p.file_name() == Some(OsStr::new("build")))
            && let Some(profile_dir) = build_dir.parent()
        {
            let candidate = profile_dir.join("strata-zvalidate");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from("strata-zvalidate")
}

#[derive(Clone, Debug)]
pub struct ZValidateOpts {
    pub fromguid: u64,
    pub toguid: Option<u64>,
    pub allow_raw: bool,
    pub drop_to_nobody: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ZValidateStatus {
    Ok,
    Invalid(String),
    Truncated,
}

pub struct ZValidate {
    child: Child,
    stderr: Option<ChildStderr>,
    reaped: bool,
}

impl ZValidate {
    pub fn spawn(opts: &ZValidateOpts, stdin: OwnedFd, stdout: OwnedFd) -> io::Result<ZValidate> {
        let mut cmd = Command::new(find_binary());
        cmd.arg("--fromguid").arg(opts.fromguid.to_string());
        if let Some(t) = opts.toguid {
            cmd.arg("--toguid").arg(t.to_string());
        }
        if opts.allow_raw {
            cmd.arg("--allow-raw");
        }
        cmd.env_clear().current_dir("/").stdin(Stdio::from(stdin)).stdout(Stdio::from(stdout)).stderr(Stdio::piped());
        if opts.drop_to_nobody && rustix::process::geteuid().is_root() {
            let (uid, gid) = nobody();
            cmd.uid(uid).gid(gid);
        }
        let mut child = cmd.spawn()?;
        let stderr = child.stderr.take();
        Ok(ZValidate { child, stderr, reaped: false })
    }

    fn classify(&mut self, status: ExitStatus) -> ZValidateStatus {
        self.reaped = true;
        match status.code() {
            Some(0) => ZValidateStatus::Ok,
            Some(2) => ZValidateStatus::Truncated,
            Some(1) => {
                let msg = self.read_stderr();
                ZValidateStatus::Invalid(if msg.is_empty() { "send stream rejected".into() } else { msg })
            }
            _ => {
                let msg = self.read_stderr();
                if msg.is_empty() {
                    ZValidateStatus::Invalid(format!("strata-zvalidate failed ({status})"))
                } else {
                    ZValidateStatus::Invalid(format!("strata-zvalidate failed ({status}): {msg}"))
                }
            }
        }
    }

    fn read_stderr(&mut self) -> String {
        let Some(err) = self.stderr.take() else { return String::new() };
        let mut buf = Vec::new();
        let _ = err.take(MAX_STDERR).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).trim().to_string()
    }

    pub fn wait(mut self) -> io::Result<ZValidateStatus> {
        let status = self.child.wait()?;
        Ok(self.classify(status))
    }

    pub fn wait_graceful(mut self, timeout: Duration) -> io::Result<ZValidateStatus> {
        let deadline = Instant::now() + timeout;
        let status = loop {
            if let Some(st) = self.child.try_wait()? {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                break self.child.wait()?;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        Ok(self.classify(status))
    }
}

impl Drop for ZValidate {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.reaped = true;
        }
    }
}
