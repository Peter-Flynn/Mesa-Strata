//! Local IPC between privilege-split halves: fixed-size `LOCAL_MSG`-byte canonical control frames
//! (portable across all targets) and Unix `SOCK_SEQPACKET` + `SCM_RIGHTS` transport (`#[cfg(unix)]`).
//!
//! Every message is `tag u16 LE` followed by fixed-width fields. Variable-length strings and
//! byte slices are encoded as `len u16 LE || max bytes` with mandatory zero padding, so every
//! valid message value has exactly one wire encoding. Message buffers are zeroized on drop.

#[cfg(unix)]
use std::io::{self, IoSlice, IoSliceMut};
#[cfg(unix)]
use std::mem::MaybeUninit;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(unix)]
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType, sockopt,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::Role;
use crate::msg::{BlockGeometry, ErrorCode, RestoreMode, ResumePoint, SnapshotInfo, SourceInfo, SourceKind};
use crate::session::Compression;

pub const LOCAL_MSG: usize = 2048;
#[cfg(unix)]
pub const MAX_FDS: usize = 2;
pub const ADDR_MAX: usize = 255;
pub const NAME_MAX: usize = crate::names::MAX_NAME;
// ZFS limits a full dataset name, snapshot part included, to 255 bytes.
pub const SNAP_MAX: usize = 255;
pub const TEXT_MAX: usize = 512;
// 120 * 16 = 1920 bytes, leaving room for tag and length inside LOCAL_MSG (2048 B).
pub const HASH_CHUNK_MAX: usize = 120;
// 128 * 12 = 1536 bytes plus source (64 B) and snapshot (255 B) fits inside LOCAL_MSG (2048 B).
pub const BLOCK_RANGES_MAX: usize = 128;
// 4096 * 16 = 64 KiB stays well within MAX_MSG (1 MiB).
pub const MAX_CLIENT_HASH_RANGE: u32 = 4096;
// 1920 bytes leaves room for tag, length, and final_chunk flag inside LOCAL_MSG (2048 B).
pub const LAYOUT_IPC_CHUNK: usize = 1920;
pub const MAX_LIST_SOURCES: usize = 65_536;
pub const MAX_LIST_SNAPSHOTS: usize = 65_536;

pub fn sanitize_bounded(s: &str, max_bytes: usize) -> String {
    let mut m = s.replace('\0', " ");
    if m.len() > max_bytes {
        let mut cut = max_bytes;
        while !m.is_char_boundary(cut) {
            cut -= 1;
        }
        m.truncate(cut);
    }
    m
}

pub fn sanitize_text(message: impl Into<String>) -> String {
    let msg = message.into();
    sanitize_bounded(&msg, TEXT_MAX)
}

const EMPTY_RESUME: ResumePoint = ResumePoint { fromguid: 0, toguid: 0, object: 0, offset: 0, raw: false };
const EMPTY_GEOM: BlockGeometry = BlockGeometry { size_bytes: 0, block_size: 0 };

#[derive(Clone, PartialEq, Eq)]
pub struct LocalBuf(Box<[u8; LOCAL_MSG]>);

impl LocalBuf {
    pub fn zeroed() -> Self {
        Self(Box::new([0; LOCAL_MSG]))
    }
}

impl std::ops::Deref for LocalBuf {
    type Target = [u8; LOCAL_MSG];

    fn deref(&self) -> &[u8; LOCAL_MSG] {
        &self.0
    }
}

impl std::ops::DerefMut for LocalBuf {
    fn deref_mut(&mut self) -> &mut [u8; LOCAL_MSG] {
        &mut self.0
    }
}

impl Zeroize for LocalBuf {
    fn zeroize(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl ZeroizeOnDrop for LocalBuf {}

impl Drop for LocalBuf {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("malformed local message: {0}")]
pub struct Malformed(pub &'static str);

pub struct Enc {
    buf: Option<LocalBuf>,
    pos: usize,
    err: Option<&'static str>,
}

impl Enc {
    pub fn new(tag: u16) -> Enc {
        let mut e = Enc { buf: Some(LocalBuf::zeroed()), pos: 0, err: None };
        e.u16(tag);
        e
    }

    fn put(&mut self, b: &[u8]) -> &mut Self {
        let Some(buf) = self.buf.as_mut() else {
            self.err.get_or_insert("encoder already finished");
            return self;
        };
        if self.pos + b.len() > LOCAL_MSG {
            self.err.get_or_insert("message overflow");
            return self;
        }
        buf[self.pos..self.pos + b.len()].copy_from_slice(b);
        self.pos += b.len();
        self
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.put(&[v])
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.put(&v.to_le_bytes())
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.put(&v.to_le_bytes())
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.put(&v.to_le_bytes())
    }
    pub fn i64(&mut self, v: i64) -> &mut Self {
        self.put(&v.to_le_bytes())
    }
    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(v as u8)
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.put(b)
    }

    pub fn role(&mut self, r: Role) -> &mut Self {
        self.u8(match r {
            Role::ReadWrite => 0,
            Role::RestoreOnly => 1,
        })
    }

    pub fn kind(&mut self, k: SourceKind) -> &mut Self {
        self.u8(match k {
            SourceKind::Dataset => 0,
            SourceKind::Zvol => 1,
            SourceKind::Block => 2,
            SourceKind::Disk => 3,
        })
    }

    pub fn code(&mut self, c: ErrorCode) -> &mut Self {
        self.u8(match c {
            ErrorCode::BadRequest => 0,
            ErrorCode::Forbidden => 1,
            ErrorCode::NotFound => 2,
            ErrorCode::Conflict => 3,
            ErrorCode::Validation => 4,
            ErrorCode::Internal => 5,
        })
    }

    pub fn comp(&mut self, c: Compression) -> &mut Self {
        self.u8(match c {
            Compression::Off => 0,
            Compression::Fast => 1,
            Compression::Wan => 2,
        })
    }

    pub fn opt_u64(&mut self, v: Option<u64>) -> &mut Self {
        self.bool(v.is_some()).u64(v.unwrap_or(0))
    }

    pub fn opt_i64(&mut self, v: Option<i64>) -> &mut Self {
        self.bool(v.is_some()).i64(v.unwrap_or(0))
    }

    pub fn snapshot(&mut self, s: &SnapshotInfo) -> &mut Self {
        self.str(&s.name, SNAP_MAX).u64(s.guid).u64(s.generation).i64(s.unix_time).u64(s.used_bytes)
    }

    pub fn opt_snapshot(&mut self, s: Option<&SnapshotInfo>) -> &mut Self {
        self.bool(s.is_some());
        match s {
            Some(s) => self.snapshot(s),
            None => self.str("", SNAP_MAX).u64(0).u64(0).i64(0).u64(0),
        }
    }

    pub fn source_info(&mut self, s: &SourceInfo) -> &mut Self {
        self.str(&s.name, NAME_MAX).kind(s.kind).u32(s.snapshots).opt_snapshot(s.newest.as_ref())
    }

    pub fn opt_geometry(&mut self, g: Option<BlockGeometry>) -> &mut Self {
        let (present, g) = g.map(|g| (true, g)).unwrap_or((false, EMPTY_GEOM));
        self.bool(present).u64(g.size_bytes).u32(g.block_size)
    }

    pub fn opt_resume(&mut self, r: Option<&ResumePoint>) -> &mut Self {
        let (present, r) = r.map(|r| (true, *r)).unwrap_or((false, EMPTY_RESUME));
        self.bool(present).u64(r.fromguid).u64(r.toguid).u64(r.object).u64(r.offset).bool(r.raw)
    }

    pub fn hash_chunk(&mut self, hashes: &[[u8; 16]]) -> &mut Self {
        if hashes.len() > HASH_CHUNK_MAX {
            self.err.get_or_insert("hash chunk exceeds HASH_CHUNK_MAX");
            return self;
        }
        self.var_bytes(hashes.as_flattened(), HASH_CHUNK_MAX * 16)
    }

    pub fn block_ranges(&mut self, ranges: &[(u64, u32)]) -> &mut Self {
        if ranges.len() > BLOCK_RANGES_MAX {
            self.err.get_or_insert("block ranges exceed BLOCK_RANGES_MAX");
            return self;
        }
        let byte_len = ranges.len() * 12;
        self.u16(byte_len as u16);
        for &(start, count) in ranges {
            self.u64(start).u32(count);
        }
        let pad = BLOCK_RANGES_MAX * 12 - byte_len;
        if self.pos + pad > LOCAL_MSG {
            self.err.get_or_insert("message overflow");
        } else {
            self.pos += pad;
        }
        self
    }

    pub fn restore_mode(&mut self, mode: &RestoreMode) -> &mut Self {
        match mode {
            RestoreMode::Full => self.u8(0),
            RestoreMode::Delta { from } => self.u8(1).str(from, SNAP_MAX),
            RestoreMode::Ranges { ranges } => self.u8(2).block_ranges(ranges),
        }
    }

    pub fn var_bytes(&mut self, b: &[u8], max: usize) -> &mut Self {
        if b.len() > max {
            self.err.get_or_insert("byte slice too long");
            return self;
        }
        self.u16(b.len() as u16);
        self.put(b);
        let pad = max - b.len();
        if self.pos + pad > LOCAL_MSG {
            self.err.get_or_insert("message overflow");
        } else {
            self.pos += pad;
        }
        self
    }

    pub fn str(&mut self, s: &str, max: usize) -> &mut Self {
        if s.len() > max || s.contains('\0') {
            self.err.get_or_insert("string too long or contains NUL");
            return self;
        }
        self.var_bytes(s.as_bytes(), max)
    }

    pub fn opt_str(&mut self, s: Option<&str>, max: usize) -> &mut Self {
        self.bool(s.is_some());
        self.str(s.unwrap_or(""), max)
    }

    pub fn finish(&mut self) -> Result<LocalBuf, Malformed> {
        let Some(buf) = self.buf.take() else {
            return Err(Malformed("encoder already finished"));
        };
        if let Some(e) = self.err {
            drop(buf);
            return Err(Malformed(e));
        }
        Ok(buf)
    }
}

pub struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    pub fn new(buf: &'a [u8; LOCAL_MSG]) -> Dec<'a> {
        Dec { buf: &buf[..], pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        if n > self.buf.len() - self.pos {
            return Err(Malformed("truncated"));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Malformed> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32, Malformed> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn i64(&mut self) -> Result<i64, Malformed> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn bool(&mut self) -> Result<bool, Malformed> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed("bad bool")),
        }
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        self.take(n)
    }

    pub fn role(&mut self) -> Result<Role, Malformed> {
        match self.u8()? {
            0 => Ok(Role::ReadWrite),
            1 => Ok(Role::RestoreOnly),
            _ => Err(Malformed("bad role")),
        }
    }

    pub fn kind(&mut self) -> Result<SourceKind, Malformed> {
        match self.u8()? {
            0 => Ok(SourceKind::Dataset),
            1 => Ok(SourceKind::Zvol),
            2 => Ok(SourceKind::Block),
            3 => Ok(SourceKind::Disk),
            _ => Err(Malformed("bad source kind")),
        }
    }

    pub fn code(&mut self) -> Result<ErrorCode, Malformed> {
        match self.u8()? {
            0 => Ok(ErrorCode::BadRequest),
            1 => Ok(ErrorCode::Forbidden),
            2 => Ok(ErrorCode::NotFound),
            3 => Ok(ErrorCode::Conflict),
            4 => Ok(ErrorCode::Validation),
            5 => Ok(ErrorCode::Internal),
            _ => Err(Malformed("bad error code")),
        }
    }

    pub fn comp(&mut self) -> Result<Compression, Malformed> {
        match self.u8()? {
            0 => Ok(Compression::Off),
            1 => Ok(Compression::Fast),
            2 => Ok(Compression::Wan),
            _ => Err(Malformed("bad compression profile")),
        }
    }

    pub fn opt_u64(&mut self) -> Result<Option<u64>, Malformed> {
        let present = self.bool()?;
        let v = self.u64()?;
        if !present && v != 0 {
            return Err(Malformed("absent u64 with content"));
        }
        Ok(present.then_some(v))
    }

    pub fn opt_i64(&mut self) -> Result<Option<i64>, Malformed> {
        let present = self.bool()?;
        let v = self.i64()?;
        if !present && v != 0 {
            return Err(Malformed("absent i64 with content"));
        }
        Ok(present.then_some(v))
    }

    pub fn snapshot(&mut self) -> Result<SnapshotInfo, Malformed> {
        Ok(SnapshotInfo {
            name: self.str(SNAP_MAX)?,
            guid: self.u64()?,
            generation: self.u64()?,
            unix_time: self.i64()?,
            used_bytes: self.u64()?,
        })
    }

    pub fn opt_snapshot(&mut self) -> Result<Option<SnapshotInfo>, Malformed> {
        let present = self.bool()?;
        let s = self.snapshot()?;
        if !present && (!s.name.is_empty() || s.guid != 0 || s.generation != 0 || s.unix_time != 0 || s.used_bytes != 0)
        {
            return Err(Malformed("absent snapshot with content"));
        }
        Ok(present.then_some(s))
    }

    pub fn source_info(&mut self) -> Result<SourceInfo, Malformed> {
        Ok(SourceInfo {
            name: self.str(NAME_MAX)?,
            kind: self.kind()?,
            snapshots: self.u32()?,
            newest: self.opt_snapshot()?,
        })
    }

    pub fn opt_geometry(&mut self) -> Result<Option<BlockGeometry>, Malformed> {
        let present = self.bool()?;
        let g = BlockGeometry { size_bytes: self.u64()?, block_size: self.u32()? };
        if !present && g != EMPTY_GEOM {
            return Err(Malformed("absent geometry with content"));
        }
        Ok(present.then_some(g))
    }

    pub fn opt_resume(&mut self) -> Result<Option<ResumePoint>, Malformed> {
        let present = self.bool()?;
        let r = ResumePoint {
            fromguid: self.u64()?,
            toguid: self.u64()?,
            object: self.u64()?,
            offset: self.u64()?,
            raw: self.bool()?,
        };
        if !present && r != EMPTY_RESUME {
            return Err(Malformed("absent resume point with content"));
        }
        Ok(present.then_some(r))
    }

    pub fn hash_chunk(&mut self) -> Result<Vec<[u8; 16]>, Malformed> {
        let raw = self.var_bytes(HASH_CHUNK_MAX * 16)?;
        if !raw.len().is_multiple_of(16) {
            return Err(Malformed("hash chunk byte length not a multiple of 16"));
        }
        Ok(raw.as_chunks::<16>().0.to_vec())
    }

    pub fn block_ranges(&mut self) -> Result<Vec<(u64, u32)>, Malformed> {
        let raw = self.var_bytes(BLOCK_RANGES_MAX * 12)?;
        if !raw.len().is_multiple_of(12) {
            return Err(Malformed("block ranges byte length not a multiple of 12"));
        }
        Ok(raw
            .as_chunks::<12>()
            .0
            .iter()
            .map(|c| {
                let start = u64::from_le_bytes(c[0..8].try_into().unwrap());
                let count = u32::from_le_bytes(c[8..12].try_into().unwrap());
                (start, count)
            })
            .collect())
    }

    pub fn read_restore_mode(&mut self) -> Result<RestoreMode, Malformed> {
        match self.u8()? {
            0 => Ok(RestoreMode::Full),
            1 => Ok(RestoreMode::Delta { from: self.str(SNAP_MAX)? }),
            2 => Ok(RestoreMode::Ranges { ranges: self.block_ranges()? }),
            _ => Err(Malformed("bad restore mode")),
        }
    }

    pub fn var_bytes(&mut self, max: usize) -> Result<Vec<u8>, Malformed> {
        let len = self.u16()? as usize;
        if len > max {
            return Err(Malformed("byte length over field size"));
        }
        let field = self.take(max)?;
        if field[len..].iter().any(|&b| b != 0) {
            return Err(Malformed("nonzero byte padding"));
        }
        Ok(field[..len].to_vec())
    }

    pub fn str(&mut self, max: usize) -> Result<String, Malformed> {
        let len = self.u16()? as usize;
        if len > max {
            return Err(Malformed("string length over field size"));
        }
        let field = self.take(max)?;
        if field[len..].iter().any(|&b| b != 0) {
            return Err(Malformed("nonzero string padding"));
        }
        let s = std::str::from_utf8(&field[..len]).map_err(|_| Malformed("string not UTF-8"))?;
        if s.contains('\0') {
            return Err(Malformed("NUL in string"));
        }
        Ok(s.to_string())
    }

    pub fn opt_str(&mut self, max: usize) -> Result<Option<String>, Malformed> {
        let present = self.bool()?;
        let s = self.str(max)?;
        match (present, s.is_empty()) {
            (true, _) => Ok(Some(s)),
            (false, true) => Ok(None),
            (false, false) => Err(Malformed("absent string with content")),
        }
    }

    pub fn finish(&self) -> Result<(), Malformed> {
        if self.buf[self.pos..].iter().any(|&b| b != 0) {
            return Err(Malformed("trailing bytes"));
        }
        Ok(())
    }
}

pub struct ConnSemaphore {
    active: AtomicUsize,
    max: usize,
}

pub struct ConnPermit {
    sem: Arc<ConnSemaphore>,
}

impl ConnSemaphore {
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self { active: AtomicUsize::new(0), max: max.max(1) })
    }

    pub fn max(&self) -> usize {
        self.max
    }

    pub fn try_acquire(self: &Arc<Self>) -> Option<ConnPermit> {
        let mut cur = self.active.load(Ordering::Acquire);
        loop {
            if cur >= self.max {
                return None;
            }
            match self.active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(ConnPermit { sem: Arc::clone(self) }),
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.sem.active.fetch_sub(1, Ordering::Release);
    }
}

#[cfg(unix)]
pub struct LocalSock {
    fd: OwnedFd,
}

#[cfg(unix)]
pub struct Received {
    pub msg: LocalBuf,
    pub fds: Vec<OwnedFd>,
}

#[cfg(unix)]
impl LocalSock {
    pub fn from_fd(fd: OwnedFd) -> LocalSock {
        LocalSock { fd }
    }

    pub fn connect(path: &Path) -> io::Result<LocalSock> {
        let fd = rustix::net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)?;
        rustix::net::connect(&fd, &SocketAddrUnix::new(path)?)?;
        Ok(LocalSock { fd })
    }

    pub fn pair() -> io::Result<(LocalSock, LocalSock)> {
        let (a, b) = rustix::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)?;
        Ok((LocalSock { fd: a }, LocalSock { fd: b }))
    }

    pub fn peer_uid(&self) -> io::Result<u32> {
        let cred = sockopt::socket_peercred(&self.fd)?;
        Ok(cred.uid.as_raw())
    }

    pub fn set_recv_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        sockopt::set_socket_timeout(&self.fd, sockopt::Timeout::Recv, timeout)?;
        Ok(())
    }

    pub fn set_send_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        sockopt::set_socket_timeout(&self.fd, sockopt::Timeout::Send, timeout)?;
        Ok(())
    }

    pub fn send(&self, msg: &[u8; LOCAL_MSG], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
        assert!(fds.len() <= MAX_FDS);
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
        let n = loop {
            let mut control = SendAncillaryBuffer::new(&mut space);
            if !fds.is_empty() {
                control.push(SendAncillaryMessage::ScmRights(fds));
            }
            match rustix::net::sendmsg(&self.fd, &[IoSlice::new(&msg[..])], &mut control, SendFlags::NOSIGNAL) {
                Ok(n) => break n,
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        };
        if n != LOCAL_MSG {
            return Err(io::Error::other("short seqpacket send"));
        }
        Ok(())
    }

    pub fn recv(&self) -> io::Result<Option<Received>> {
        let mut msg = LocalBuf::zeroed();
        let mut extra = [0u8; 1];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
        let (r, fds) = loop {
            let mut control = RecvAncillaryBuffer::new(&mut space);
            match rustix::net::recvmsg(
                &self.fd,
                &mut [IoSliceMut::new(&mut msg[..]), IoSliceMut::new(&mut extra)],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            ) {
                Ok(r) => {
                    let mut fds = Vec::new();
                    for m in control.drain() {
                        if let RecvAncillaryMessage::ScmRights(it) = m {
                            fds.extend(it);
                        }
                    }
                    break (r, fds);
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        };
        if r.bytes == 0 && fds.is_empty() {
            return Ok(None);
        }
        if r.flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC) || r.bytes != LOCAL_MSG {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "local message has the wrong size"));
        }
        if fds.len() > MAX_FDS {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "too many descriptors"));
        }
        Ok(Some(Received { msg, fds }))
    }
}

#[cfg(unix)]
impl From<LocalSock> for OwnedFd {
    fn from(s: LocalSock) -> OwnedFd {
        s.fd
    }
}

#[cfg(unix)]
impl AsFd for LocalSock {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(unix)]
pub struct LocalListener {
    fd: OwnedFd,
}

#[cfg(unix)]
impl LocalListener {
    pub fn from_fd(fd: OwnedFd) -> LocalListener {
        LocalListener { fd }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn bind(path: &Path) -> io::Result<LocalListener> {
        let _ = std::fs::remove_file(path);
        let fd = rustix::net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)?;
        rustix::net::bind(&fd, &SocketAddrUnix::new(path)?)?;
        rustix::net::listen(&fd, 64)?;
        Ok(LocalListener { fd })
    }

    pub fn bind_group(path: &Path, gid: Option<u32>, mode: u32) -> io::Result<LocalListener> {
        use std::os::unix::fs::PermissionsExt;

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(path);
        let fd = rustix::net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)?;
        rustix::net::bind(&fd, &SocketAddrUnix::new(path)?)?;
        // Apply final group ownership and mode before listen(2) so connect() gets ECONNREFUSED
        // until permissions are locked down instead of racing default umask permissions.
        let setup = (|| -> io::Result<()> {
            if let Some(gid) = gid
                && rustix::process::geteuid().is_root()
            {
                rustix::fs::chown(path, None, Some(rustix::process::Gid::from_raw(gid)))?;
            }
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
            rustix::net::listen(&fd, 64)?;
            Ok(())
        })();
        if let Err(e) = setup {
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
        Ok(LocalListener { fd })
    }

    pub fn accept(&self) -> io::Result<LocalSock> {
        Ok(LocalSock { fd: rustix::net::accept_with(&self.fd, SocketFlags::CLOEXEC)? })
    }
}

#[cfg(unix)]
pub fn accept_resilient<T>(
    mut accept: impl FnMut() -> io::Result<T>,
    should_stop: impl Fn() -> bool,
    mut on_transient: impl FnMut(&io::Error),
) -> io::Result<Option<T>> {
    loop {
        if should_stop() {
            return Ok(None);
        }
        match accept() {
            Ok(v) => return Ok(Some(v)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if should_stop() {
                    return Ok(None);
                }
            }
            Err(e) => {
                let Some(errno) = e.raw_os_error().map(rustix::io::Errno::from_raw_os_error) else {
                    return Err(e);
                };
                if matches!(
                    errno,
                    rustix::io::Errno::BADF
                        | rustix::io::Errno::INVAL
                        | rustix::io::Errno::NOTSOCK
                        | rustix::io::Errno::OPNOTSUPP
                ) {
                    return Err(e);
                }
                on_transient(&e);
                if should_stop() {
                    return Ok(None);
                }
                if matches!(
                    errno,
                    rustix::io::Errno::MFILE
                        | rustix::io::Errno::NFILE
                        | rustix::io::Errno::NOMEM
                        | rustix::io::Errno::NOBUFS
                ) {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_roundtrip_and_strictness() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<LocalBuf>();

        assert_eq!(sanitize_bounded("a\0b", 10), "a b");
        // Multi-byte UTF-8 truncation must fall back to a valid char boundary.
        assert_eq!(sanitize_bounded("ab€cd", 4), "ab");
        assert_eq!(sanitize_bounded("ab€cd", 5), "ab€");

        let src = SourceInfo {
            name: "vm1".into(),
            kind: SourceKind::Block,
            snapshots: 2,
            newest: Some(SnapshotInfo { name: "s1".into(), guid: 1, generation: 2, unix_time: 3, used_bytes: 4 }),
        };
        let geom = Some(BlockGeometry { size_bytes: 1 << 20, block_size: 65_536 });
        let mode = RestoreMode::Ranges { ranges: vec![(0, 4), (16, 2)] };

        let mut enc = Enc::new(7);
        let msg = enc
            .u64(42)
            .str("tank/strata", 64)
            .opt_str(None, 16)
            .var_bytes(b"abc", 8)
            .bool(true)
            .source_info(&src)
            .opt_geometry(geom)
            .opt_geometry(None)
            .restore_mode(&mode)
            .finish()
            .unwrap();
        assert!(enc.finish().is_err(), "second finish on consumed Enc must fail");

        let mut d = Dec::new(&msg);
        assert_eq!(d.u16().unwrap(), 7);
        assert_eq!(d.u64().unwrap(), 42);
        assert_eq!(d.str(64).unwrap(), "tank/strata");
        assert_eq!(d.opt_str(16).unwrap(), None);
        assert_eq!(d.var_bytes(8).unwrap(), b"abc");
        assert!(d.bool().unwrap());
        assert_eq!(d.source_info().unwrap(), src);
        assert_eq!(d.opt_geometry().unwrap(), geom);
        assert_eq!(d.opt_geometry().unwrap(), None);
        assert_eq!(d.read_restore_mode().unwrap(), mode);
        d.finish().unwrap();

        let mut bad = *msg;
        bad[LOCAL_MSG - 1] = 1;
        let mut d = Dec::new(&bad);
        d.u16().unwrap();
        d.u64().unwrap();
        d.str(64).unwrap();
        d.opt_str(16).unwrap();
        d.var_bytes(8).unwrap();
        d.bool().unwrap();
        d.source_info().unwrap();
        d.opt_geometry().unwrap();
        d.opt_geometry().unwrap();
        d.read_restore_mode().unwrap();
        assert!(d.finish().is_err());
        assert!(d.bytes(usize::MAX).is_err());

        assert!(Enc::new(1).str(&"x".repeat(65), 64).finish().is_err());
    }

    #[test]
    fn conn_semaphore_bounds_and_releases() {
        let sem = ConnSemaphore::new(2);
        assert_eq!(sem.max(), 2);
        let p1 = sem.try_acquire().unwrap();
        let p2 = sem.try_acquire().unwrap();
        assert!(sem.try_acquire().is_none());
        drop(p1);
        let p3 = sem.try_acquire().unwrap();
        assert!(sem.try_acquire().is_none());
        drop(p2);
        drop(p3);
        assert!(sem.try_acquire().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn accept_resilient_retries_transient_and_propagates_fatal() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut step = 0u8;
        let mut transients = 0usize;
        let val = accept_resilient(
            || {
                step += 1;
                match step {
                    1 => Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                    2 => Err(io::Error::from_raw_os_error(rustix::io::Errno::CONNABORTED.raw_os_error())),
                    _ => Ok(42u32),
                }
            },
            || false,
            |_| transients += 1,
        )
        .unwrap();
        assert_eq!(val, Some(42));
        assert_eq!(transients, 1);

        let err = accept_resilient::<()>(
            || Err(io::Error::from_raw_os_error(rustix::io::Errno::BADF.raw_os_error())),
            || false,
            |_| panic!("fatal errno must not invoke on_transient"),
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(rustix::io::Errno::BADF.raw_os_error()));

        let non_os = accept_resilient::<()>(
            || Err(io::Error::other("non-os error")),
            || false,
            |_| panic!("non-OS io::Error must fail closed without invoking on_transient"),
        )
        .unwrap_err();
        assert_eq!(non_os.raw_os_error(), None);

        let stop = AtomicBool::new(false);
        let stopped = accept_resilient::<()>(
            || {
                stop.store(true, Ordering::Relaxed);
                Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"))
            },
            || stop.load(Ordering::Relaxed),
            |_| panic!("EINTR must not invoke on_transient"),
        )
        .unwrap();
        assert_eq!(stopped, None);

        let pre_stopped = accept_resilient::<()>(
            || panic!("accept must not be called when should_stop is already true"),
            || true,
            |_| panic!("on_transient must not be called"),
        )
        .unwrap();
        assert_eq!(pre_stopped, None);
    }

    #[cfg(unix)]
    #[test]
    fn passes_fds() {
        use std::io::{Read, Write};

        let (a, b) = LocalSock::pair().unwrap();
        let (r, w) = rustix::pipe::pipe().unwrap();
        let msg = Enc::new(1).finish().unwrap();
        a.send(&msg, &[w.as_fd()]).unwrap();
        drop(w);
        let got = b.recv().unwrap().unwrap();
        assert_eq!(got.fds.len(), 1);
        let mut wf = std::fs::File::from(got.fds.into_iter().next().unwrap());
        wf.write_all(b"hi").unwrap();
        drop(wf);
        let mut s = String::new();
        std::fs::File::from(r).read_to_string(&mut s).unwrap();
        assert_eq!(s, "hi");
        drop(a);
        assert!(b.recv().unwrap().is_none());

        use std::os::unix::fs::PermissionsExt;
        let sock_path = std::env::temp_dir().join(format!("strata-proto-bind-group-{}.sock", std::process::id()));
        let listener = LocalListener::bind_group(&sock_path, None, 0o600).unwrap();
        assert_eq!(std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777, 0o600);
        let client = LocalSock::connect(&sock_path).unwrap();
        let _server = listener.accept().unwrap();
        drop(client);
        let _ = std::fs::remove_file(&sock_path);
    }
}
