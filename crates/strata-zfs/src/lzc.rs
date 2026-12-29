//! libzfs_core bindings for hot-path ZFS operations: snapshot, hold, release, get_holds,
//! destroy_snaps, destroy, clone, rollback, bookmark, destroy_bookmarks, and resumed send
//! (`lzc_send_resume`). Linked only with the `lzc` feature.

#[cfg(feature = "lzc")]
mod ffi {
    use std::ffi::{c_char, c_int};

    #[repr(C)]
    pub struct nvlist_t {
        _p: [u8; 0],
    }
    #[repr(C)]
    pub struct nvpair_t {
        _p: [u8; 0],
    }

    // SAFETY: OpenZFS `libnvpair` exports matching these exact C ABI signatures and opaque handle pointers.
    #[link(name = "nvpair")]
    unsafe extern "C" {
        pub fn fnvlist_alloc() -> *mut nvlist_t;
        pub fn fnvlist_free(nvl: *mut nvlist_t);
        pub fn nvlist_free(nvl: *mut nvlist_t);
        pub fn fnvlist_add_boolean(nvl: *mut nvlist_t, name: *const c_char);
        #[cfg(test)]
        pub fn fnvlist_add_int32(nvl: *mut nvlist_t, name: *const c_char, val: i32);
        pub fn fnvlist_add_string(nvl: *mut nvlist_t, name: *const c_char, val: *const c_char);
        pub fn fnvlist_add_nvlist(nvl: *mut nvlist_t, name: *const c_char, val: *mut nvlist_t);
        pub fn nvlist_next_nvpair(nvl: *mut nvlist_t, nvp: *mut nvpair_t) -> *mut nvpair_t;
        pub fn nvpair_name(nvp: *mut nvpair_t) -> *const c_char;
        pub fn nvpair_value_int32(nvp: *mut nvpair_t, val: *mut i32) -> c_int;
    }

    // SAFETY: OpenZFS `libzfs_core` exports matching these exact C ABI signatures.
    #[link(name = "zfs_core")]
    unsafe extern "C" {
        pub fn libzfs_core_init() -> c_int;
        pub fn lzc_snapshot(snaps: *mut nvlist_t, props: *mut nvlist_t, errlist: *mut *mut nvlist_t) -> c_int;
        pub fn lzc_hold(holds: *mut nvlist_t, cleanup_fd: c_int, errlist: *mut *mut nvlist_t) -> c_int;
        pub fn lzc_release(holds: *mut nvlist_t, errlist: *mut *mut nvlist_t) -> c_int;
        pub fn lzc_get_holds(snapname: *const c_char, holdsp: *mut *mut nvlist_t) -> c_int;
        pub fn lzc_destroy_snaps(snaps: *mut nvlist_t, defer: c_int, errlist: *mut *mut nvlist_t) -> c_int;
        pub fn lzc_bookmark(bookmarks: *mut nvlist_t, errlist: *mut *mut nvlist_t) -> c_int;
        pub fn lzc_destroy_bookmarks(bookmarks: *mut nvlist_t, errlist: *mut *mut nvlist_t) -> c_int;
        pub fn lzc_destroy(fsname: *const c_char) -> c_int;
        pub fn lzc_clone(fsname: *const c_char, origin: *const c_char, props: *mut nvlist_t) -> c_int;
        pub fn lzc_rollback(fsname: *const c_char, snapnamebuf: *mut c_char, snapnamelen: c_int) -> c_int;
        pub fn lzc_send_resume(
            snapname: *const c_char,
            from: *const c_char,
            fd: c_int,
            flags: c_int,
            resumeobj: u64,
            resumeoff: u64,
        ) -> c_int;
    }

    pub const LZC_SEND_FLAG_EMBED_DATA: c_int = 1 << 0;
    pub const LZC_SEND_FLAG_LARGE_BLOCK: c_int = 1 << 1;
    pub const LZC_SEND_FLAG_COMPRESS: c_int = 1 << 2;
    pub const LZC_SEND_FLAG_RAW: c_int = 1 << 3;
}

#[cfg(feature = "lzc")]
mod imp {
    use super::ffi::*;
    use crate::{SendFlags, ZfsError};
    use std::ffi::{CStr, CString, c_int};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    pub fn init() -> Result<(), ZfsError> {
        static READY: AtomicBool = AtomicBool::new(false);
        static INIT_LOCK: Mutex<()> = Mutex::new(());
        if READY.load(Ordering::Acquire) {
            return Ok(());
        }
        let _guard = INIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if READY.load(Ordering::Relaxed) {
            return Ok(());
        }
        // SAFETY: libzfs_core_init has no preconditions; INIT_LOCK serializes retries so a
        // transient /dev/zfs failure at startup can recover without double-initializing.
        let rc = unsafe { libzfs_core_init() };
        if rc != 0 {
            return Err(ZfsError::Failed(format!("libzfs_core_init: {}", std::io::Error::from_raw_os_error(rc))));
        }
        READY.store(true, Ordering::Release);
        Ok(())
    }

    struct Nv(*mut nvlist_t);

    impl Nv {
        fn new() -> Nv {
            // SAFETY: fnvlist_alloc aborts on allocation failure instead of returning null.
            Nv(unsafe { fnvlist_alloc() })
        }
        fn add_boolean(&mut self, name: &str) -> Result<(), ZfsError> {
            let n = cstr(name)?;
            // SAFETY: self.0 is a live nvlist owned by this Nv; n outlives the call, and
            // fnvlist_add_boolean copies the name.
            unsafe { fnvlist_add_boolean(self.0, n.as_ptr()) };
            Ok(())
        }
        fn add_string(&mut self, name: &str, val: &str) -> Result<(), ZfsError> {
            let (n, v) = (cstr(name)?, cstr(val)?);
            // SAFETY: as in add_boolean; fnvlist_add_string copies both strings.
            unsafe { fnvlist_add_string(self.0, n.as_ptr(), v.as_ptr()) };
            Ok(())
        }
        fn add_list(&mut self, name: &str, val: &Nv) -> Result<(), ZfsError> {
            let n = cstr(name)?;
            // SAFETY: both nvlists are live and owned by their Nv wrappers;
            // fnvlist_add_nvlist copies `val`, so `val` keeps sole ownership of its list.
            unsafe { fnvlist_add_nvlist(self.0, n.as_ptr(), val.0) };
            Ok(())
        }
    }

    impl Drop for Nv {
        fn drop(&mut self) {
            // SAFETY: self.0 came from fnvlist_alloc and is freed only here.
            unsafe { fnvlist_free(self.0) };
        }
    }

    fn cstr(s: &str) -> Result<CString, ZfsError> {
        CString::new(s).map_err(|_| ZfsError::Failed(format!("name contains NUL: {s:?}")))
    }

    fn errno_err(what: &str, rc: c_int) -> ZfsError {
        use rustix::io::Errno;
        match Errno::from_raw_os_error(rc) {
            Errno::NOENT => ZfsError::NotFound(what.into()),
            Errno::EXIST => ZfsError::Exists(what.into()),
            Errno::BUSY => ZfsError::Busy(what.into()),
            _ => ZfsError::Failed(format!("{what}: {}", std::io::Error::from_raw_os_error(rc))),
        }
    }

    struct OwnedNv(*mut nvlist_t);

    impl OwnedNv {
        fn iter(&self) -> NvPairIter<'_> {
            NvPairIter { list: self, cur: std::ptr::null_mut() }
        }
    }

    impl Drop for OwnedNv {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by libzfs_core for the caller to free and is freed only here.
                unsafe { nvlist_free(self.0) };
            }
        }
    }

    struct NvPairIter<'a> {
        list: &'a OwnedNv,
        cur: *mut nvpair_t,
    }

    impl Iterator for NvPairIter<'_> {
        type Item = (*mut nvpair_t, String);

        fn next(&mut self) -> Option<Self::Item> {
            if self.list.0.is_null() {
                return None;
            }
            // SAFETY: `self.list.0` is a live nvlist owned by `self.list` for `'a`; `self.cur`
            // is null or the previous pair returned by `nvlist_next_nvpair`.
            let next = unsafe { nvlist_next_nvpair(self.list.0, self.cur) };
            if next.is_null() {
                return None;
            }
            self.cur = next;
            // SAFETY: `next` is a live pair of `self.list.0`; `nvpair_name` returns a
            // NUL-terminated string owned by the pair, copied before `self.list` drops.
            let name = unsafe { CStr::from_ptr(nvpair_name(next)) }.to_string_lossy().into_owned();
            Some((next, name))
        }
    }

    fn release_errno_err(what: &str, rc: c_int) -> ZfsError {
        // OpenZFS `lzc_release` reports ESRCH when the snapshot exists without the requested hold tag.
        if rustix::io::Errno::from_raw_os_error(rc) == rustix::io::Errno::SRCH {
            return ZfsError::NotFound(what.into());
        }
        errno_err(what, rc)
    }

    fn run_errlist_with(
        what: &str,
        map_err: fn(&str, c_int) -> ZfsError,
        f: impl FnOnce(*mut *mut nvlist_t) -> c_int,
    ) -> Result<(c_int, Vec<(String, ZfsError)>), ZfsError> {
        let mut raw: *mut nvlist_t = std::ptr::null_mut();
        let rc = f(&mut raw);
        let errlist = OwnedNv(raw);
        let mut errs = Vec::new();
        for (p, name) in errlist.iter() {
            let mut v: i32 = 0;
            // SAFETY: `p` is a live pair of `errlist`; `v` is a valid out-pointer.
            let pv_rc = unsafe { nvpair_value_int32(p, &mut v) };
            let err = if pv_rc == 0 && v != 0 {
                map_err(&name, v)
            } else if rc != 0 {
                map_err(&name, rc)
            } else {
                ZfsError::Failed(format!("{name}: unexpected errlist entry (nvpair_value_int32 rc={pv_rc}, val={v})"))
            };
            errs.push((name, err));
        }
        if rc != 0 && errs.is_empty() {
            return Err(map_err(what, rc));
        }
        Ok((rc, errs))
    }

    fn with_errlist(
        what: &str,
        f: impl FnOnce(*mut *mut nvlist_t) -> c_int,
    ) -> Result<Vec<(String, ZfsError)>, ZfsError> {
        run_errlist_with(what, errno_err, f).map(|(_, errs)| errs)
    }

    fn first_error(r: Result<Vec<(String, ZfsError)>, ZfsError>) -> Result<(), ZfsError> {
        match r?.into_iter().next() {
            Some((_, e)) => Err(e),
            None => Ok(()),
        }
    }

    fn finish_hold_one(
        snap: &str,
        invoke: &mut impl FnMut(&[&str], *mut *mut nvlist_t) -> c_int,
    ) -> Result<(), ZfsError> {
        let errs = match run_errlist_with(snap, errno_err, |e| invoke(&[snap], e)) {
            Ok((_, errs)) => errs,
            Err(ZfsError::Exists(_)) => return Ok(()),
            Err(e) => return Err(e),
        };
        if let Some(pos) = errs.iter().position(|(_, e)| !matches!(e, ZfsError::Exists(_))) {
            return Err(errs.into_iter().nth(pos).unwrap().1);
        }
        Ok(())
    }

    fn finish_hold_many(
        snaps: &[String],
        mut invoke: impl FnMut(&[&str], *mut *mut nvlist_t) -> c_int,
    ) -> Result<(), ZfsError> {
        let mut todo: Vec<&str> = Vec::with_capacity(snaps.len());
        for s in snaps {
            if !todo.contains(&s.as_str()) {
                todo.push(s.as_str());
            }
        }
        // OpenZFS `dsl_dataset_user_hold_check` aborts the entire batch on the first EEXIST
        // without creating any holds; strip already-held snapshots and retry the rest.
        while !todo.is_empty() {
            let what = todo.join(" ");
            let errs = match run_errlist_with(&what, errno_err, |e| invoke(&todo, e)) {
                Ok((_, errs)) => errs,
                Err(ZfsError::Exists(_)) if todo.len() == 1 => return Ok(()),
                Err(ZfsError::Exists(_)) => {
                    for s in todo {
                        finish_hold_one(s, &mut invoke)?;
                    }
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            if errs.is_empty() {
                return Ok(());
            }
            if let Some(pos) = errs.iter().position(|(_, e)| !matches!(e, ZfsError::Exists(_))) {
                return Err(errs.into_iter().nth(pos).unwrap().1);
            }
            let before = todo.len();
            todo.retain(|s| !errs.iter().any(|(f, _)| f == s));
            if todo.len() == before {
                return Err(errs.into_iter().next().unwrap().1);
            }
        }
        Ok(())
    }

    fn release_err_snap(name: &str) -> &str {
        // OpenZFS `dsl_dataset_user_release_check_one` keys missing hold tags as `<snap>#<tag>`
        // and missing snapshots as `<snap>`.
        name.split_once('#').map_or(name, |(snap, _)| snap)
    }

    fn finish_release_one(
        snap: &str,
        invoke: &mut impl FnMut(&[&str], *mut *mut nvlist_t) -> c_int,
    ) -> Result<(), ZfsError> {
        let (_, errs) = match run_errlist_with(snap, release_errno_err, |e| invoke(&[snap], e)) {
            Ok(v) => v,
            Err(ZfsError::NotFound(_)) => return Ok(()),
            Err(e) => return Err(e),
        };
        if let Some(pos) = errs.iter().position(|(_, e)| !matches!(e, ZfsError::NotFound(_))) {
            return Err(errs.into_iter().nth(pos).unwrap().1);
        }
        Ok(())
    }

    fn finish_release_many(
        snaps: &[String],
        mut invoke: impl FnMut(&[&str], *mut *mut nvlist_t) -> c_int,
    ) -> Result<(), ZfsError> {
        let mut todo: Vec<&str> = Vec::with_capacity(snaps.len());
        for s in snaps {
            if !todo.contains(&s.as_str()) {
                todo.push(s.as_str());
            }
        }
        while !todo.is_empty() {
            let what = todo.join(" ");
            let (rc, errs) = match run_errlist_with(&what, release_errno_err, |e| invoke(&todo, e)) {
                Ok(v) => v,
                Err(ZfsError::NotFound(_)) if todo.len() == 1 => return Ok(()),
                Err(ZfsError::NotFound(_)) => {
                    // Non-root `zfs_secpolicy_release` returns top-level ENOENT with an empty
                    // errlist if any entry's parent dataset vanished, skipping the whole batch.
                    for s in todo {
                        finish_release_one(s, &mut invoke)?;
                    }
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            if let Some(pos) = errs.iter().position(|(_, e)| !matches!(e, ZfsError::NotFound(_))) {
                return Err(errs.into_iter().nth(pos).unwrap().1);
            }
            if rc == 0 || errs.is_empty() {
                // `dsl_dataset_user_release_check` skips ENOENT snapshots/tags and still syncs
                // all remaining holds with rc == 0.
                return Ok(());
            }
            let before = todo.len();
            todo.retain(|s| !errs.iter().any(|(f, _)| release_err_snap(f) == *s));
            if todo.len() == before {
                if todo.len() == 1 {
                    return Ok(());
                }
                for s in todo {
                    finish_release_one(s, &mut invoke)?;
                }
                return Ok(());
            }
        }
        Ok(())
    }

    pub fn snapshot(snaps: &[String], props: &[(&str, &str)]) -> Result<(), ZfsError> {
        if snaps.is_empty() {
            return Ok(());
        }
        init()?;
        let mut s = Nv::new();
        for n in snaps {
            s.add_boolean(n)?;
        }
        let mut p = Nv::new();
        for (k, v) in props {
            p.add_string(k, v)?;
        }
        let what = snaps.join(" ");
        // SAFETY: s and p are live nvlists for the duration of the call; e is the out
        // pointer with_errlist provides.
        first_error(with_errlist(&what, |e| unsafe { lzc_snapshot(s.0, p.0, e) }))
    }

    pub fn hold(snap: &str, tag: &str) -> Result<(), ZfsError> {
        hold_many(&[snap.to_string()], tag)
    }

    pub fn hold_many(snaps: &[String], tag: &str) -> Result<(), ZfsError> {
        if snaps.is_empty() {
            return Ok(());
        }
        init()?;
        cstr(tag)?;
        for s in snaps {
            cstr(s)?;
        }
        finish_hold_many(snaps, |batch, e| {
            let mut h = Nv::new();
            for &s in batch {
                h.add_string(s, tag).expect("validated NUL-free");
            }
            // SAFETY: h is live for the call; cleanup_fd -1 makes the holds permanent.
            unsafe { lzc_hold(h.0, -1, e) }
        })
    }

    pub fn release(snap: &str, tag: &str) -> Result<(), ZfsError> {
        release_many(&[snap.to_string()], tag)
    }

    pub fn release_many(snaps: &[String], tag: &str) -> Result<(), ZfsError> {
        if snaps.is_empty() {
            return Ok(());
        }
        init()?;
        cstr(tag)?;
        for s in snaps {
            cstr(s)?;
        }
        finish_release_many(snaps, |batch, e| {
            let mut tags = Nv::new();
            tags.add_boolean(tag).expect("validated NUL-free");
            let mut h = Nv::new();
            for &s in batch {
                h.add_list(s, &tags).expect("validated NUL-free");
            }
            // SAFETY: h is live for the call.
            unsafe { lzc_release(h.0, e) }
        })
    }

    pub fn get_holds(snap: &str) -> Result<Vec<String>, ZfsError> {
        init()?;
        let s = cstr(snap)?;
        let mut raw: *mut nvlist_t = std::ptr::null_mut();
        // SAFETY: s is NUL-terminated and outlives the call; raw is a valid out-pointer.
        let rc = unsafe { lzc_get_holds(s.as_ptr(), &mut raw) };
        let nvl = OwnedNv(raw);
        if rc != 0 {
            return Err(errno_err(snap, rc));
        }
        Ok(nvl.iter().map(|(_, name)| name).collect())
    }

    pub fn destroy_snaps(snaps: &[String]) -> Result<Vec<(String, ZfsError)>, ZfsError> {
        init()?;
        let mut s = Nv::new();
        for n in snaps {
            s.add_boolean(n)?;
        }
        // SAFETY: s is live for the call; defer = 0 destroys immediately or fails.
        with_errlist(&snaps.join(" "), |e| unsafe { lzc_destroy_snaps(s.0, 0, e) })
    }

    pub fn destroy_snaps_atomic(snaps: &[String]) -> Result<(), ZfsError> {
        if snaps.is_empty() {
            return Ok(());
        }
        first_error(destroy_snaps(snaps))
    }

    pub fn bookmark(snap: &str, bookmark: &str) -> Result<(), ZfsError> {
        init()?;
        let mut b = Nv::new();
        b.add_string(bookmark, snap)?;
        // SAFETY: b is live for the call.
        first_error(with_errlist(bookmark, |e| unsafe { lzc_bookmark(b.0, e) }))
    }

    pub fn destroy_bookmarks(bookmarks: &[String]) -> Result<(), ZfsError> {
        init()?;
        let mut b = Nv::new();
        for n in bookmarks {
            b.add_boolean(n)?;
        }
        // SAFETY: b is live for the call.
        first_error(with_errlist(&bookmarks.join(" "), |e| unsafe { lzc_destroy_bookmarks(b.0, e) }))
    }

    pub fn destroy(fs: &str) -> Result<(), ZfsError> {
        init()?;
        let n = cstr(fs)?;
        // SAFETY: n is NUL-terminated and outlives the call.
        let rc = unsafe { lzc_destroy(n.as_ptr()) };
        if rc != 0 {
            return Err(errno_err(fs, rc));
        }
        Ok(())
    }

    pub fn clone(target_ds: &str, origin_snap: &str) -> Result<(), ZfsError> {
        init()?;
        let fs = cstr(target_ds)?;
        let orig = cstr(origin_snap)?;
        // SAFETY: `fs` and `orig` are NUL-terminated and outlive the call; OpenZFS `lzc_clone`
        // accepts NULL for `props` when no kernel-typed nvlist properties are passed.
        let rc = unsafe { lzc_clone(fs.as_ptr(), orig.as_ptr(), std::ptr::null_mut()) };
        if rc != 0 {
            return Err(errno_err(target_ds, rc));
        }
        Ok(())
    }

    pub fn rollback(ds: &str) -> Result<(), ZfsError> {
        init()?;
        let fs = cstr(ds)?;
        // ZFS_MAX_DATASET_NAME_LEN is 256 bytes (including NUL).
        let mut snapbuf = [0 as std::ffi::c_char; 256];
        // SAFETY: `fs` is NUL-terminated and outlives the call; `snapbuf` is a writable buffer
        // of length `snapbuf.len()` valid for the call's duration.
        let rc = unsafe { lzc_rollback(fs.as_ptr(), snapbuf.as_mut_ptr(), snapbuf.len() as c_int) };
        if rc != 0 {
            return Err(errno_err(ds, rc));
        }
        Ok(())
    }

    pub fn send(
        snap: &str,
        from: Option<&str>,
        flags: SendFlags,
        resume: Option<(u64, u64)>,
        out: &OwnedFd,
    ) -> Result<(), ZfsError> {
        init()?;
        let s = cstr(snap)?;
        let f = from.map(cstr).transpose()?;
        let mut fl = 0;
        if flags.embed {
            fl |= LZC_SEND_FLAG_EMBED_DATA;
        }
        if flags.large_block {
            fl |= LZC_SEND_FLAG_LARGE_BLOCK;
        }
        if flags.compress {
            fl |= LZC_SEND_FLAG_COMPRESS;
        }
        if flags.raw {
            fl |= LZC_SEND_FLAG_RAW;
        }
        let (obj, off) = resume.unwrap_or((0, 0));
        // SAFETY: s and f are NUL-terminated and outlive the call; out is an open
        // descriptor borrowed for the call's duration.
        let rc = unsafe {
            lzc_send_resume(
                s.as_ptr(),
                f.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
                out.as_raw_fd(),
                fl,
                obj,
                off,
            )
        };
        if rc != 0 {
            return Err(errno_err(&format!("send {snap}"), rc));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use rustix::io::Errno;

        fn make_errlist(entries: &[(&str, i32)]) -> *mut nvlist_t {
            // SAFETY: fnvlist_alloc aborts on OOM and returns a fresh nvlist owned by the caller
            // (adopted and freed by OwnedNv inside run_errlist_with).
            let nvl = unsafe { fnvlist_alloc() };
            for &(name, err) in entries {
                let c = CString::new(name).unwrap();
                // SAFETY: `nvl` is a live nvlist and `c` is NUL-terminated for the call duration.
                unsafe { fnvlist_add_int32(nvl, c.as_ptr(), err) };
            }
            nvl
        }

        #[test]
        fn release_treats_esrch_and_enoent_as_ok_without_altering_other_callers() {
            let esrch = Errno::SRCH.raw_os_error();
            let enoent = Errno::NOENT.raw_os_error();
            let eacces = Errno::ACCESS.raw_os_error();
            let snap = "tank/ds@s1";
            let one = [snap.to_string()];

            // Top-level rc without errlist.
            assert!(finish_release_many(&one, |_, _| esrch).is_ok());
            assert!(finish_release_many(&one, |_, _| enoent).is_ok());
            assert!(matches!(finish_release_many(&one, |_, _| eacces), Err(ZfsError::Failed(_))));

            // Per-entry errlist (with matching top-level rc and with rc=0).
            for top_rc in [esrch, 0] {
                assert!(
                    finish_release_many(&one, |_, e| {
                        // SAFETY: `e` is the valid out-pointer passed by `run_errlist_with`.
                        unsafe { *e = make_errlist(&[(snap, esrch)]) };
                        top_rc
                    })
                    .is_ok()
                );
            }
            assert!(
                finish_release_many(&one, |_, e| {
                    // SAFETY: `e` is the valid out-pointer passed by `run_errlist_with`.
                    unsafe { *e = make_errlist(&[(snap, enoent)]) };
                    enoent
                })
                .is_ok()
            );
            assert!(matches!(
                finish_release_many(&one, |_, e| {
                    // SAFETY: `e` is the valid out-pointer passed by `run_errlist_with`.
                    unsafe { *e = make_errlist(&[(snap, esrch), ("tank/ds@s2", eacces)]) };
                    eacces
                }),
                Err(ZfsError::Failed(_))
            ));

            // Non-release callers keep treating ESRCH as ZfsError::Failed (not NotFound).
            assert!(matches!(first_error(with_errlist(snap, |_| esrch)), Err(ZfsError::Failed(_))));
            assert!(matches!(
                first_error(with_errlist(snap, |e| {
                    // SAFETY: `e` is the valid out-pointer passed by `run_errlist_with`.
                    unsafe { *e = make_errlist(&[(snap, esrch)]) };
                    esrch
                })),
                Err(ZfsError::Failed(_))
            ));
        }

        #[test]
        fn hold_many_and_release_many_handle_partial_batch_errors() {
            let eexist = Errno::EXIST.raw_os_error();
            let enoent = Errno::NOENT.raw_os_error();
            let eacces = Errno::ACCESS.raw_os_error();

            // `lzc_hold` aborts the whole batch on first EEXIST; retry must strip it and hold the rest.
            let snaps = vec!["tank/d@s".to_string(), "tank/d/p1@s".to_string(), "tank/d/p2@s".to_string()];
            let mut hold_batches: Vec<Vec<String>> = Vec::new();
            finish_hold_many(&snaps, |batch, e| {
                hold_batches.push(batch.iter().map(|s| (*s).to_string()).collect());
                if batch.contains(&"tank/d@s") {
                    // SAFETY: `e` is the valid out-pointer passed by `run_errlist_with`.
                    unsafe { *e = make_errlist(&[("tank/d@s", eexist)]) };
                    eexist
                } else {
                    0
                }
            })
            .unwrap();
            assert_eq!(
                hold_batches,
                vec![vec!["tank/d@s", "tank/d/p1@s", "tank/d/p2@s"], vec!["tank/d/p1@s", "tank/d/p2@s"],]
            );

            // ENOENT in `lzc_hold` errlist (even with rc=0) must propagate as NotFound.
            assert!(matches!(
                finish_hold_many(&snaps, |_, e| {
                    // SAFETY: `e` is the valid out-pointer passed by `run_errlist_with`.
                    unsafe { *e = make_errlist(&[("tank/d/p2@s", enoent)]) };
                    0
                }),
                Err(ZfsError::NotFound(_))
            ));

            // `lzc_release` with rc=0 and missing-tag `<snap>#<tag>` ENOENT already synced the rest.
            let mut rel_calls = 0usize;
            finish_release_many(&snaps[..2], |_, e| {
                rel_calls += 1;
                // SAFETY: `e` is the valid out-pointer passed by `run_errlist_with`.
                unsafe { *e = make_errlist(&[("tank/d@s#strata-base", enoent)]) };
                0
            })
            .unwrap();
            assert_eq!(rel_calls, 1);

            // Top-level ENOENT with empty errlist (`zfs_secpolicy_release` on a vanished parent dataset)
            // falls back per snapshot so live holds are still released.
            let mut secpolicy_batches: Vec<Vec<String>> = Vec::new();
            finish_release_many(&snaps[..2], |batch, _| {
                secpolicy_batches.push(batch.iter().map(|s| (*s).to_string()).collect());
                if batch.contains(&"tank/d@s") { enoent } else { 0 }
            })
            .unwrap();
            assert_eq!(secpolicy_batches, vec![vec!["tank/d@s", "tank/d/p1@s"], vec!["tank/d@s"], vec!["tank/d/p1@s"]]);

            // Non-NotFound error during fallback propagates.
            assert!(matches!(
                finish_release_many(&snaps[..2], |batch, _| {
                    if batch.contains(&"tank/d@s") { enoent } else { eacces }
                }),
                Err(ZfsError::Failed(_))
            ));
        }
    }
}

#[cfg(not(feature = "lzc"))]
mod imp {
    use crate::{SendFlags, ZfsError};
    use std::os::fd::OwnedFd;

    pub fn snapshot(snaps: &[String], _: &[(&str, &str)]) -> Result<(), ZfsError> {
        if snaps.is_empty() {
            return Ok(());
        }
        Err(ZfsError::Unsupported)
    }
    pub fn hold(_: &str, _: &str) -> Result<(), ZfsError> {
        Err(ZfsError::Unsupported)
    }
    pub fn hold_many(snaps: &[String], _: &str) -> Result<(), ZfsError> {
        if snaps.is_empty() {
            return Ok(());
        }
        Err(ZfsError::Unsupported)
    }
    pub fn release(_: &str, _: &str) -> Result<(), ZfsError> {
        Err(ZfsError::Unsupported)
    }
    pub fn release_many(snaps: &[String], _: &str) -> Result<(), ZfsError> {
        if snaps.is_empty() {
            return Ok(());
        }
        Err(ZfsError::Unsupported)
    }
    pub fn get_holds(_: &str) -> Result<Vec<String>, ZfsError> {
        Err(ZfsError::Unsupported)
    }
    pub fn destroy_snaps(_: &[String]) -> Result<Vec<(String, ZfsError)>, ZfsError> {
        Err(ZfsError::Unsupported)
    }
    pub fn destroy_snaps_atomic(_: &[String]) -> Result<(), ZfsError> {
        Err(ZfsError::Unsupported)
    }
    pub fn bookmark(_: &str, _: &str) -> Result<(), ZfsError> {
        Err(ZfsError::Unsupported)
    }
    pub fn destroy_bookmarks(_: &[String]) -> Result<(), ZfsError> {
        Err(ZfsError::Unsupported)
    }
    pub fn destroy(_: &str) -> Result<(), ZfsError> {
        Err(ZfsError::Unsupported)
    }
    pub fn clone(_: &str, _: &str) -> Result<(), ZfsError> {
        Err(ZfsError::Unsupported)
    }
    pub fn rollback(_: &str) -> Result<(), ZfsError> {
        Err(ZfsError::Unsupported)
    }
    pub fn send(_: &str, _: Option<&str>, _: SendFlags, _: Option<(u64, u64)>, _: &OwnedFd) -> Result<(), ZfsError> {
        Err(ZfsError::Unsupported)
    }
}

pub use imp::*;
