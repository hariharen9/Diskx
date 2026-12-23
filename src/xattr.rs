//! Small read-only Unix extended-attribute helpers shared by origin and file forensics.

/// Maximum xattr payload we read (defensive cap against huge/foreign attributes).
#[cfg(any(target_os = "macos", target_os = "linux"))]
const MAX_XATTR_BYTES: isize = 1024 * 1024;

/// Read a single extended attribute (no-follow) on macOS or Linux.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn read_xattr(path: &std::path::Path, name: &str) -> Option<Vec<u8>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let cname = CString::new(name).ok()?;
    #[cfg(target_os = "macos")]
    let size = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    #[cfg(target_os = "linux")]
    let size = unsafe { libc::lgetxattr(cpath.as_ptr(), cname.as_ptr(), std::ptr::null_mut(), 0) };
    if size <= 0 || size > MAX_XATTR_BYTES {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    #[cfg(target_os = "macos")]
    let got = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    #[cfg(target_os = "linux")]
    let got = unsafe {
        libc::lgetxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if got <= 0 {
        return None;
    }
    buf.truncate(got as usize);
    Some(buf)
}

/// Read a UTF-8-ish xattr string and trim surrounding NUL/whitespace.
#[cfg(target_os = "linux")]
pub fn read_xattr_string(path: &std::path::Path, name: &str) -> Option<String> {
    let bytes = read_xattr(path, name)?;
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}
