use std::fmt;

#[derive(Debug, Clone)]
pub enum ScanError {
    /// The scanning mechanism needs elevated privileges.
    AccessDenied(String),
    /// The path/volume is not supported by this engine (e.g. not NTFS).
    Unsupported(String),
    /// Low level I/O failure.
    Io(String),
    /// Generic error with a user-facing message.
    Message(String),
    /// The user interrupted the operation (Ctrl+C).
    Cancelled,
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::AccessDenied(s) => write!(f, "{}", s),
            ScanError::Unsupported(s) => write!(f, "{}", s),
            ScanError::Io(s) => write!(f, "{}", s),
            ScanError::Message(s) => write!(f, "{}", s),
            ScanError::Cancelled => write!(f, "cancelled"),
        }
    }
}

impl std::error::Error for ScanError {}
