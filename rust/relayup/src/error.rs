use std::fmt;

#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    None = 0,
    Network = 1,
    HttpStatus = 2,
    HashMismatch = 3,
    SignatureInvalid = 4,
    DiskFull = 5,
    PermissionDenied = 6,
    FileLocked = 7,
    Timeout = 8,
    Cancelled = 9,
    DowngradeRejected = 10,
    InvalidManifest = 11,
    InvalidJournal = 12,
    InvalidState = 13,
    NotFound = 14,
    AlreadyRunning = 15,
    Unsupported = 16,
    Internal = 17,
    InvalidPatch = 18,
}

impl ErrorCode {
    pub(crate) fn from_raw(value: i32) -> Self {
        match value {
            0 => Self::None,
            1 => Self::Network,
            2 => Self::HttpStatus,
            3 => Self::HashMismatch,
            4 => Self::SignatureInvalid,
            5 => Self::DiskFull,
            6 => Self::PermissionDenied,
            7 => Self::FileLocked,
            8 => Self::Timeout,
            9 => Self::Cancelled,
            10 => Self::DowngradeRejected,
            11 => Self::InvalidManifest,
            12 => Self::InvalidJournal,
            13 => Self::InvalidState,
            14 => Self::NotFound,
            15 => Self::AlreadyRunning,
            16 => Self::Unsupported,
            18 => Self::InvalidPatch,
            _ => Self::Internal,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Error {
    pub code: ErrorCode,
    pub message: String,
    pub stage: String,
    pub retryable: bool,
    pub sys_error: i32,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.stage.is_empty() {
            write!(f, "[{:?}] {}", self.code, self.message)
        } else {
            write!(f, "[{:?}/{}] {}", self.code, self.stage, self.message)
        }
    }
}

impl std::error::Error for Error {}
