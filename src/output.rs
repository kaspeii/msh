//! Fallible stdout for commands that may be used in a pipeline.

use crate::Result;
use std::{error::Error, fmt, io};

/// The reader intentionally closed the stdout pipe before the command finished.
#[derive(Debug)]
pub(crate) struct Closed;

impl fmt::Display for Closed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("stdout pipe closed")
    }
}

impl Error for Closed {}

/// Distinguishes stdout closure from other I/O failures, including SSH pipes.
pub(crate) fn checked(result: io::Result<()>) -> Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Err(Closed.into()),
        other => other.map_err(Into::into),
    }
}

macro_rules! out {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        $crate::output::checked(write!(std::io::stdout().lock(), $($arg)*))
    }};
}

macro_rules! outln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        $crate::output::checked(writeln!(std::io::stdout().lock(), $($arg)*))
    }};
}

pub(crate) use {out, outln};
