#![forbid(unsafe_code)]
#![allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]

pub mod device;
pub mod fake;
pub mod layout;
pub mod reconcile;
pub mod sha256;
pub mod ssh;

pub use device::{Device, DeviceError, Probe, ServiceState};
pub use layout::Artifact;
pub use reconcile::{Action, Desired, Mode, Receipt, Settle, Verdict, run};
