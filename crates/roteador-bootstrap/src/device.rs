use crate::layout::Artifact;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceError {
    Unreachable(String),
    Failed { op: String, detail: String },
}

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable(d) => write!(f, "device unreachable: {d}"),
            Self::Failed { op, detail } => write!(f, "{op} failed: {detail}"),
        }
    }
}

impl std::error::Error for DeviceError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceState {
    pub enabled: bool,
    pub running: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    Answering { packages: usize },
    Silent(String),
}

impl Probe {
    #[must_use]
    pub fn answering(&self) -> bool {
        matches!(self, Self::Answering { .. })
    }
}

pub trait Device {
    fn hash(&mut self, path: &'static str) -> Result<Option<String>, DeviceError>;
    fn service(&mut self) -> Result<ServiceState, DeviceError>;
    fn probe(&mut self) -> Result<Probe, DeviceError>;
    fn prepare(&mut self) -> Result<(), DeviceError>;
    fn stage(&mut self, artifact: Artifact, bytes: &[u8]) -> Result<(), DeviceError>;
    fn keep_previous(&mut self, artifact: Artifact) -> Result<(), DeviceError>;
    fn restore_previous(&mut self, artifact: Artifact) -> Result<(), DeviceError>;
    fn commit(&mut self, artifact: Artifact) -> Result<(), DeviceError>;
    fn enable(&mut self) -> Result<(), DeviceError>;
    fn restart(&mut self) -> Result<(), DeviceError>;
}
