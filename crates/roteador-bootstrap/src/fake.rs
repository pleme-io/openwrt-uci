use crate::device::{Device, DeviceError, Probe, ServiceState};
use crate::layout::Artifact;
use crate::sha256;
use std::collections::BTreeMap;

#[derive(Debug, Default, Clone)]
pub struct FakeDevice {
    pub files: BTreeMap<String, Vec<u8>>,
    pub modes: BTreeMap<String, String>,
    pub enabled: bool,
    pub running: bool,
    pub broken_binaries: Vec<Vec<u8>>,
    pub unreachable: bool,
    pub ops: Vec<String>,
}

impl FakeDevice {
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_file(mut self, artifact: Artifact, bytes: &[u8]) -> Self {
        self.files
            .insert(artifact.path().to_owned(), bytes.to_vec());
        self.modes
            .insert(artifact.path().to_owned(), artifact.mode().to_owned());
        self
    }

    #[must_use]
    pub fn serving(mut self) -> Self {
        self.enabled = true;
        self.running = true;
        self
    }

    #[must_use]
    pub fn file(&self, path: &str) -> Option<&[u8]> {
        self.files.get(path).map(Vec::as_slice)
    }

    #[must_use]
    pub fn mutations(&self) -> Vec<&str> {
        self.ops
            .iter()
            .map(String::as_str)
            .filter(|op| !op.starts_with("hash ") && *op != "service" && *op != "probe")
            .collect()
    }

    fn reach(&mut self, op: String) -> Result<(), DeviceError> {
        self.ops.push(op);
        if self.unreachable {
            return Err(DeviceError::Unreachable("fake device is down".to_owned()));
        }
        Ok(())
    }

    fn has(&self, artifact: Artifact) -> bool {
        self.files.contains_key(artifact.path())
    }
}

impl Device for FakeDevice {
    fn hash(&mut self, path: &'static str) -> Result<Option<String>, DeviceError> {
        self.reach(format!("hash {path}"))?;
        Ok(self.files.get(path).map(|b| sha256::hex(b)))
    }

    fn service(&mut self) -> Result<ServiceState, DeviceError> {
        self.reach("service".to_owned())?;
        let present = self.has(Artifact::InitScript);
        Ok(ServiceState {
            enabled: present && self.enabled,
            running: present && self.running,
        })
    }

    fn probe(&mut self) -> Result<Probe, DeviceError> {
        self.reach("probe".to_owned())?;
        let up = self.running
            && self
                .file(Artifact::Binary.path())
                .is_some_and(|b| !self.broken_binaries.iter().any(|x| x == b))
            && self.has(Artifact::Facade)
            && self.has(Artifact::InitScript);
        Ok(if up {
            Probe::Answering { packages: 3 }
        } else {
            Probe::Silent("connection refused".to_owned())
        })
    }

    fn prepare(&mut self) -> Result<(), DeviceError> {
        self.reach("prepare".to_owned())
    }

    fn stage(&mut self, artifact: Artifact, bytes: &[u8]) -> Result<(), DeviceError> {
        self.reach(format!("stage {}", artifact.name()))?;
        self.files
            .insert(artifact.staged().to_owned(), bytes.to_vec());
        Ok(())
    }

    fn keep_previous(&mut self, artifact: Artifact) -> Result<(), DeviceError> {
        let op = format!("keep-previous {}", artifact.name());
        self.reach(op.clone())?;
        let current =
            self.files
                .get(artifact.path())
                .cloned()
                .ok_or_else(|| DeviceError::Failed {
                    op,
                    detail: "nothing to keep".to_owned(),
                })?;
        self.files.insert(artifact.previous().to_owned(), current);
        Ok(())
    }

    fn restore_previous(&mut self, artifact: Artifact) -> Result<(), DeviceError> {
        let op = format!("restore-previous {}", artifact.name());
        self.reach(op.clone())?;
        let previous = self
            .files
            .get(artifact.previous())
            .cloned()
            .ok_or_else(|| DeviceError::Failed {
                op,
                detail: "no previous copy".to_owned(),
            })?;
        self.files.insert(artifact.path().to_owned(), previous);
        Ok(())
    }

    fn commit(&mut self, artifact: Artifact) -> Result<(), DeviceError> {
        self.reach(format!("commit {}", artifact.name()))?;
        let staged = self
            .files
            .remove(artifact.staged())
            .ok_or_else(|| DeviceError::Failed {
                op: format!("commit {}", artifact.name()),
                detail: "nothing staged".to_owned(),
            })?;
        self.files.insert(artifact.path().to_owned(), staged);
        self.modes
            .insert(artifact.path().to_owned(), artifact.mode().to_owned());
        Ok(())
    }

    fn enable(&mut self) -> Result<(), DeviceError> {
        self.reach("enable".to_owned())?;
        if !self.has(Artifact::InitScript) {
            return Err(DeviceError::Failed {
                op: "enable".to_owned(),
                detail: "no init script".to_owned(),
            });
        }
        self.enabled = true;
        Ok(())
    }

    fn restart(&mut self) -> Result<(), DeviceError> {
        self.reach("restart".to_owned())?;
        if !self.has(Artifact::InitScript) {
            return Err(DeviceError::Failed {
                op: "restart".to_owned(),
                detail: "no init script".to_owned(),
            });
        }
        self.running = true;
        Ok(())
    }
}
