pub const DIR: &str = "/usr/libexec/roteador";
pub const SERVICE: &str = "/etc/init.d/roteador-adapter";
pub const LOOPBACK_CONFIGS: &str = "http://127.0.0.1:9797/uci/configs";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Artifact {
    Binary,
    Facade,
    InitScript,
}

impl Artifact {
    pub const ALL: [Self; 3] = [Self::Binary, Self::Facade, Self::InitScript];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::Facade => "facade",
            Self::InitScript => "init-script",
        }
    }

    #[must_use]
    pub fn path(self) -> &'static str {
        match self {
            Self::Binary => "/usr/libexec/roteador/ubus-http",
            Self::Facade => "/usr/libexec/roteador/facade.openapi.json",
            Self::InitScript => SERVICE,
        }
    }

    #[must_use]
    pub fn staged(self) -> &'static str {
        match self {
            Self::Binary => "/usr/libexec/roteador/.ubus-http.new",
            Self::Facade => "/usr/libexec/roteador/.facade.openapi.json.new",
            Self::InitScript => "/etc/init.d/.roteador-adapter.new",
        }
    }

    #[must_use]
    pub fn previous(self) -> &'static str {
        match self {
            Self::Binary => "/usr/libexec/roteador/ubus-http.prev",
            Self::Facade => "/usr/libexec/roteador/facade.openapi.json.prev",
            Self::InitScript => "/usr/libexec/roteador/roteador-adapter.prev",
        }
    }

    #[must_use]
    pub fn mode(self) -> &'static str {
        match self {
            Self::Binary | Self::InitScript => "755",
            Self::Facade => "644",
        }
    }
}
