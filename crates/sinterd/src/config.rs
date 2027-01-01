//! Optional administrator settings. Keep these separate from generated digest rules.
use serde::Deserialize;
use sinter_policy::Mode;
use std::{io, path::Path};

const SETTINGS: &str = "/etc/sinter/config.toml";

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub client: Client,
    pub policy: Policy,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub mode: Mode,
}

impl Default for Client {
    fn default() -> Self {
        Self {
            mode: Mode::Standalone,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub require_trusted_publisher: bool,
}

impl Config {
    pub fn load() -> io::Result<Self> {
        match crate::rules::protected(Path::new(SETTINGS)) {
            Ok(text) => toml::from_str(&text).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("{SETTINGS}: {e}"))
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_preserve_standalone_and_the_example_is_valid() {
        let config: Config =
            toml::from_str(include_str!("../../../packaging/config.toml.example")).unwrap();
        for settings in [config, Config::default()] {
            assert_eq!(settings.client.mode, Mode::Standalone);
            assert!(!settings.policy.require_trusted_publisher);
        }
    }

    #[test]
    fn publisher_requirement_is_independent_of_mode() {
        for (name, mode) in [
            ("standalone", Mode::Standalone),
            ("monitor", Mode::Monitor),
            ("lockdown", Mode::Lockdown),
        ] {
            let settings: Config = toml::from_str(&format!(
                "[client]\nmode='{name}'\n[policy]\nrequire_trusted_publisher=true"
            ))
            .unwrap();
            assert_eq!(settings.client.mode, mode);
            assert!(settings.policy.require_trusted_publisher);
        }
        for bad in [
            "[client]\nmode='interactive'",
            "[policy]\nrequire_trusted_publisher='true'",
            "[policy]\nrequire_trusted_publishers=true",
            "mode='lockdown'",
        ] {
            assert!(toml::from_str::<Config>(bad).is_err());
        }
    }
}
