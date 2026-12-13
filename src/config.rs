// settings.json in the config dir, 0600 on unix. The api key is only kept
// with "remember me". Step-up passwords are never written here.

use crate::api::{DEFAULT_BASE_URL, KeyKind};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Settings {
    pub base_url: String,
    pub kind: KeyKind,
    pub dark: bool,
    pub seed: [u8; 3],
    pub remember: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub api_key: String,
    /// folder exports go to, "~/..." allowed
    pub export_dir: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_BASE_URL.into(),
            kind: KeyKind::User,
            dark: true,
            seed: [0xE6, 0x51, 0x00],
            remember: false,
            api_key: String::new(),
            export_dir: "~/Downloads".into(),
        }
    }
}

pub fn dir() -> Option<PathBuf> {
    directories::ProjectDirs::from("co", "1claw", "scan-desk").map(|d| d.config_dir().to_path_buf())
}

/// writes a file only the owner can read
pub fn write_private(p: &Path, s: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(p)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(s.as_bytes())
    }
    #[cfg(not(unix))]
    std::fs::write(p, s)
}

#[cfg_attr(not(feature = "gui"), allow(dead_code))]
/// "~/x" -> home/x, for paths typed into the app
pub fn expand(p: &str) -> PathBuf {
    let p = p.trim();
    match (p.strip_prefix("~/"), directories::BaseDirs::new()) {
        (Some(rest), Some(b)) => b.home_dir().join(rest),
        _ => PathBuf::from(p),
    }
}

#[cfg_attr(not(feature = "gui"), allow(dead_code))]
/// home/x -> "~/x", so paths shown in the app don't spell out the home dir
pub fn tilde(p: &Path) -> String {
    if let Some(b) = directories::BaseDirs::new()
        && let Ok(rest) = p.strip_prefix(b.home_dir())
    {
        return format!("~/{}", rest.display());
    }
    p.display().to_string()
}

impl Settings {
    pub fn load() -> Self {
        dir()
            .and_then(|d| std::fs::read_to_string(d.join("settings.json")).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    #[cfg_attr(not(feature = "gui"), allow(dead_code))]
    pub fn save(&self) {
        let Some(d) = dir() else { return };
        let _ = std::fs::create_dir_all(&d);
        if let Ok(s) = serde_json::to_string_pretty(self) {
            let _ = write_private(&d.join("settings.json"), &s);
        }
    }

    pub fn base_url(&self) -> String {
        std::env::var("ONECLAW_BASE_URL").ok().filter(|u| !u.trim().is_empty()).unwrap_or_else(|| self.base_url.trim().to_string())
    }
}
