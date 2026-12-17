//! Installation policy comes only from the process environment. Connector settings saved by
//! a workspace administrator must never be able to enable hosting or choose the key file.
use std::{env, io};

use crate::{config, notifications};

const MODE: &str = "OPEN_COMPLIANCE_DEPLOYMENT_MODE";
const SIGNUP: &str = "OPEN_COMPLIANCE_WORKSPACE_SIGNUP";
const SIGNUP_MAIL_LIMIT: &str = "OPEN_COMPLIANCE_SIGNUP_CONFIRMATION_EMAILS_PER_HOUR";
const KEY_FILE: &str = "OPEN_COMPLIANCE_PLATFORM_KEY_FILE";

pub(crate) struct Settings {
    pub(crate) mode: &'static str,
    pub(crate) signup: &'static str,
    signup_set: bool,
}

impl Settings {
    // Only fixed labels reach diagnostics, even for a non-Unicode or misspelled value.
    pub(crate) fn read() -> Self {
        let signup = env::var_os(SIGNUP);
        Self {
            mode: match env::var(MODE).as_deref() {
                Err(env::VarError::NotPresent) | Ok("single") => "single",
                Ok("multi") => "multi",
                _ => "invalid",
            },
            signup: match signup.as_deref().and_then(|s| s.to_str()) {
                None if signup.is_none() => "invite",
                Some("invite") => "invite",
                Some("approval") => "approval",
                Some("open") => "open",
                _ => "invalid",
            },
            signup_set: signup.is_some(),
        }
    }

    pub(crate) fn signup_mail_limit(&self) -> io::Result<u32> {
        let default = open_compliance_core::signin_throttle::DEFAULT_SIGNUP_MAIL_PER_HOUR;
        if self.mode != "multi" || self.signup == "invite" {
            return Ok(default);
        }
        match env::var(SIGNUP_MAIL_LIMIT) {
            Err(env::VarError::NotPresent) => Ok(default),
            Ok(value) => value
                .parse::<u32>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| config::invalid(SIGNUP_MAIL_LIMIT)),
            Err(_) => Err(config::invalid(SIGNUP_MAIL_LIMIT)),
        }
    }

    pub(crate) fn validate(&self) -> io::Result<Option<open_compliance_core::platform::Platform>> {
        match self.mode {
            "single" if self.signup_set => {
                return Err(config::invalid_setting(SIGNUP, "requires multi mode"));
            }
            "single" => return Ok(None),
            "multi" => (),
            _ => return Err(config::invalid(MODE)),
        }
        if self.signup == "invalid" {
            return Err(config::invalid(SIGNUP));
        }
        self.signup_mail_limit()?;
        let path = env::var(KEY_FILE).map_err(|_| config::invalid(KEY_FILE))?;
        if !std::fs::metadata(&path).is_ok_and(|file| file.is_file() && file.len() <= 258) {
            return Err(config::invalid(KEY_FILE));
        }
        let key = config::secret_file_wiped(&|_| Some(path.clone()), KEY_FILE)?;
        if !(32..=256).contains(&key.len()) || !key.as_bytes().iter().all(u8::is_ascii_graphic) {
            return Err(config::invalid(KEY_FILE));
        }
        if self.signup != "invite"
            && notifications::config::configure_runtime_with(&config::setting, "", None)?
                .smtp
                .is_none()
        {
            return Err(config::invalid_setting(SIGNUP, "requires outgoing email"));
        }
        Ok(Some(open_compliance_core::platform::Platform::new(
            key.as_str(),
            open_compliance_core::signin_throttle::configure()?,
        )))
    }
}
