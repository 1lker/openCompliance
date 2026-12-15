//! How the server treats a connector's settings when it starts: a connector whose settings are
//! refused stays off, the reason goes to the log, and the server and every other connector start.

use std::{
    collections::HashMap,
    fmt::Display,
    sync::{LazyLock, PoisonError, RwLock},
};

/// The message of the log line for a refused connector. Its `connector` and `reason` fields say
/// which connector and why.
const REFUSED: &str = "Connector is off because its settings were refused; the server and the other connectors keep running";

/// The connector's settings when they are set and valid. `None` when they are not set, and also
/// when they are refused: then a warning names the connector and the reason. Every loader names
/// the setting and what is wrong without its value, so the reason holds no secret.
pub fn enabled_or_off<T, E: Display>(
    connector: &'static str,
    loaded: Result<Option<T>, E>,
) -> Option<T> {
    match loaded {
        Ok(config) => config,
        Err(error) => {
            tracing::warn!(connector, reason = %error, "{REFUSED}");
            REFUSALS
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(connector, error.to_string());
            None
        }
    }
}

/// Why each connector the server refused at its last start is off, by the name `enabled_or_off`
/// was given. The reason names the setting and what is wrong, never its value.
static REFUSALS: LazyLock<RwLock<HashMap<&'static str, String>>> = LazyLock::new(Default::default);

/// Why `connector` was refused at the last start, if it was.
pub fn refusal(connector: &str) -> Option<String> {
    REFUSALS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(connector)
        .cloned()
}

/// Forgets every refusal; the server calls this before it loads the connectors again.
pub fn clear_refusals() {
    REFUSALS
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Write},
        sync::{Arc, Mutex},
    };

    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    #[derive(Clone, Default)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for LogBuffer {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn logged<T>(run: impl FnOnce() -> T) -> (T, String) {
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buffer.clone())
            .with_ansi(false)
            .finish();
        let result = tracing::subscriber::with_default(subscriber, run);
        let log = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        (result, log)
    }

    #[test]
    fn a_refused_connector_is_off_and_the_log_names_it_and_the_setting() {
        let (config, log) = logged(|| {
            enabled_or_off::<u8, _>(
                "Supabase",
                Err(io::Error::other(
                    "OPEN_COMPLIANCE_SUPABASE_ORG_SLUG must be a non-empty organization slug",
                )),
            )
        });
        assert_eq!(config, None);
        assert!(log.contains("WARN"), "{log}");
        assert!(log.contains(REFUSED), "{log}");
        assert!(log.contains("connector=\"Supabase\""), "{log}");
        assert!(
            log.contains("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG must be a non-empty"),
            "{log}"
        );
    }

    #[test]
    fn a_connector_that_is_set_or_absent_loads_without_a_log_line() {
        let (set, log) = logged(|| enabled_or_off::<u8, io::Error>("Vercel", Ok(Some(7))));
        assert_eq!(set, Some(7));
        assert_eq!(log, "");
        let (absent, log) = logged(|| enabled_or_off::<u8, io::Error>("Vercel", Ok(None)));
        assert_eq!(absent, None);
        assert_eq!(log, "");
    }
}
