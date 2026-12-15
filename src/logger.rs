use crate::config_file::PanierConfig;
use std::io::IsTerminal;
use std::sync::OnceLock;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::reload::{self, Handle};
use tracing_subscriber::util::SubscriberInitExt;

static LOG_LEVEL_HANDLE: OnceLock<Handle<LevelFilter, tracing_subscriber::Registry>> =
    OnceLock::new();

pub fn initialize_default_logger() {
    let (filter, handle) = reload::Layer::new(LevelFilter::INFO);
    let _ = LOG_LEVEL_HANDLE.set(handle);

    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(std::io::stderr().is_terminal()),
        )
        .init();
}

pub fn set_loglevel_by_config(config: &PanierConfig) {
    if let Some(handle) = LOG_LEVEL_HANDLE.get() {
        let _ = handle.modify(|filter| *filter = LevelFilter::from(config.log_level));
    }
}
