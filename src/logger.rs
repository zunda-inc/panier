use crate::config_file::PanierConfig;
use std::io::IsTerminal;
use std::sync::OnceLock;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::reload::{self, Handle};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry};

type BoxedLayer = Box<dyn Layer<Registry> + Send + Sync>;

static LOGGER_HANDLE: OnceLock<Handle<BoxedLayer, Registry>> = OnceLock::new();

pub fn initialize_default_logger() {
    let (layer, handle) = reload::Layer::new(build_layer(LevelFilter::INFO, false));
    let _ = LOGGER_HANDLE.set(handle);

    tracing_subscriber::registry().with(layer).init();
}

pub fn build_layer(log_level: LevelFilter, use_json: bool) -> BoxedLayer {
    // The level is composed with `and_then`, not `with_filter`: a `Filtered` layer is given its
    // filter ID when the subscriber is built, so one swapped in through the reload handle has none.
    if use_json {
        return tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .json()
            .and_then(log_level)
            .boxed();
    }

    tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .and_then(log_level)
        .boxed()
}

pub fn set_logger_config_by_panier_config(config: &PanierConfig) {
    if let Some(handle) = LOGGER_HANDLE.get() {
        let _ = handle.modify(|layer| *layer = build_layer(config.log_level, config.json_log));
    }
}
