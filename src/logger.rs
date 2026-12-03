use crate::config_file::PanierConfig;
use log::LevelFilter;
use simplelog::{ColorChoice, CombinedLogger, Config, TermLogger, TerminalMode};

pub fn initialize_default_logger() {
    CombinedLogger::init(vec![TermLogger::new(
        LevelFilter::Trace,
        Config::default(),
        TerminalMode::Stderr,
        ColorChoice::Auto,
    )])
    .unwrap();
    log::set_max_level(LevelFilter::Trace);
}

pub fn set_loglevel_by_config(config: &PanierConfig) {
    log::set_max_level(config.log_level)
}
