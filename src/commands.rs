use clap::Parser;
use clap::builder::{PossibleValuesParser, TypedValueParser};
use tracing::level_filters::LevelFilter;

#[derive(Parser, Debug)]
#[command(
    about = "Simple secure web proxy server.",
    long_about= None,
    version,
    about
)]
pub struct PanierCommands {
    /// Path of the configuration file
    #[arg(short, long, env = "PANIER_CONFIG", default_value = "panier.yml")]
    pub config: String,

    /// Listening address (overrides the value in the configuration file) [default: 0.0.0.0:8080]
    #[arg(short, long, env = "PANIER_LISTEN")]
    pub listen: Option<String>,

    /// Log level (overrides the value in the configuration file) [default: info]
    #[arg(
        long,
        ignore_case = true,
        env = "PANIER_LOG_LEVEL",
        value_parser = PossibleValuesParser::new(["off", "error", "warn", "info", "debug", "trace"])
            .try_map(|s| s.parse::<LevelFilter>())
    )]
    pub log_level: Option<LevelFilter>,

    // A bare `--json-log` means `true`.
    #[arg(
        short,
        long,
        env = "PANIER_JSON_LOG",
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    pub json_log: Option<bool>,

    /// Validate the configuration file only and exit
    #[arg(long)]
    pub check_config: bool,
}
