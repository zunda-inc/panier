use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    about = "This simple tool checks whether there are any publicly disclosed vulnerabilities in a list of defined software.",
    long_about= None
)]
pub struct PanierCommands {
    /// Path of the configuration file
    #[arg(short, long, env = "PANIER_CONFIG", default_value = "panier.yml")]
    config: Option<String>,

    /// Listening address (overrides the value in the configuration file)
    #[arg(short, long, env = "PANIER_LISTEN")]
    listen: Option<String>,

    /// Log level (overrides the value in the configuration file)
    #[arg(long, env = "PANIER_LOG_LEVEL")]
    log_level: Option<log::LevelFilter>,

    /// Validate the configuration file only and exit
    #[arg(long)]
    check_config: bool,
}
