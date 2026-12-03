use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    about = "This simple tool checks whether there are any publicly disclosed vulnerabilities in a list of defined software.",
    long_about= None
)]
pub struct PanierCommands {
    /// Path of the configuration file
    #[arg(short, long, env = "PANIER_CONFIG", default_value = "panier.yml")]
    pub config: String,

    /// Listening address (overrides the value in the configuration file) [default: 0.0.0.0:8080]
    #[arg(short, long, env = "PANIER_LISTEN")]
    pub listen: Option<String>,

    /// Log level (overrides the value in the configuration file) [default: info]
    #[arg(long, value_enum, env = "PANIER_LOG_LEVEL")]
    pub log_level: Option<log::LevelFilter>,

    /// Validate the configuration file only and exit
    #[arg(long)]
    pub check_config: bool,
}
