use clap::Parser;
use log::{error, info};
use panier::commands::PanierCommands;
use panier::config_file_tools::parse_config_file;
use panier::logger::initialize_default_logger;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let command = PanierCommands::parse();
    initialize_default_logger();
    let config = parse_config_file(&command.config).await;

    if let Err(e) = config {
        error!("Failed to parse config file from {}", command.config);
        error!("{}", e);
        return ExitCode::FAILURE;
    }

    // Configuration check only mode
    // If there is an error, it won't come here.
    if command.check_config {
        info!("Your configuration is valid.");
        return ExitCode::SUCCESS;
    }

    ExitCode::SUCCESS
}
