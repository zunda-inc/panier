use clap::Parser;
use panier::commands::PanierCommands;
use panier::config_file_tools::{merge_config, parse_config_file};
use panier::logger::{initialize_default_logger, set_logger_config_by_panier_config};
use panier::server::start_server;
use std::process::ExitCode;
use tracing::{error, info};

#[tokio::main]
async fn main() -> ExitCode {
    let command = PanierCommands::parse();

    initialize_default_logger();

    let file_config = match parse_config_file(&command.config).await {
        Ok(o) => o,
        Err(e) => {
            error!(config = %command.config, error = %e, "Failed to parse config file.");
            return ExitCode::FAILURE;
        }
    };

    let config = match merge_config(&command, &file_config) {
        Ok(o) => o,
        Err(e) => {
            error!(error = %e, "Failed to merge configuration from command line and config file.");
            return ExitCode::FAILURE;
        }
    };

    // Configuration check only mode
    // If there is an error, it won't come here.
    if command.check_config {
        info!("Your configuration is valid.");
        return ExitCode::SUCCESS;
    }

    set_logger_config_by_panier_config(&config);

    match start_server(&config).await {
        Ok(_) => {}
        Err(e) => {
            error!(error = %e, "Failed to start server.");
            return ExitCode::FAILURE;
        }
    };

    ExitCode::SUCCESS
}
