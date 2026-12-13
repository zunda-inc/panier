use clap::Parser;
use log::{error, info};
use panier::commands::PanierCommands;
use panier::config_file_tools::{merge_config, parse_config_file};
use panier::logger::{initialize_default_logger, set_loglevel_by_config};
use panier::server::start_server;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let command = PanierCommands::parse();

    initialize_default_logger();

    let file_config = match parse_config_file(&command.config).await {
        Ok(o) => o,
        Err(e) => {
            error!("Failed to parse config file from {}", command.config);
            error!("{}", e);
            return ExitCode::FAILURE;
        }
    };

    let config = match merge_config(&command, &file_config) {
        Ok(o) => o,
        Err(e) => {
            error!("Failed to merge configuration from command line and config file.");
            error!("{}", e);
            return ExitCode::FAILURE;
        }
    };

    // Configuration check only mode
    // Validate before applying `log_level` so `log_level: warn` / `error` does not suppress this output.
    if command.check_config {
        info!("Your configuration is valid.");
        return ExitCode::SUCCESS;
    }

    set_loglevel_by_config(&config);

    match start_server(&config).await {
        Ok(_) => {}
        Err(e) => {
            error!("Failed to start server.");
            error!("{}", e);
            return ExitCode::FAILURE;
        }
    };

    ExitCode::SUCCESS
}
