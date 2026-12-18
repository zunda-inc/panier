use crate::commands::PanierCommands;
use crate::config_file::PanierConfig;
use crate::listen_address::{ListenAddress, ListenAddressError};
use std::error::Error;
use tokio::fs;

pub async fn parse_config_file(
    file_path: impl Into<String>,
) -> Result<PanierConfig, Box<dyn Error>> {
    let file_path = file_path.into();
    let raw_config = fs::read_to_string(file_path).await?;
    let config = yaml_serde::from_str::<PanierConfig>(&raw_config)?;
    Ok(config)
}

pub fn merge_config(
    command: &PanierCommands,
    config: &PanierConfig,
) -> Result<PanierConfig, ListenAddressError> {
    Ok(PanierConfig {
        // It does not have path to set from command or environment variable
        proxies: config.proxies.clone(),
        trusted_proxies: config.trusted_proxies.clone(),
        // Command line args or env variables should take priority
        listen: match &command.listen {
            Some(s) => ListenAddress::new(s)?,
            None => config.listen,
        },
        log_level: match command.log_level {
            Some(s) => s,
            None => config.log_level,
        },
        json_log: match command.json_log {
            Some(s) => s,
            None => config.json_log,
        },
    })
}
