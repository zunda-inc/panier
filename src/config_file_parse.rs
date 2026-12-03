use crate::config_file::PanierConfig;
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
