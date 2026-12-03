use clap::Parser;
use panier::commands::PanierCommands;
use panier::logger::initialize_default_logger;

fn main() {
    initialize_default_logger();

    let command = PanierCommands::parse();
}
