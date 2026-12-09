#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
//! `rgb-resolve`: resolve one BIP 353 name, BIP 321 URI or raw RGB invoice.

use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use rgb_name_resolver::{Network, Options, ResolverConfig, VerificationLevel, resolve_with_config};

#[derive(Parser)]
#[command(
    name = "rgb-resolve",
    version,
    about = "Resolve RGB payment instructions"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Resolve a name, a bitcoin: URI or a raw rgb: invoice.
    Resolve {
        input: String,
        /// Machine-readable JSON output.
        #[arg(long)]
        json: bool,
        /// Expected RGB network.
        #[arg(long, value_enum)]
        network: Option<NetworkArg>,
        /// Minimum remaining invoice life in seconds.
        #[arg(long, default_value_t = 0)]
        min_life: u64,
        /// Require an rgb parameter.
        #[arg(long)]
        require_rgb: bool,
        /// Recursive resolver (transport only).
        #[arg(long, default_value = "9.9.9.9:53")]
        resolver: String,
        /// DNS-over-HTTPS endpoint instead of TCP.
        #[arg(long)]
        doh: Option<String>,
        /// Require a DNSSEC-verified source.
        #[arg(long)]
        require_dnssec: bool,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum NetworkArg {
    Mainnet,
    Testnet,
    Testnet4,
    Signet,
    Regtest,
}

impl From<NetworkArg> for Network {
    fn from(value: NetworkArg) -> Self {
        match value {
            NetworkArg::Mainnet => Network::Mainnet,
            NetworkArg::Testnet => Network::Testnet,
            NetworkArg::Testnet4 => Network::Testnet4,
            NetworkArg::Signet => Network::Signet,
            NetworkArg::Regtest => Network::Regtest,
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Resolve {
            input,
            json,
            network,
            min_life,
            require_rgb,
            resolver,
            doh,
            require_dnssec,
        } => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut opts = Options::new(now);
            opts.require_rgb = require_rgb;
            opts.rgb = opts
                .rgb
                .with_min_remaining_life(Duration::from_secs(min_life));
            if let Some(network) = network {
                opts.rgb = opts.rgb.with_network(network.into());
            }
            if require_dnssec {
                opts.min_verification = VerificationLevel::DnssecZone;
            }
            let config = ResolverConfig {
                resolver: SocketAddr::from_str(&resolver)?,
                doh_endpoint: doh,
                ..ResolverConfig::default()
            };
            let resolution = resolve_with_config(&input, &opts, &config).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resolution)?);
            } else {
                println!("source: {:?}", resolution.source);
                println!("verification: {:?}", resolution.verification);
                if let Some(rgb) = &resolution.rgb {
                    println!("network: {}", rgb.network);
                    println!("recipient: {}", rgb.recipient_id);
                    if let Some(asset) = &rgb.asset_id {
                        println!("asset: {asset}");
                    }
                    if let Some(expiry) = rgb.expiration_timestamp {
                        println!("expires: {expiry}");
                    }
                }
                if let Some(uri) = &resolution.uri
                    && let Some(rgb) = &uri.rgb
                {
                    println!("invoice: {rgb}");
                }
                for warning in &resolution.warnings {
                    println!("warning: {warning:?}");
                }
            }
        }
    }
    Ok(())
}
