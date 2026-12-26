//! DeadVault — a dead-man's switch encrypted vault.
//!
//! Seal a secret, hand the check-in token to a watchdog, and keep proving you're
//! alive. If you stop, the switch fires and the secret releases to anyone with
//! the passphrase (your designated successor).

mod vault;

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "deadvault", version, about = "Dead-man's switch encrypted vault")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Seal a payload into a vault + emit a check-in token
    Seal {
        #[arg(long)]
        payload: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "7d")]
        grace: String,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(short, long, default_value = "vault.json")]
        vault: PathBuf,
        #[arg(short = 't', long, default_value = "token.key")]
        token: PathBuf,
    },
    /// Prove you're alive and extend the deadline (needs the token, not the passphrase)
    Checkin {
        #[arg(short, long, default_value = "vault.json")]
        vault: PathBuf,
        #[arg(short = 't', long, default_value = "token.key")]
        token: PathBuf,
    },
    /// Show whether the switch has fired
    Status {
        #[arg(short, long, default_value = "vault.json")]
        vault: PathBuf,
    },
    /// Open (release) the payload — only after the deadline, unless --force
    Open {
        #[arg(short, long, default_value = "vault.json")]
        vault: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        force: bool,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn parse_duration(s: &str) -> Result<u64, String> {
    if let Ok(n) = s.parse::<u64>() {
        return Ok(n);
    }
    let (num, unit) = s.split_at(s.len() - 1);
    let n: u64 = num.parse().map_err(|_| format!("invalid duration '{s}'"))?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err(format!("invalid unit in '{s}' (use s/m/h/d)")),
    };
    Ok(n * mult)
}

fn get_passphrase(flag: Option<String>) -> Result<String, String> {
    if let Some(p) = flag {
        return Ok(p);
    }
    if let Ok(p) = std::env::var("DEADVAULT_PASSPHRASE") {
        return Ok(p);
    }
    Err("passphrase required — pass --passphrase or set DEADVAULT_PASSPHRASE".into())
}

fn main() {
    let cli = Cli::parse();
    let result: Result<(), String> = (|| match cli.cmd {
        Cmd::Seal { payload, passphrase, grace, label, vault: vpath, token: tpath } => {
            let pp = get_passphrase(passphrase)?;
            let grace = parse_duration(&grace)?;
            let data = std::fs::read(&payload).map_err(|e| e.to_string())?;
            let (v, token) = vault::seal(&data, &pp, grace, &label, now())?;
            std::fs::write(&vpath, serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            std::fs::write(&tpath, hex::encode(token)).map_err(|e| e.to_string())?;
            println!("sealed {} bytes -> {}", data.len(), vpath.display());
            println!("check-in token -> {} (give this to your watchdog)", tpath.display());
            println!("state: {}", vault::status(&v, now()));
            Ok(())
        }
        Cmd::Checkin { vault: vpath, token: tpath } => {
            let mut v = read_vault(&vpath)?;
            let token = std::fs::read_to_string(&tpath).map_err(|e| e.to_string())?;
            let token = hex::decode(token.trim()).map_err(|_| "bad token file".to_string())?;
            vault::checkin(&mut v, &token, now())?;
            std::fs::write(&vpath, serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            println!("check-in OK — {}", vault::status(&v, now()));
            Ok(())
        }
        Cmd::Status { vault: vpath } => {
            let v = read_vault(&vpath)?;
            println!("label : {}", v.label);
            println!("state : {}", vault::status(&v, now()));
            println!("grace : {}s", v.grace_seconds);
            Ok(())
        }
        Cmd::Open { vault: vpath, passphrase, force, output } => {
            let pp = get_passphrase(passphrase)?;
            let v = read_vault(&vpath)?;
            let payload = vault::open(&v, &pp, now(), force)?;
            match output {
                Some(o) => {
                    std::fs::write(&o, &payload).map_err(|e| e.to_string())?;
                    println!("released {} bytes -> {}", payload.len(), o.display());
                }
                None => print!("{}", String::from_utf8_lossy(&payload)),
            }
            Ok(())
        }
    })();

    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn read_vault(path: &PathBuf) -> Result<vault::Vault, String> {
    let s = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str(&s).map_err(|e| e.to_string())
}
