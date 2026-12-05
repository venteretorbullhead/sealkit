//! Seller-side tool: make a keypair, issue a token, inspect one.
//!
//! ```text
//! sealkit-cli keygen
//! sealkit-cli issue --seed <hex> --key BUYER-1 --hwid <id> --days 30 --tier pro
//! sealkit-cli check <token> --public <hex> --hwid <id>
//! ```

use std::time::{SystemTime, UNIX_EPOCH};

use sealkit::{hwid, token};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("help");

    match command {
        "keygen" => {
            let seed = token::new_seed();
            let public = token::public_key(&seed).expect("seed we just made");
            println!("seed    {seed}");
            println!("public  {public}");
            println!();
            println!("Keep the seed. Ship the public key inside the application.");
        }

        "machine" => {
            let id = hwid::machine_id();
            if id.is_empty() {
                eprintln!("no stable machine id could be read");
                std::process::exit(1);
            }
            println!("{id}");
        }

        "issue" => {
            let seed = flag(&args, "--seed").unwrap_or_else(|| die("--seed is required"));
            let key = flag(&args, "--key").unwrap_or_else(|| die("--key is required"));
            let machine = flag(&args, "--hwid").unwrap_or_default();
            let tier = flag(&args, "--tier").unwrap_or_else(|| "basic".into());
            let days: i64 = flag(&args, "--days")
                .unwrap_or_else(|| "30".into())
                .parse()
                .unwrap_or(30);

            let now = unix_now();
            let claims = token::Claims::new(key, machine, now + days * 86_400, tier);
            match token::issue(&seed, &claims) {
                Ok(signed) => {
                    println!("{signed}");
                    eprintln!("# expires {} ({} days)", claims.exp, days);
                }
                Err(error) => die(&error.to_string()),
            }
        }

        "check" => {
            let Some(signed) = args.get(1) else {
                die("usage: sealkit-cli check <token> --public <hex> [--hwid <id>]");
            };
            let public = flag(&args, "--public").unwrap_or_else(|| die("--public is required"));
            let machine = flag(&args, "--hwid").unwrap_or_else(|| hwid::machine_id());
            let skew: i64 = flag(&args, "--skew")
                .unwrap_or_else(|| "0".into())
                .parse()
                .unwrap_or(0);

            match token::verify(&public, signed, &machine, unix_now(), skew) {
                Ok(claims) => {
                    println!("valid");
                    println!("  key    {}", claims.key);
                    println!("  tier   {}", if claims.tier.is_empty() { "-" } else { &claims.tier });
                    println!("  hwid   {}", if claims.hwid.is_empty() { "unbound" } else { &claims.hwid });
                    println!("  expires {}", claims.exp);
                }
                Err(error) => {
                    eprintln!("invalid: {error}");
                    std::process::exit(error.code());
                }
            }
        }

        _ => {
            println!("sealkit — offline licence tokens");
            println!();
            println!("  keygen                       make a seed and its public key");
            println!("  machine                      print this machine's id");
            println!("  issue --seed --key [--hwid] [--days] [--tier]");
            println!("  check <token> --public [--hwid] [--skew]");
        }
    }
}

fn flag(args: &[String], name: &str) -> Option<String> {
    let at = args.iter().position(|a| a == name)?;
    args.get(at + 1).cloned()
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn die(message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(2)
}
