// Measures the cost of a verification on this machine.
//
//   cargo run --release --example bench
//
// The number that matters is the per-call figure: it is the whole answer to
// "what does this cost me at startup".

use std::time::Instant;

fn main() {
    let seed = sealkit::token::new_seed();
    let public = sealkit::token::public_key(&seed).expect("public key");
    let machine = "02b2dc18acd87b28d068a19e73523ad7";

    let claims = sealkit::token::Claims::new("BENCH", machine, 4_000_000_000, "pro");
    let token = sealkit::token::issue(&seed, &claims).expect("issue");

    // Warm the page cache and the Ed25519 point decompression path.
    for _ in 0..100 {
        sealkit::token::verify(&public, &token, machine, 1_700_000_000, 0).expect("verify");
    }

    let rounds = 10_000;
    let start = Instant::now();
    for _ in 0..rounds {
        sealkit::token::verify(&public, &token, machine, 1_700_000_000, 0).expect("verify");
    }
    let elapsed = start.elapsed();

    let per_call = elapsed.as_secs_f64() / rounds as f64;
    println!("token      {} bytes", token.len());
    println!("verify     {:.1} us per call", per_call * 1e6);
    println!("{rounds} calls in {:.2} ms", elapsed.as_secs_f64() * 1e3);
    println!(
        "frame cost {:.4}% of a 16.7ms frame",
        per_call / 0.0167 * 100.0
    );
}
