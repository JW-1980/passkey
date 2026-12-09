//! Runs one sign-in handoff from the command line.
//!
//! `cargo run --example handoff -- https://app.example/desktop-sign-in`
//!
//! Prints the address to open in the browser (`OPEN …`) and the confirmation code the browser
//! page should show too (`CODE …`), waits for the callback and prints what the app would post to
//! the server's exchange endpoint (`GRANT …`).

use passkey_desktop::{Handoff, HandoffConfig};

fn main() {
    let page = std::env::args().nth(1).expect("usage: handoff <page url>");
    let handoff = Handoff::start(HandoffConfig::default()).expect("start");
    println!("OPEN {}", handoff.authorize_url(&page));
    // Before the wait, so the person can compare it with the code on the browser page.
    println!("CODE {}", handoff.confirmation_code());
    match handoff.wait() {
        Ok(grant) => println!(
            "GRANT {{\"code\":\"{}\",\"code_verifier\":\"{}\"}}",
            grant.code, grant.code_verifier
        ),
        Err(error) => {
            println!("ERROR {error}");
            std::process::exit(1);
        }
    }
}
