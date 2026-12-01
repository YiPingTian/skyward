//! Ask the phone's keymaster over the hardware driver and say what it
//! answers, down to the bytes it carries, so that the way a call and its
//! reply are written down can be seen rather than guessed.
//!
//! Usage: keymaster_probe [chars|begin <layout>]

#[cfg(target_os = "android")]
fn main() -> anyhow::Result<()> {
    use skyward_binder::driver::Binder;
    use skyward_crypto::keymaster::{carried, hex, pointed_bytes, Keymaster};

    let args: Vec<String> = std::env::args().collect();
    let hardware = Binder::hardware()?;
    let service = Keymaster::open(&hardware)?;
    println!("serves: {}", service.serves()?);

    let blob = vec![0x5a; 64];
    match args.get(1).map(String::as_str) {
        Some("chars") => {
            let reply = service.characteristics_reply(&blob, &[])?;
            println!("getKeyCharacteristics reply: {}", hex(&reply));
        }
        Some("abort") => {
            let reply = service.abort_reply(0x1234)?;
            println!("abort reply: {}", hex(&reply));
        }
        Some("begin") => {
            let layout: u32 = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(0);
            let reply = service.begin_reply(&blob, &[], &[0x11; 12], layout)?;
            println!("begin(layout {layout}) reply: {}", hex(&reply));
        }
        _ => {
            let reply = service.hardware_reply()?;
            println!("getHardwareInfo reply: {}", hex(&reply));
            for (i, address) in carried(&reply).iter().enumerate() {
                let bytes = pointed_bytes(address.at, address.length as usize);
                println!("  [{i}] inside={} length={} data={}", address.inside, address.length, hex(&bytes));
            }
        }
    }
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn main() {
    println!("this runs on the phone");
}
