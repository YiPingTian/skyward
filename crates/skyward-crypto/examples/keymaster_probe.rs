//! Ask the phone's keymaster over the hardware driver and say what it
//! answers, down to the bytes it carries, so that the way a call and its
//! reply are written down can be seen rather than guessed.

#[cfg(target_os = "android")]
fn main() -> anyhow::Result<()> {
    use skyward_binder::driver::Binder;
    use skyward_crypto::keymaster::{carried, hex, pointed_bytes, Keymaster};

    let hardware = Binder::hardware()?;
    let service = Keymaster::open(&hardware)?;
    println!("serves: {}", service.serves()?);
    let reply = service.hardware_reply()?;
    println!("getHardwareInfo reply: {}", hex(&reply));
    for (i, address) in carried(&reply).iter().enumerate() {
        let bytes = pointed_bytes(address.at, address.length as usize);
        println!("  [{i}] inside={} at={:#x} length={} data={}", address.inside, address.at, address.length, hex(&bytes));
    }
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn main() {
    println!("this runs on the phone");
}
