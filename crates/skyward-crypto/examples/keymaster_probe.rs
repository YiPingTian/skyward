//! Ask the phone's keymaster over the hardware driver and say what it
//! answers. This is what to run on the phone to see that the calls and the
//! way they are written down are right, before any of it is trusted to
//! unwrap the key for the data partition.

#[cfg(target_os = "android")]
fn main() -> anyhow::Result<()> {
    use skyward_binder::driver::Binder;
    use skyward_crypto::keymaster::Keymaster;

    let hardware = Binder::hardware()?;
    let service = Keymaster::open(&hardware)?;
    println!("serves: {}", service.serves()?);
    let info = service.hardware()?;
    println!("hardware: version {} level {}", info.version, info.security_level);
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn main() {
    println!("this runs on the phone");
}
