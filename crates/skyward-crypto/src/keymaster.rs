#![cfg_attr(target_os = "android", allow(dead_code))]

//! The key service of a phone that keeps its keys behind keymaster rather
//! than KeyMint. The newer kind registers with the service directory and is
//! reached over the newer driver; this one registers with the hardware
//! service directory, is reached over the other driver, and carries its
//! bytes as addresses rather than as runs.
//!
//! What it does is what the newer kind does, method for method, with the
//! numbers shifted: this interface lists its methods in alphabetical order,
//! so opening an operation sits at sixteen rather than at ten.
//!
//! A phone of this age keeps the key for its data partition in a blob the
//! hardware wrapped, and only the hardware can turn that blob back into a
//! key. So the same tags, the same nonce and the same call are given here;
//! what differs is only how they are written down.

use crate::token::Token;
use anyhow::{bail, Context, Result};
use skyward_binder::driver::Binder;
use skyward_binder::hidl::{self, Answer, Message};
/// The phone's own key service, as the hardware service directory knows it.
pub const SERVICE: &str = "android.hardware.keymaster@4.0::IKeymasterDevice";
const INSTANCE: &str = "default";

/// Where each method sits, counted from one in the order the interface
/// declares them.
const GET_HARDWARE_INFO: u32 = 1;
const GET_KEY_CHARACTERISTICS: u32 = 9;
const UPGRADE_KEY: u32 = 12;
const BEGIN: u32 = 16;
const UPDATE: u32 = 17;
const FINISH: u32 = 18;
const ABORT: u32 = 19;

/// The top of a tag says what kind of value it carries: these are the
/// phone's numbers, not the interface's.
const TAG_KIND: i32 = -268_435_456;
const KIND_ULONG: i32 = 1_342_177_280;
const KIND_ULONG_REP: i32 = -1_610_612_736;
const KIND_DATE: i32 = 1_610_612_736;
const KIND_BYTES: i32 = -1_879_048_192;
const KIND_BIGNUM: i32 = -2_147_483_648;

/// How long the nonce of an AES-GCM key is here.
const NONCE_BYTES: usize = 12;

const PURPOSE_DECRYPT: u32 = 1;
const BLOCK_MODE_GCM: u32 = 32;
const PADDING_NONE: u32 = 1;

const TAG_PURPOSE: i32 = 536_870_913;
const TAG_BLOCK_MODE: i32 = 536_870_916;
const TAG_PADDING: i32 = 536_870_918;
const TAG_MAC_LENGTH: i32 = 805_307_371;
const TAG_APPLICATION_ID: i32 = -1_879_047_591;
const TAG_NONCE: i32 = -1_879_047_191;

/// The key service's way of saying the key was made under an older build of
/// the phone's own firmware and has to be renewed before it will be used.
const KEY_REQUIRES_UPGRADE: i32 = -62;

/// Which arm of a parameter's value is set.
const ARM_ENUM: u32 = 1;
const ARM_INTEGER: u32 = 2;
const ARM_LONG: u32 = 3;
const ARM_BLOB: u32 = 4;

/// What the phone says about its key hardware.
pub struct Hardware {
    pub version: i32,
    pub security_level: i32,
}

/// The phone's key service, as this program talks to it.
pub struct Keymaster<'a> {
    device: skyward_binder::driver::Handle<'a>,
    binder: &'a Binder,
}

impl<'a> Keymaster<'a> {
    /// Reach the running key service, or say that none is.
    pub fn open(binder: &'a Binder) -> Result<Keymaster<'a>> {
        let device = hidl::find(binder, SERVICE, INSTANCE)?
            .with_context(|| format!("{SERVICE} is not running; the phone's key service has to be started first"))?;
        Ok(Keymaster { device, binder })
    }

    /// What the service says it serves. This changes nothing, so it is what
    /// to call to see that the service answers at all.
    pub fn serves(&self) -> Result<String> {
        hidl::describes(&self.device)
    }

    /// The bytes the service answered its description with, before any of
    /// them are read as fields: the layout of a reply is what this shows.
    pub fn hardware_reply(&self) -> Result<Vec<u8>> {
        let reply = self.device.transact(GET_HARDWARE_INFO, &Message::call(SERVICE)).context("ask the key service about itself")?;
        Ok(reply.bytes().to_vec())
    }

    pub fn hardware(&self) -> Result<Hardware> {
        let reply = self.device.transact(GET_HARDWARE_INFO, &Message::call(SERVICE)).context("ask the key service about itself")?;
        let mut read = Answer::new(reply.bytes());
        read.status().context("ask the key service about itself")?;
        // What comes back is written in place: the level that holds the key
        // first, then the version its own firmware numbers itself with.
        let level = read.i32().context("read the level that holds the keys")?;
        let _version = read.i32();
        Ok(Hardware { version: _version.unwrap_or(0), security_level: level })
    }

    /// What the key service says a key may be used for: each entry is a tag
    /// and the number or length that came with it.
    pub fn authorizations(&self, key_blob: &[u8], app_id: &[u8]) -> Result<Vec<(i32, i64)>> {
        let mut call = Message::call(SERVICE);
        call.bytes(key_blob);
        call.bytes(app_id);
        call.bytes(&[]);
        let reply = self.device.transact(GET_KEY_CHARACTERISTICS, &call).context("ask what the key may be used for")?;
        let mut read = Answer::new(reply.bytes());
        read.status().context("ask what the key may be used for")?;
        let body = read.pointed().context("read what the key service said the key may be used for")?;
        // What comes back is the level that holds the key, then the
        // parameters, each written as a tag and the arm of its value.
        let mut at = 4;
        let mut out = Vec::new();
        while at + 24 <= body.len() {
            let tag = i32::from_le_bytes(body[at..at + 4].try_into().expect("four bytes"));
            let value = match tag & TAG_KIND {
                KIND_ULONG | KIND_ULONG_REP | KIND_DATE => i64::from_le_bytes(body[at + 8..at + 16].try_into().expect("eight bytes")),
                KIND_BYTES | KIND_BIGNUM => 0,
                _ => i32::from_le_bytes(body[at + 8..at + 12].try_into().expect("four bytes")) as i64,
            };
            out.push((tag, value));
            at += 24;
        }
        Ok(out)
    }

    /// Undo an AES-GCM encryption the key service did with `key_blob`. The
    /// service only hands back the plaintext when `app_id` is the one the
    /// key was made for, so a wrong secret fails here rather than yielding
    /// something that looks like a key.
    pub fn gcm_decrypt(&self, key_blob: &[u8], app_id: &[u8], nonce: &[u8], body: &[u8], note: Option<&Token>) -> Result<Vec<u8>> {
        let operation = match self.begin(key_blob, app_id, nonce, note) {
            Ok(operation) => operation,
            Err(e) if refused_with(&e) == Some(KEY_REQUIRES_UPGRADE) => {
                let renewed = self.upgrade(key_blob, app_id, nonce).context("renew the key for the firmware running now")?;
                self.begin(&renewed, app_id, nonce, note)?
            }
            Err(e) => return Err(e),
        };
        let mut out = self.update(operation, body)?;
        out.extend_from_slice(&self.finish(operation)?);
        Ok(out)
    }

    /// Whether the secure world will unwrap the key at all: a decryption is
    /// opened on it under a nonce of nothing and dropped again, which reads
    /// nothing and changes nothing.
    pub fn usable(&self, key_blob: &[u8], app_id: &[u8]) -> Result<()> {
        let operation = self.begin(key_blob, app_id, &[0; NONCE_BYTES], None)?;
        self.abort(operation)
    }

    /// Open a decryption with the key service and keep its handle.
    fn begin(&self, key_blob: &[u8], app_id: &[u8], nonce: &[u8], note: Option<&Token>) -> Result<u32> {
        let mut call = Message::call(SERVICE);
        call.u32(PURPOSE_DECRYPT);
        call.bytes(key_blob);
        params(&mut call, app_id, nonce);
        match note {
            Some(note) => vouched(&mut call, note),
            None => empty_token(&mut call),
        }
        let reply = self.device.transact(BEGIN, &call).context("start a decryption")?;
        let mut read = Answer::new(reply.bytes());
        let started = read.status().context("start a decryption");
        let _answered = read.pointed().context("read what the key service answered");
        let handle = read.u64().context("read the decryption the key service opened")?;
        started?;
        if handle == 0 {
            bail!("the key service opened no decryption");
        }
        Ok(handle as u32)
    }

    /// A key for the firmware running now, from one made under an older
    /// build.
    fn upgrade(&self, key_blob: &[u8], app_id: &[u8], nonce: &[u8]) -> Result<Vec<u8>> {
        let mut call = Message::call(SERVICE);
        call.bytes(key_blob);
        params(&mut call, app_id, nonce);
        let reply = self.device.transact(UPGRADE_KEY, &call).context("renew the key")?;
        let mut read = Answer::new(reply.bytes());
        read.status().context("renew the key")?;
        Ok(read.pointed().context("read the renewed key")?.to_vec())
    }

    fn update(&self, operation: u32, input: &[u8]) -> Result<Vec<u8>> {
        let mut call = Message::call(SERVICE);
        call.whole();
        call.u64(operation as u64);
        written(&mut call, &[]);
        call.bytes(input);
        empty_token(&mut call);
        empty_verification(&mut call);
        let reply = self.binder.transact(operation, UPDATE, &call).context("feed the decryption")?;
        let mut read = Answer::new(reply.bytes());
        read.status().context("feed the decryption")?;
        read.i32().context("read how much of the decryption's input was taken")?;
        let _ = read.pointed().context("read the parameters the decryption chose");
        Ok(read.pointed().context("read what the decryption gave back")?.to_vec())
    }

    fn finish(&self, operation: u32) -> Result<Vec<u8>> {
        let mut call = Message::call(SERVICE);
        call.whole();
        call.u64(operation as u64);
        written(&mut call, &[]);
        call.bytes(&[]);
        empty_token(&mut call);
        empty_verification(&mut call);
        let reply = self.binder.transact(operation, FINISH, &call).context("close the decryption")?;
        let mut read = Answer::new(reply.bytes());
        read.status().context("close the decryption, which is where a wrong key is refused")?;
        let _ = read.pointed().context("read the parameters the decryption chose");
        Ok(read.pointed().context("read what the decryption ended with")?.to_vec())
    }

    fn abort(&self, operation: u32) -> Result<()> {
        let mut call = Message::call(SERVICE);
        call.whole();
        call.u64(operation as u64);
        let reply = self.binder.transact(operation, ABORT, &call).context("drop the decryption")?;
        Answer::new(reply.bytes()).status().context("drop the decryption")
    }
}

/// One parameter, as the list writes it.
struct Parameter<'a> {
    tag: i32,
    arm: u32,
    number: u64,
    blob: &'a [u8],
}

fn valued(tag: i32, arm: u32, number: u64) -> Parameter<'static> {
    Parameter { tag, arm, number, blob: &[] }
}

fn blobbed<'a>(tag: i32, blob: &'a [u8]) -> Parameter<'a> {
    Parameter { tag, arm: ARM_BLOB, number: 0, blob }
}

/// The parameters an AES-GCM decryption is opened with: how it is used, how
/// long its tag is, what it is bound to, and the nonce it was encrypted
/// under. A key that is bound to nothing takes no binding, since a binding
/// to nothing named is not the same to the secure world as none named.
fn params(call: &mut Message, app_id: &[u8], nonce: &[u8]) {
    let mut list: Vec<Parameter<'_>> = vec![
        valued(TAG_BLOCK_MODE, ARM_ENUM, BLOCK_MODE_GCM as u64),
        valued(TAG_PADDING, ARM_ENUM, PADDING_NONE as u64),
        valued(TAG_MAC_LENGTH, ARM_INTEGER, 128),
        blobbed(TAG_NONCE, nonce),
        valued(TAG_PURPOSE, ARM_ENUM, PURPOSE_DECRYPT as u64),
    ];
    if !app_id.is_empty() {
        list.push(blobbed(TAG_APPLICATION_ID, app_id));
    }
    written(call, &list);
}

/// A run of parameters: how many there are, then each one as a tag, the arm
/// of its value that is set, and that value where the arm says it is.
fn written(call: &mut Message, list: &[Parameter]) {
    call.u32(list.len() as u32);
    for parameter in list {
        call.u32(parameter.tag as u32);
        call.u32(parameter.arm);
        call.whole();
        call.u64(parameter.number);
        if parameter.arm == ARM_BLOB {
            call.bytes(parameter.blob);
        }
    }
}

/// The note the secure world wrote when the user answered their screen
/// lock, as the key service takes it. A key that is not guarded by one takes
/// a note of nothing.
fn vouched(call: &mut Message, note: &Token) {
    call.whole();
    call.u64(note.challenge as u64);
    call.u64(note.user as u64);
    call.u64(note.authenticator as u64);
    call.u32(note.kind as u32);
    call.u64(note.when as u64);
    call.bytes(&note.mac);
}

fn empty_token(call: &mut Message) {
    call.whole();
    call.u64(0);
    call.u64(0);
    call.u64(0);
    call.u32(0);
    call.u64(0);
    call.bytes(&[]);
}

fn empty_verification(call: &mut Message) {
    call.whole();
    call.u64(0);
    call.u64(0);
    call.bytes(&[]);
    call.u32(0);
    call.bytes(&[]);
    call.bytes(&[]);
}

fn refused_with(e: &anyhow::Error) -> Option<i32> {
    for cause in e.chain() {
        let text = cause.to_string();
        if let Some(rest) = text.strip_prefix("the service refused the call with its code ") {
            if let Ok(code) = rest.parse::<i32>() {
                return Some(code);
            }
        }
    }
    None
}

/// A reply as the hardware driver carries it, written out for reading the
/// layout of an answer that is not known yet.
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push(' ');
        }
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// One address a reply carries: where the bytes are, how many there are,
/// and whether they sit inside what another address of the same reply
/// points at. The driver has already moved them into this program's own
/// room, so they are read where they lie.
pub struct Carried {
    pub inside: bool,
    pub at: u64,
    pub length: u64,
}

/// The addresses a reply carries, in the order they were written.
pub fn carried(bytes: &[u8]) -> Vec<Carried> {
    const MAGIC: [u8; 4] = [0x85, 0x2a, 0x74, 0x70];
    let mut out = Vec::new();
    let mut at = 0;
    while at + 40 <= bytes.len() {
        if bytes[at..at + 4] == MAGIC {
            let inside = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().expect("four bytes")) != 0;
            let where_at = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().expect("eight bytes"));
            let length = u64::from_le_bytes(bytes[at + 16..at + 24].try_into().expect("eight bytes"));
            out.push(Carried { inside, at: where_at, length });
            at += 40;
        } else {
            at += 4;
        }
    }
    out
}

/// What one of a reply's addresses points at, read where the driver left it.
pub fn pointed_bytes(at: u64, length: usize) -> Vec<u8> {
    if at == 0 || length == 0 || length > 4096 {
        return Vec::new();
    }
    unsafe { std::slice::from_raw_parts(at as *const u8, length) }.to_vec()
}

/// What a call to the service answered, as it lies: a probe reads this
/// rather than the fields, so that the way the call is written down can be
/// told apart from the way the service's answer is read.
impl<'a> Keymaster<'a> {
    /// Ask what a key may be used for, and hand back the reply unread.
    pub fn characteristics_reply(&self, key_blob: &[u8], app_id: &[u8]) -> Result<Vec<u8>> {
        let mut call = Message::call(SERVICE);
        call.bytes(key_blob);
        call.bytes(app_id);
        call.bytes(&[]);
        let reply = self.device.transact(GET_KEY_CHARACTERISTICS, &call).context("ask what the key may be used for")?;
        Ok(reply.bytes().to_vec())
    }

    /// Open a decryption, and hand back the reply unread. `layout` chooses
    /// how a run of parameters is written down, which is what this is here
    /// to tell apart.
    pub fn begin_reply(&self, key_blob: &[u8], app_id: &[u8], nonce: &[u8], layout: u32) -> Result<Vec<u8>> {
        let mut call = Message::call(SERVICE);
        call.u32(PURPOSE_DECRYPT);
        call.bytes(key_blob);
        match layout {
            0 => params(&mut call, app_id, nonce),
            1 => run(&mut call, app_id, nonce),
            _ => {
                // Nothing at all, to see what the service says about a call
                // that leaves the parameters out.
                call.u32(0);
            }
        }
        empty_token(&mut call);
        let reply = self.device.transact(BEGIN, &call).context("start a decryption")?;
        Ok(reply.bytes().to_vec())
    }
}

/// Ask the service to drop an operation, and hand back the reply unread.
impl<'a> Keymaster<'a> {
    pub fn abort_reply(&self, operation: u32) -> Result<Vec<u8>> {
        let mut call = Message::call(SERVICE);
        call.whole();
        call.u64(operation as u64);
        let reply = self.device.transact(ABORT, &call).context("drop the decryption")?;
        Ok(reply.bytes().to_vec())
    }
}

/// One way a run of parameters might be written down: a count, then for
/// each of them the tag, the arm of its value that is set, and that value.
fn run(call: &mut Message, app_id: &[u8], nonce: &[u8]) {
    let list = [
        (TAG_BLOCK_MODE, ARM_ENUM, BLOCK_MODE_GCM as u64),
        (TAG_PADDING, ARM_ENUM, PADDING_NONE as u64),
        (TAG_MAC_LENGTH, ARM_INTEGER, 128),
        (TAG_PURPOSE, ARM_ENUM, PURPOSE_DECRYPT as u64),
    ];
    call.u32(list.len() as u32);
    for (tag, arm, number) in list {
        call.u32(tag as u32);
        call.u32(arm);
        call.u64(number);
        call.bytes(&[]);
    }
    let _ = app_id;
    let _ = nonce;
}

/// Ask the service to drop an operation it never opened, and hand back the
/// reply unread: a call that carries one eight-byte value and nothing else,
/// which is what tells whether such a value is written down right.
impl<'a> Keymaster<'a> {
    pub fn abort_reply(&self, operation: u32) -> Result<Vec<u8>> {
        let mut call = Message::call(SERVICE);
        call.whole();
        call.u64(operation as u64);
        let reply = self.device.transact(ABORT, &call).context("drop the decryption")?;
        Ok(reply.bytes().to_vec())
    }
}
