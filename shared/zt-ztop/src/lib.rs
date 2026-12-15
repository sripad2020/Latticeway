//! ZTOP file transfer.
//!
//! ```text
//! Sender                                          Receiver
//! TransferOffer: id, name, size, chunking   -->  validate name, size, chunking
//!                    <--  TransferAccept | TransferReject(reason)
//! TransferChunk(index, data) x N  -->  check order and length, hash leaf,
//!                                      write to a temporary file
//! TransferComplete: manifest || Sig_sender(manifest)
//!                                 -->  manifest must match the offer, the
//!                                      recomputed Merkle root and file hash,
//!                                      and the sender's hybrid signature;
//!                                      inspect content, store atomically
//!                    <--  TransferReceipt: result || Sig_receiver(result)
//! ```
//!
//! The sender reads and hashes the file once, while streaming it; the signed
//! manifest (with the Merkle root and SHA-384 of the file) is sent at the end.
//! The offer itself is protected by the authenticated ZTSL channel. Nothing
//! is stored unless the signed manifest matches what was received.
//!
//! Fixes relative to the ZTOP draft: the integrity check is a signed Merkle
//! root whose leaves are domain-separated and bound to their index and to the
//! leaf count (the draft duplicated the last leaf, letting different chunk
//! lists share a root); file names are sanitised against path traversal and
//! reserved names; content is inspected for executables by magic bytes
//! rather than by heuristic string matching; and both sides end with a
//! signed record (the draft's seven-signature chain is replaced by two
//! signatures that cover the same facts).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use aws_lc_rs::digest;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};

/// File I/O buffer. Large buffers batch many chunks into each blocking
/// file-system call, which matters because async file I/O runs on a thread pool.
const IO_BUFFER: usize = 4 << 20;

use zt_core::codec::{Reader, Writer};
use zt_core::crypto::{self, SECRET_LEN};
use zt_core::identity::{HybridSignature, IdentityKeyPair, PublicIdentity};
use zt_core::opcode::Opcode;
use zt_core::{Result, ZtError};
use zt_ztsl::{SecureReceiver, SecureSender};

pub const MIN_CHUNK: u32 = 4096;
/// Bytes of chunk payload used by the index field.
const CHUNK_OVERHEAD: usize = 8;
const MAX_NAME: usize = 255;

pub type Hash = [u8; SECRET_LEN];

fn leaf_hash(index: u64, data: &[u8]) -> Hash {
    crypto::hash(b"zt1 ztop leaf", &[&index.to_be_bytes(), data])
}

/// Merkle root over leaf hashes. Interior nodes are domain-separated from
/// leaves; an odd node is promoted unchanged (never duplicated); the root
/// commits to the number of leaves.
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    let count = (leaves.len() as u64).to_be_bytes();
    if leaves.is_empty() {
        return crypto::hash(b"zt1 ztop root", &[&count, &[]]);
    }
    let mut level: Vec<Hash> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            match pair {
                [a, b] => next.push(crypto::hash(b"zt1 ztop node", &[a, b])),
                [a] => next.push(*a),
                _ => unreachable!("chunks(2)"),
            }
        }
        level = next;
    }
    crypto::hash(b"zt1 ztop root", &[&count, &level[0]])
}

fn encode_offer(m: &Manifest) -> Vec<u8> {
    let mut w = Writer::with_capacity(320);
    w.fixed(&m.transfer_id)
        .str(&m.file_name)
        .u64(m.size)
        .u32(m.chunk_size)
        .u64(m.chunk_count)
        .u64(m.created_ms);
    w.finish()
}

fn decode_offer(b: &[u8]) -> Result<Manifest> {
    let mut r = Reader::new(b);
    let m = Manifest {
        transfer_id: r.array()?,
        file_name: r.str(MAX_NAME * 4)?.to_owned(),
        size: r.u64()?,
        chunk_size: r.u32()?,
        chunk_count: r.u64()?,
        merkle_root: [0u8; SECRET_LEN],
        file_hash: [0u8; SECRET_LEN],
        created_ms: r.u64()?,
    };
    r.finish()?;
    Ok(m)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub transfer_id: [u8; 16],
    pub file_name: String,
    pub size: u64,
    pub chunk_size: u32,
    pub chunk_count: u64,
    pub merkle_root: Hash,
    pub file_hash: Hash,
    pub created_ms: u64,
}

impl Manifest {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(400);
        w.fixed(&self.transfer_id)
            .str(&self.file_name)
            .u64(self.size)
            .u32(self.chunk_size)
            .u64(self.chunk_count)
            .fixed(&self.merkle_root)
            .fixed(&self.file_hash)
            .u64(self.created_ms);
        w.finish()
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            transfer_id: r.array()?,
            file_name: r.str(MAX_NAME * 4)?.to_owned(),
            size: r.u64()?,
            chunk_size: r.u32()?,
            chunk_count: r.u64()?,
            merkle_root: r.array()?,
            file_hash: r.array()?,
            created_ms: r.u64()?,
        })
    }

    pub fn digest(&self) -> Hash {
        crypto::hash(b"zt1 ztop manifest", &[&self.encode()])
    }

    pub fn transfer_id_hex(&self) -> String {
        to_hex(&self.transfer_id)
    }
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Validates a file name received from a peer. Only a plain file name is
/// accepted: no directories, no traversal, no control characters, and no
/// names Windows treats as devices.
pub fn sanitize_file_name(name: &str, denied_extensions: &[String]) -> Result<String> {
    let reject = |why: &str| Err(ZtError::Policy(format!("file name rejected: {why}")));
    if name.is_empty() || name.len() > MAX_NAME {
        return reject("empty or too long");
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return reject("contains a reserved character");
    }
    if name == "." || name == ".." || name.starts_with('.') {
        return reject("hidden or relative name");
    }
    if name.ends_with('.') || name.ends_with(' ') || name.starts_with(' ') {
        return reject("leading or trailing space or dot");
    }
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    const DEVICES: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4",
        "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if DEVICES.contains(&stem.as_str()) {
        return reject("reserved device name");
    }
    if let Some((_, ext)) = name.rsplit_once('.') {
        let ext = ext.to_ascii_lowercase();
        if denied_extensions
            .iter()
            .any(|d| d.trim_start_matches('.').eq_ignore_ascii_case(&ext))
        {
            return reject("file type not allowed");
        }
    }
    Ok(name.to_owned())
}

/// True if the first bytes identify a native executable (PE, ELF, Mach-O).
pub fn looks_executable(head: &[u8]) -> bool {
    const MAGICS: [&[u8]; 7] = [
        b"MZ",
        b"\x7fELF",
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    ];
    MAGICS.iter().any(|m| head.starts_with(m))
}

// --------------------------------------------------------------------------
// Sender
// --------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Receipt {
    pub transfer_id: [u8; 16],
    pub accepted: bool,
    pub stored_name: String,
    pub message: String,
    pub bytes: u64,
}

/// Sends a file. `receiver` is the authenticated identity of the peer (from
/// the SGCP session); the receipt must be signed by it.
pub async fn send_file<R, W>(
    tx: &mut SecureSender<W>,
    rx: &mut SecureReceiver<R>,
    identity: &IdentityKeyPair,
    receiver: &PublicIdentity,
    path: &Path,
    chunk_size: Option<u32>,
    progress: Option<&(dyn Fn(u64, u64) + Send + Sync)>,
) -> Result<Receipt>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let max_chunk = (tx.max_payload() - CHUNK_OVERHEAD) as u32;
    let chunk_size = chunk_size.unwrap_or(max_chunk).clamp(MIN_CHUNK, max_chunk);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| ZtError::Config("file name is not valid UTF-8".into()))?
        .to_owned();
    let file = tokio::fs::File::open(path).await?;
    let size = file.metadata().await?.len();
    let mut manifest = Manifest {
        transfer_id: crypto::random()?,
        file_name,
        size,
        chunk_size,
        chunk_count: size.div_ceil(chunk_size as u64),
        merkle_root: [0u8; SECRET_LEN],
        file_hash: [0u8; SECRET_LEN],
        created_ms: zt_core::now_millis(),
    };
    tx.send(Opcode::TransferOffer, &encode_offer(&manifest)).await?;
    tx.flush().await?;

    match rx.recv().await? {
        zt_ztsl::Received::Frame(Opcode::TransferAccept, b) if b == manifest.transfer_id => {}
        zt_ztsl::Received::Frame(Opcode::TransferReject, b) => {
            let reason = String::from_utf8_lossy(&b).into_owned();
            return Ok(Receipt {
                transfer_id: manifest.transfer_id,
                accepted: false,
                stored_name: String::new(),
                message: reason,
                bytes: 0,
            });
        }
        _ => return Err(ZtError::Protocol("unexpected reply to transfer offer".into())),
    }

    // Single pass: read, hash and send each chunk.
    let mut f = BufReader::with_capacity(IO_BUFFER, file);
    let mut buf = vec![0u8; chunk_size as usize];
    let mut leaves = Vec::with_capacity(manifest.chunk_count.min(1 << 20) as usize);
    let mut whole = digest::Context::new(&digest::SHA384);
    let mut payload = Vec::with_capacity(chunk_size as usize + CHUNK_OVERHEAD);
    let mut sent = 0u64;
    for index in 0..manifest.chunk_count {
        let want = (manifest.size - sent).min(chunk_size as u64) as usize;
        let n = read_chunk(&mut f, &mut buf[..want]).await?;
        if n != want {
            return Err(ZtError::Protocol("file changed while it was being sent".into()));
        }
        let data = &buf[..n];
        leaves.push(leaf_hash(index, data));
        whole.update(data);
        payload.clear();
        payload.extend_from_slice(&index.to_be_bytes());
        payload.extend_from_slice(data);
        tx.send(Opcode::TransferChunk, &payload).await?;
        sent += n as u64;
        if let Some(p) = progress {
            p(sent, manifest.size);
        }
    }
    if read_chunk(&mut f, &mut buf[..1]).await? != 0 {
        return Err(ZtError::Protocol("file grew while it was being sent".into()));
    }
    manifest.merkle_root = merkle_root(&leaves);
    manifest.file_hash = whole.finish().as_ref().try_into().expect("48");
    let mbytes = manifest.encode();
    let sig = identity.sign("ztop manifest", &mbytes)?;
    let mut done = Writer::with_capacity(mbytes.len() + 4800);
    done.var(&mbytes);
    sig.encode(&mut done);
    tx.send(Opcode::TransferComplete, &done.finish()).await?;
    tx.flush().await?;

    let body = rx.expect(Opcode::TransferReceipt).await?;
    let receipt = verify_receipt(&body, &manifest, receiver)?;
    Ok(receipt)
}

async fn read_chunk<R: AsyncRead + Unpin>(f: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = f.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn receipt_body(manifest_digest: &Hash, accepted: bool, stored_name: &str, message: &str, bytes: u64, time_ms: u64) -> Vec<u8> {
    let mut w = Writer::new();
    w.fixed(manifest_digest)
        .u8(accepted as u8)
        .str(stored_name)
        .str(message)
        .u64(bytes)
        .u64(time_ms);
    w.finish()
}

fn verify_receipt(body: &[u8], manifest: &Manifest, receiver: &PublicIdentity) -> Result<Receipt> {
    let mut r = Reader::new(body);
    let signed = r.var(4096)?;
    let sig = HybridSignature::decode(&mut r)?;
    r.finish()?;
    receiver.verify("ztop receipt", signed, &sig)?;
    let mut s = Reader::new(signed);
    let digest: Hash = s.array()?;
    let accepted = s.u8()? == 1;
    let stored_name = s.str(MAX_NAME * 4)?.to_owned();
    let message = s.str(1024)?.to_owned();
    let bytes = s.u64()?;
    let _time = s.u64()?;
    s.finish()?;
    if digest != manifest.digest() {
        return Err(ZtError::Auth("receipt is for a different transfer"));
    }
    Ok(Receipt {
        transfer_id: manifest.transfer_id,
        accepted,
        stored_name,
        message,
        bytes,
    })
}

// --------------------------------------------------------------------------
// Receiver
// --------------------------------------------------------------------------

/// Receiver-side policy, built from configuration.
#[derive(Debug, Clone)]
pub struct ReceivePolicy {
    pub dir: PathBuf,
    pub max_file_size: u64,
    pub denied_extensions: Vec<String>,
    pub block_executables: bool,
    pub clock_skew_ms: u64,
    /// Serialises final-name selection so two transfers never claim the same name.
    pub store_lock: Arc<parking_lot::Mutex<()>>,
}

#[derive(Debug, Clone)]
pub struct Received {
    pub manifest: Manifest,
    pub stored_path: Option<PathBuf>,
    pub rejected: Option<String>,
}

/// Removes the temporary file unless the transfer completed.
struct TempGuard(Option<PathBuf>);
impl Drop for TempGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Handles one incoming transfer on a stream. `sender` is the authenticated
/// peer identity; files are stored under `dir/<sender peer id>/`.
pub async fn receive_file<R, W>(
    tx: &mut SecureSender<W>,
    rx: &mut SecureReceiver<R>,
    identity: &IdentityKeyPair,
    sender: &PublicIdentity,
    policy: &ReceivePolicy,
) -> Result<Received>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    receive_file_with_progress(tx, rx, identity, sender, policy, None).await
}

/// [`receive_file`] reporting `(received, total)` bytes as chunks arrive.
pub async fn receive_file_with_progress<R, W>(
    tx: &mut SecureSender<W>,
    rx: &mut SecureReceiver<R>,
    identity: &IdentityKeyPair,
    sender: &PublicIdentity,
    policy: &ReceivePolicy,
    progress: Option<&(dyn Fn(u64, u64) + Send + Sync)>,
) -> Result<Received>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let offer = rx.expect(Opcode::TransferOffer).await?;
    let mut manifest = decode_offer(&offer)?;

    let max_chunk = (tx.max_payload() - CHUNK_OVERHEAD) as u32;
    let verdict = (|| -> Result<String> {
        let name = sanitize_file_name(&manifest.file_name, &policy.denied_extensions)?;
        if manifest.size > policy.max_file_size {
            return Err(ZtError::Policy("file exceeds the maximum size".into()));
        }
        if manifest.chunk_size < MIN_CHUNK || manifest.chunk_size > max_chunk {
            return Err(ZtError::Policy("chunk size out of range".into()));
        }
        if manifest.chunk_count != manifest.size.div_ceil(manifest.chunk_size as u64) {
            return Err(ZtError::Policy("chunk count does not match size".into()));
        }
        if zt_core::now_millis().abs_diff(manifest.created_ms) > policy.clock_skew_ms {
            return Err(ZtError::Policy("offer timestamp outside the allowed window".into()));
        }
        Ok(name)
    })();
    let name = match verdict {
        Ok(n) => n,
        Err(e) => {
            let reason = e.to_string();
            tx.send(Opcode::TransferReject, reason.as_bytes()).await?;
            tx.flush().await?;
            return Ok(Received {
                manifest,
                stored_path: None,
                rejected: Some(reason),
            });
        }
    };

    let dir = policy.dir.join(sender.peer_id().as_str());
    tokio::fs::create_dir_all(&dir).await?;
    let tmp = dir.join(format!(".ztop-{}.part", manifest.transfer_id_hex()));
    let mut guard = TempGuard(Some(tmp.clone()));
    let mut out = BufWriter::with_capacity(
        IO_BUFFER,
        tokio::fs::OpenOptions::new().write(true).create_new(true).open(&tmp).await?,
    );
    tx.send(Opcode::TransferAccept, &manifest.transfer_id).await?;
    tx.flush().await?;

    let mut leaves = Vec::with_capacity(manifest.chunk_count.min(1 << 20) as usize);
    let mut whole = digest::Context::new(&digest::SHA384);
    let mut received = 0u64;
    let mut head = Vec::new();
    for index in 0..manifest.chunk_count {
        let body = rx.expect(Opcode::TransferChunk).await?;
        if body.len() < CHUNK_OVERHEAD {
            return Err(ZtError::Malformed("chunk too short"));
        }
        let got = u64::from_be_bytes(body[..8].try_into().expect("8"));
        if got != index {
            return Err(ZtError::Protocol("chunk out of order".into()));
        }
        let data = &body[CHUNK_OVERHEAD..];
        let expected = if index + 1 == manifest.chunk_count {
            manifest.size - index * manifest.chunk_size as u64
        } else {
            manifest.chunk_size as u64
        };
        if data.len() as u64 != expected {
            return Err(ZtError::Protocol("chunk has the wrong length".into()));
        }
        if head.len() < 8 {
            head.extend_from_slice(&data[..data.len().min(8 - head.len())]);
        }
        leaves.push(leaf_hash(index, data));
        whole.update(data);
        out.write_all(data).await?;
        received += data.len() as u64;
        if let Some(p) = progress {
            p(received, manifest.size);
        }
    }
    let done = rx.expect(Opcode::TransferComplete).await?;
    out.flush().await?;
    out.get_ref().sync_all().await?;
    drop(out);

    let mut r = Reader::new(&done);
    let mbytes = r.var(4096)?;
    let sig = HybridSignature::decode(&mut r)?;
    r.finish()?;
    sender.verify("ztop manifest", mbytes, &sig)?;
    let mut mr = Reader::new(mbytes);
    let signed = Manifest::decode(&mut mr)?;
    mr.finish()?;
    // The signed manifest must describe exactly the transfer that was offered.
    if encode_offer(&signed) != encode_offer(&manifest) {
        return Err(ZtError::Auth("signed manifest does not match the offer"));
    }
    manifest = signed;

    let root = merkle_root(&leaves);
    let file_hash: Hash = whole.finish().as_ref().try_into().expect("48");
    // Both values are public (they are in the signed manifest), so a plain
    // comparison leaks nothing.
    let integrity_ok = root == manifest.merkle_root && file_hash == manifest.file_hash;

    let (accepted, stored_name, message, stored_path) = if !integrity_ok {
        (false, String::new(), "integrity check failed".to_owned(), None)
    } else if policy.block_executables && looks_executable(&head) {
        (false, String::new(), "executable content is not allowed".to_owned(), None)
    } else {
        let final_path = {
            let _lock = policy.store_lock.lock();
            let p = unique_path(&dir, &name);
            std::fs::rename(&tmp, &p)?;
            p
        };
        guard.0 = None;
        let stored = final_path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_owned();
        (true, stored, "stored".to_owned(), Some(final_path))
    };

    let body = receipt_body(
        &manifest.digest(),
        accepted,
        &stored_name,
        &message,
        received,
        zt_core::now_millis(),
    );
    let sig = identity.sign("ztop receipt", &body)?;
    let mut w = Writer::with_capacity(body.len() + 4800);
    w.var(&body);
    sig.encode(&mut w);
    tx.send(Opcode::TransferReceipt, &w.finish()).await?;
    tx.flush().await?;
    drop(guard);
    Ok(Received {
        manifest,
        stored_path,
        rejected: if accepted { None } else { Some(message) },
    })
}

/// First free name of the form `name`, `stem (1).ext`, `stem (2).ext`, ...
/// Existing files are never overwritten.
fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) => (s.to_owned(), format!(".{e}")),
        None => (name.to_owned(), String::new()),
    };
    (1u32..)
        .map(|i| dir.join(format!("{stem} ({i}){ext}")))
        .find(|p| !p.exists())
        .expect("unbounded search")
}

#[cfg(test)]
mod tests {
    use super::*;
    use zt_ztsl::open_channel;
    use zt_ztsl::testing::{params, session_pair};

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ztop-test-{tag}-{}", to_hex(&crypto::random::<6>().unwrap())));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn policy(dir: &Path) -> ReceivePolicy {
        ReceivePolicy {
            dir: dir.to_path_buf(),
            max_file_size: 1 << 30,
            denied_extensions: vec!["exe".into(), "ps1".into()],
            block_executables: true,
            clock_skew_ms: 30_000,
            store_lock: Arc::new(parking_lot::Mutex::new(())),
        }
    }

    async fn transfer(content: &[u8], name: &str, chunk: Option<u32>) -> (Receipt, Received, PathBuf) {
        let (c, s) = session_pair().await;
        let client_id = IdentityKeyPair::generate().unwrap();
        let server_id = IdentityKeyPair::generate().unwrap();
        let client_pub = client_id.public().clone();
        let server_pub = server_id.public().clone();
        let base = tmpdir("x");
        let src = base.join(name);
        std::fs::write(&src, content).unwrap();
        let out = base.join("incoming");
        let pol = policy(&out);
        let (c_io, s_io) = tokio::io::duplex(1 << 20);
        let (cr, cw) = tokio::io::split(c_io);
        let (sr, sw) = tokio::io::split(s_io);
        let (mut ctx, mut crx) = open_channel(&c, 0, cr, cw, params()).unwrap();
        let (mut stx, mut srx) = open_channel(&s, 0, sr, sw, params()).unwrap();
        let server = tokio::spawn(async move { receive_file(&mut stx, &mut srx, &server_id, &client_pub, &pol).await.unwrap() });
        let receipt = send_file(&mut ctx, &mut crx, &client_id, &server_pub, &src, chunk, None)
            .await
            .unwrap();
        let received = server.await.unwrap();
        (receipt, received, base)
    }

    #[tokio::test]
    async fn transfers_multi_chunk_file() {
        let content: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let (receipt, received, base) = transfer(&content, "statement.pdf", Some(MIN_CHUNK)).await;
        assert!(receipt.accepted, "{}", receipt.message);
        assert_eq!(receipt.bytes, content.len() as u64);
        let stored = received.stored_path.unwrap();
        assert_eq!(std::fs::read(&stored).unwrap(), content);
        assert!(!std::fs::read_dir(stored.parent().unwrap())
            .unwrap()
            .any(|e| e.unwrap().file_name().to_string_lossy().ends_with(".part")));
        std::fs::remove_dir_all(base).ok();
    }

    #[tokio::test]
    async fn transfers_empty_file() {
        let (receipt, received, base) = transfer(b"", "empty.txt", None).await;
        assert!(receipt.accepted);
        assert_eq!(std::fs::read(received.stored_path.unwrap()).unwrap(), b"");
        std::fs::remove_dir_all(base).ok();
    }

    #[tokio::test]
    async fn rejects_denied_extension_and_executable_content() {
        let (r1, _, b1) = transfer(b"hello", "run.ps1", None).await;
        assert!(!r1.accepted);
        let (r2, rec2, b2) = transfer(b"MZ\x90\x00 pretend binary", "report.txt", None).await;
        assert!(!r2.accepted);
        assert!(rec2.stored_path.is_none());
        std::fs::remove_dir_all(b1).ok();
        std::fs::remove_dir_all(b2).ok();
    }

    /// Drives the receiver with a hand-built (malicious) sender.
    async fn malicious(tamper_hash: bool, wrong_signer: bool) -> (Result<Received>, PathBuf) {
        let (c, s) = session_pair().await;
        let client_id = IdentityKeyPair::generate().unwrap();
        let other = IdentityKeyPair::generate().unwrap();
        let server_id = IdentityKeyPair::generate().unwrap();
        let client_pub = client_id.public().clone();
        let base = tmpdir("evil");
        let pol = policy(&base);
        let (c_io, s_io) = tokio::io::duplex(1 << 20);
        let (cr, cw) = tokio::io::split(c_io);
        let (sr, sw) = tokio::io::split(s_io);
        let (mut ctx, mut crx) = open_channel(&c, 0, cr, cw, params()).unwrap();
        let (mut stx, mut srx) = open_channel(&s, 0, sr, sw, params()).unwrap();
        let server = tokio::spawn(async move { receive_file(&mut stx, &mut srx, &server_id, &client_pub, &pol).await });

        let data = b"genuine statement contents".to_vec();
        let mut m = Manifest {
            transfer_id: crypto::random().unwrap(),
            file_name: "statement.txt".into(),
            size: data.len() as u64,
            chunk_size: MIN_CHUNK,
            chunk_count: 1,
            merkle_root: merkle_root(&[leaf_hash(0, &data)]),
            file_hash: crypto::hash(b"x", &[]),
            created_ms: zt_core::now_millis(),
        };
        m.file_hash = digest::digest(&digest::SHA384, &data).as_ref().try_into().unwrap();
        if tamper_hash {
            m.file_hash[0] ^= 1;
        }
        ctx.send(Opcode::TransferOffer, &encode_offer(&m)).await.unwrap();
        ctx.flush().await.unwrap();
        assert_eq!(crx.expect(Opcode::TransferAccept).await.unwrap(), m.transfer_id);
        let mut chunk = 0u64.to_be_bytes().to_vec();
        chunk.extend_from_slice(&data);
        ctx.send(Opcode::TransferChunk, &chunk).await.unwrap();
        let signer = if wrong_signer { &other } else { &client_id };
        let mb = m.encode();
        let sig = signer.sign("ztop manifest", &mb).unwrap();
        let mut w = Writer::new();
        w.var(&mb);
        sig.encode(&mut w);
        ctx.send(Opcode::TransferComplete, &w.finish()).await.unwrap();
        ctx.flush().await.unwrap();
        let res = server.await.unwrap();
        (res, base)
    }

    #[tokio::test]
    async fn signed_but_wrong_hash_is_not_stored() {
        let (res, base) = malicious(true, false).await;
        let rec = res.unwrap();
        assert!(rec.stored_path.is_none());
        assert_eq!(rec.rejected.as_deref(), Some("integrity check failed"));
        assert_eq!(
            std::fs::read_dir(&base)
                .unwrap()
                .flat_map(|d| std::fs::read_dir(d.unwrap().path()).unwrap())
                .count(),
            0
        );
        std::fs::remove_dir_all(base).ok();
    }

    #[tokio::test]
    async fn manifest_signed_by_another_key_is_rejected() {
        let (res, base) = malicious(false, true).await;
        assert!(res.is_err());
        assert_eq!(
            std::fs::read_dir(&base)
                .unwrap()
                .flat_map(|d| std::fs::read_dir(d.unwrap().path()).unwrap())
                .count(),
            0
        );
        std::fs::remove_dir_all(base).ok();
    }

    #[tokio::test]
    async fn honest_handbuilt_sender_is_accepted() {
        let (res, base) = malicious(false, false).await;
        assert!(res.unwrap().stored_path.is_some());
        std::fs::remove_dir_all(base).ok();
    }

    #[test]
    fn file_name_sanitising() {
        let deny = vec!["exe".to_string()];
        for bad in [
            "../x",
            "a/b",
            "a\\b",
            "",
            ".hidden",
            "CON",
            "nul.txt",
            "x.EXE",
            "trail.",
            "c:x",
            "tab\tname",
        ] {
            assert!(sanitize_file_name(bad, &deny).is_err(), "{bad:?} accepted");
        }
        for good in ["report.pdf", "q3 results.xlsx", "data.tar.gz", "README"] {
            assert_eq!(sanitize_file_name(good, &deny).unwrap(), good);
        }
    }

    #[test]
    fn merkle_binds_count_and_order() {
        let a = leaf_hash(0, b"a");
        let b = leaf_hash(1, b"b");
        let c = leaf_hash(2, b"c");
        assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b, c, c]));
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
        assert_ne!(merkle_root(&[]), merkle_root(&[a]));
        assert_ne!(leaf_hash(0, b"x"), leaf_hash(1, b"x"));
    }

    #[test]
    fn unique_names_never_overwrite() {
        let d = tmpdir("u");
        std::fs::write(d.join("a.txt"), b"1").unwrap();
        assert_eq!(unique_path(&d, "a.txt"), d.join("a (1).txt"));
        std::fs::write(d.join("a (1).txt"), b"2").unwrap();
        assert_eq!(unique_path(&d, "a.txt"), d.join("a (2).txt"));
        std::fs::remove_dir_all(d).ok();
    }
}
