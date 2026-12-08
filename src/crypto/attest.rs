//! Client attestation of per-session bandwidth, posted to the central
//! hub over HTTPS through the SOCKS5 tunnel.
//!
//! The hub compares the client's bytes against the server's
//! `ServerReport` for the same `session_id`. Mismatch above a threshold
//! flags the session for review. Both sides lying in the same direction
//! is undetectable from the reports alone; see the `SECURITY.md`.
//!
//! ## Carrier prelude
//!
//! The POST travels through a *second* tunnel — the client's own SOCKS5
//! listener on `internal_attest_listen_addr` (usually `127.0.0.1:1081`),
//! which is what actually opens the iroh bidi stream to the proxy server.
//! The client pre-decides that tunnel's `session_id` and writes it as a
//! 16-byte prelude on the TCP socket *before* the SOCKS5 greeting.
//! `tunnel::accept_loop` reads it on the `InternalAttestation` path and
//! uses it as the tunnel's session id.
//!
//! The same id goes into `ClientAttestation.carried_via`, so the hub can
//! mark the tunnel as a carrier and settle it with the 64 KiB cap. See
//! `service::maybe_mark_carrier`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use hmac::KeyInit;
use hmac::{Hmac, Mac};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use sha2::Sha256;
use webpki_roots;

use crate::ConnectionId;

type HmacSha256 = Hmac<Sha256>;

pub type Address = [u8; 20];
pub type SessionId = [u8; 16];

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct ClientAttestation {
    pub session_id: SessionId,
    pub client_address: Address,
    pub bytes_ingress: u64, // server → client (client received)
    pub bytes_egress: u64,  // client → server (client sent)
    pub at: i64,
    pub nonce: u64,

    /// The `session_id` of the tunnel this attestation was delivered through.
    /// `None` for direct / hub-originated attestations.
    pub carried_via: Option<SessionId>,
}

/// Sign the attestation with the client's derived tunnel key. The hub
/// derives `derive_client(M, client_address)` from `M` and verifies.
pub fn sign(secret: &[u8; 32], att: &ClientAttestation) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("32-byte key");
    mac.update(b"PROXY-ATTEST-v2");
    mac.update(&att.session_id);
    mac.update(&att.client_address);
    mac.update(&att.bytes_ingress.to_be_bytes());
    mac.update(&att.bytes_egress.to_be_bytes());
    mac.update(&att.at.to_be_bytes());
    mac.update(&att.nonce.to_be_bytes());
    match att.carried_via {
        Some(sid) => {
            mac.update(&[1u8]);
            mac.update(&sid);
        }
        None => {
            mac.update(&[0u8]);
        }
    }
    mac.finalize().into_bytes().into()
}

/// Send one attestation. Blocking — call from `std::thread::spawn`.
///
/// `socks_addr` is the client's own local SOCKS5 listener. The
/// connection traverses the tunnel to the hub, is end-to-end encrypted
/// by TLS, and is untouched by the server.
/// Length of the carrier prelude: one full session id, no length prefix.
pub const CARRIER_PRELUDE_LEN: usize = 16;

pub fn send_blocking(
    id: ConnectionId,
    socks_addr: SocketAddr,
    url: &str,
    att: &ClientAttestation,
    secret: &[u8; 32],
    carrier_session_id: SessionId,
) -> Result<()> {
    // ---- contract: caller already set the body's carried_via ----
    // This is not just a sanity check — it is what makes the hub and the
    // tunnel agree. If these ever diverge, `carried_via` will reference a
    // session the hub never sees and the carrier is orphaned.
    if att.carried_via != Some(carrier_session_id) {
        anyhow::bail!(
            "carried_via mismatch: body={:?} prelude={}",
            att.carried_via.map(|el| hex(&el)),
            hex(&carrier_session_id),
        );
    }

    let (host, port, path) = parse_https_url(url)?;

    // 1. TCP to the local SOCKS5 listener.
    let mut tcp = StdTcpStream::connect_timeout(&socks_addr, Duration::from_secs(10))
        .with_context(|| format!("connect {socks_addr}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(30)))?;

    // 1a. Carrier prelude. The 1081 listener (`InternalAttestation` accept
    //     path) reads exactly these 16 bytes before the SOCKS5 greeting and
    //     passes them into `ClientConnection::new(... session_id_override)`,
    //     which is what `build_hello` uses as the tunnel's session id.
    //
    //     Browser-facing SOCKS5 (port 1080) never sees this — it is only on
    //     the client-internal channel.
    tcp.write_all(&carrier_session_id)
        .context("write carrier prelude")?;
    tcp.flush().ok();

    // 2. SOCKS5 CONNECT to the hub. Everything after this point is
    //    opaque to the proxy server.
    socks5_connect(id, &mut tcp, &host, port).context("SOCKS5 CONNECT to hub")?;

    // 3. TLS. cert is validated against the webpki roots — a server
    //    that redirects the CONNECT to its own TLS endpoint fails here.
    #[cfg(not(debug_assertions))]
    let cfg = crate::certs::client::build_tls_config(false)
        .map_err(|e| anyhow::anyhow!("build tls config: {}", e))?;
    #[cfg(debug_assertions)]
    let cfg = crate::certs::client::build_tls_config(true)
        .map_err(|e| anyhow::anyhow!("build insecure tls config: {}", e))?;
    let server_name =
        rustls::pki_types::ServerName::try_from(host.clone()).context("invalid server name")?;
    let tls_conn = ClientConnection::new(cfg, server_name).context("TLS connection setup")?;
    let mut tls = StreamOwned::new(tls_conn, tcp);

    // 4. Body: postcard payload || HMAC. sign() runs after carried_via
    //    is set (see the contract check above), so the MAC covers it.
    let payload = postcard::to_stdvec(att).context("encode attestation")?;
    let sig = sign(secret, att);
    let mut body = Vec::with_capacity(payload.len() + 32);
    body.extend_from_slice(&payload);
    body.extend_from_slice(&sig);

    // 5. HTTP/1.1 POST.
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: application/octet-stream\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    tls.write_all(req.as_bytes())
        .context("write request line")?;
    tls.write_all(&body).context("write request body")?;
    tls.flush().ok();

    // 6. Status check. Any non-200 is treated as a failed attestation;
    //    the hub will not credit the session without the client's
    //    signature. There is no retry loop here — the next session's
    //    attestation will re-attempt with the same session_id, and the
    //    hub treats the last-received attestation as authoritative.
    let mut resp = [0u8; 256];
    let n = tls.read(&mut resp).context("read response")?;
    let head = String::from_utf8_lossy(&resp[..n.min(64)]);
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        anyhow::bail!("hub returned: {head}");
    }

    Ok(())
}

pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{:02x}", x);
    }
    s
}

fn parse_https_url(url: &str) -> Result<(String, u16, String)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| anyhow::anyhow!("attestation URL must be https://, got {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().context("invalid port")?),
        None => (authority.to_string(), 443),
    };
    if host.is_empty() {
        anyhow::bail!("empty host in {url}");
    }
    Ok((host, port, path.to_string()))
}

fn socks5_connect(id: ConnectionId, tcp: &mut StdTcpStream, host: &str, port: u16) -> Result<()> {
    // 1. SOCKS5 greeting
    tcp.write_all(&[0x05, 0x01, 0x00])
        .context("SOCKS5: write greeting")?;

    let mut reply = [0u8; 2];

    tcp.read_exact(&mut reply)
        .context("SOCKS5: read greeting response")?;

    tracing::debug!("[{}] SOCKS5 greeting response: {:02x?}", id.0, reply);

    if reply != [0x05, 0x00] {
        anyhow::bail!("SOCKS5 greeting rejected: {reply:02x?}");
    }

    // 2. CONNECT request
    if host.len() > 255 {
        anyhow::bail!("SOCKS5 hostname too long: {}", host.len());
    }

    let mut req = Vec::with_capacity(7 + host.len());

    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03]);
    req.push(host.len() as u8);
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());

    tcp.write_all(&req)
        .context("SOCKS5: write CONNECT request")?;

    // 3. CONNECT response
    let mut head = [0u8; 4];

    tcp.read_exact(&mut head)
        .context("SOCKS5: read CONNECT response header")?;

    tracing::debug!("[{}] SOCKS5 CONNECT response: {:02x?}", id.0, head);

    if head[0] != 0x05 {
        anyhow::bail!("invalid SOCKS5 response version: {:#04x}", head[0]);
    }

    if head[2] != 0x00 {
        anyhow::bail!("invalid SOCKS5 reserved byte: {:#04x}", head[2]);
    }

    if head[1] != 0x00 {
        anyhow::bail!("SOCKS5 CONNECT rejected: REP={:#04x}", head[1]);
    }

    // 4. Consume bound address and port
    let skip = match head[3] {
        0x01 => 6,
        0x04 => 18,
        0x03 => {
            let mut l = [0u8; 1];

            tcp.read_exact(&mut l)
                .context("SOCKS5: read bound domain length")?;

            l[0] as usize + 2
        }
        other => anyhow::bail!("invalid SOCKS5 address type: {other:#04x}"),
    };

    let mut skip_buf = vec![0u8; skip];

    tcp.read_exact(&mut skip_buf)
        .context("SOCKS5: read bound address and port")?;

    Ok(())
}
