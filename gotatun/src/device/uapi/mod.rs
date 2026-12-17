// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// This file incorporates work covered by the following copyright and
// permission notice:
//
//   Copyright (c) Mullvad VPN AB. All rights reserved.
//   Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
//
// SPDX-License-Identifier: MPL-2.0

//! Userspace API.
//!
//! The most common use-case is probably to create a unix socket with
//! [`UapiServer::default_unix_socket`] and pass it to [`DeviceBuilder::with_uapi`]:
//!
//! ```no_run,ignore-windows
//! use gotatun::device::{self, uapi::UapiServer};
//!
//! let uapi = UapiServer::default_unix_socket("my-gotatun", None, None)
//!     .expect("Failed to create unix socket");
//!
//! let device = device::build()
//!     .with_uapi(uapi)
//! #   .with_default_udp()
//! #   .create_tun("tun").unwrap()
//!     /* .with_xyz(..) */
//!     .build();
//! ```
//!
//! [configuration protocol]: https://www.wireguard.com/xplatform/#configuration-protocol
//! [`DeviceBuilder::with_uapi`]: crate::device::builder::DeviceBuilder::with_uapi

/// Command types for the WireGuard userspace API.
pub mod command;

use crate::device::DeviceTransports;
use crate::device::configure::{DeviceRead, DeviceWrite, WeakDevice};
use crate::serialization::KeyBytes;
use command::{Get, GetPeer, GetResponse, Peer, Request, Response, Set, SetPeer, SetResponse};
use eyre::{bail, eyre};
use gotatun_crypto::x25519::{PublicKey, StaticSecret};
use libc::{EINVAL, EIO};
#[cfg(unix)]
use nix::unistd::{Gid, Uid};
use std::collections::HashSet;
use std::fmt::Debug;
use std::io::{BufRead, BufReader, Read, Write};
use std::str::FromStr;
use std::time::SystemTime;
use tokio::sync::{mpsc, oneshot};

use super::Error;

#[cfg(unix)]
const SOCK_DIR: &str = "/var/run/wireguard";

/// A server that receives [`Request`]s. Should be passed to [`DeviceBuilder::with_uapi`].
///
/// [`DeviceBuilder::with_uapi`]: crate::device::builder::DeviceBuilder::with_uapi
pub struct UapiServer {
    rx: mpsc::Receiver<(Request, oneshot::Sender<Response>)>,
}

/// An API client to a gotatun [`Device`].
///
/// Use [`UapiClient::send`] or [`UapiClient::send_sync`] to configure the [`Device`] by adding
/// peers, etc.
///
/// [`Device`]: crate::device::Device
#[derive(Clone)]
pub struct UapiClient {
    tx: mpsc::Sender<(Request, oneshot::Sender<Response>)>,
}

impl UapiClient {
    /// Send a request to the device and wait for a response asynchronously.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the channel is closed.
    /// Returns a [`Response`] with `errno != 0` if the request fails.
    pub async fn send(&self, request: impl Into<Request>) -> eyre::Result<Response> {
        let request = request.into();
        tracing::trace!("Handling API request: {request:?}");
        let (response_tx, response_rx) = oneshot::channel();
        self.tx
            .send((request, response_tx))
            .await
            .map_err(|_| eyre!("Channel closed"))?;
        response_rx
            .await
            .inspect(|response| tracing::trace!("Sending API response: {response:?}"))
            .map_err(|_| eyre!("Channel closed"))
    }

    /// Send a request to the device and wait for a response synchronously (blocking).
    ///
    /// # Errors
    ///
    /// Returns `Err` if the channel is closed.
    /// Returns a [`Response`] with `errno != 0` if the request fails.
    pub fn send_sync(&self, request: impl Into<Request>) -> eyre::Result<Response> {
        let request = request.into();
        tracing::trace!("Handling API request: {request:?}");
        let (response_tx, response_rx) = oneshot::channel();
        self.tx
            .blocking_send((request, response_tx))
            .map_err(|_| eyre!("Channel closed"))?;
        response_rx
            .blocking_recv()
            .inspect(|response| tracing::trace!("Sending API response: {response:?}"))
            .map_err(|_| eyre!("Channel closed"))
    }
}

impl UapiClient {
    /// Wrap a [Read] + [Write] and spawn a thread to convert between the textual configuration
    /// protocol and [Request]/[Response].
    ///
    /// <https://www.wireguard.com/xplatform/#configuration-protocol>
    pub fn wrap_read_write<RW>(self, rw: RW)
    where
        for<'a> &'a RW: Read + Write,
        RW: Send + Sync + 'static,
    {
        std::thread::spawn(move || {
            run_uapi_protocol_sync(self, &rw, &rw);
        });
    }
}

impl UapiServer {
    /// Create a new UAPI client and server pair.
    ///
    /// The client can be used to send requests, and the server receives them.
    pub fn new() -> (UapiClient, UapiServer) {
        let (tx, rx) = mpsc::channel(100);

        (UapiClient { tx }, UapiServer { rx })
    }

    /// Spawn a unix socket at `/var/run/wireguard/<name>.sock`. This socket speaks the official
    /// [configuration protocol](https://www.wireguard.com/xplatform/#configuration-protocol).
    ///
    /// Optionally, set the owner of the socket using `uid` and `gid`.
    #[cfg(unix)]
    pub fn default_unix_socket(
        name: &str,
        uid: Option<Uid>,
        gid: Option<Gid>,
    ) -> eyre::Result<Self> {
        use tokio::net::UnixListener;

        let path = format!("{SOCK_DIR}/{name}.sock");

        create_sock_dir()?;

        let _ = std::fs::remove_file(&path); // Attempt to remove the socket if already exists

        // Bind a new socket to the path
        let api_listener =
            UnixListener::bind(&path).map_err(|e| eyre!("Failed to bind unix socket: {e}"))?;

        if (uid.is_some() || gid.is_some())
            && let Err(err) = nix::unistd::chown(std::path::Path::new(&path), uid, gid)
        {
            tracing::warn!("Failed to change owner of UDS: {err}");
        }

        let (tx, rx) = UapiServer::new();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = api_listener.accept().await else {
                    break;
                };

                tracing::info!("New UAPI connection on unix socket");

                let client = tx.clone();
                tokio::spawn(async move {
                    let (r, w) = stream.into_split();
                    run_uapi_protocol(client, r, w).await;
                });
            }
        });

        Ok(rx)
    }

    /// Spawn a named pipe server at `\\.\pipe\ProtectedPrefix\Administrators\WireGuard\<name>`. This pipe speaks the official
    /// [configuration protocol](https://www.wireguard.com/xplatform/#configuration-protocol).
    ///
    /// This is the Windows equivalent of [`UapiServer::default_unix_socket`].
    ///
    /// Must be called from within a tokio runtime context.
    #[cfg(windows)]
    pub fn default_named_pipe(name: &str) -> eyre::Result<Self> {
        let pipe_path = format!(r"\\.\pipe\ProtectedPrefix\Administrators\WireGuard\{name}");
        let (tx, rx) = UapiServer::new();

        // Enable SeRestorePrivilege so we can set the pipe owner to SYSTEM
        // even when running as a regular (elevated) administrator.
        // wireguard-tools' wg.exe verifies the pipe owner is SYSTEM before connecting.
        windows::enable_privilege("SeRestorePrivilege")?;

        let sd = windows::SecurityDescriptor::for_wireguard_pipe()?;

        tokio::spawn(async move {
            // Windows named pipes require a new server instance per accepted client.
            // The first instance must set first_pipe_instance(true) to ensure exclusive creation.
            let mut first = true;
            loop {
                let server = windows::create_named_pipe(&pipe_path, &sd, first);
                let server = match server {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::error!("Failed to create named pipe: {e}");
                        break;
                    }
                };
                match server.connect().await {
                    Ok(()) => {}
                    Err(e) => {
                        tracing::error!("Failed to accept named pipe connection: {e}");
                        break;
                    }
                }
                first = false;

                tracing::debug!("New UAPI connection on named pipe");

                let client = tx.clone();
                tokio::spawn(async move {
                    let (r, w) = tokio::io::split(server);
                    run_uapi_protocol(client, r, w).await;
                });
            }
        });

        Ok(rx)
    }

    /// Create an [`UapiServer`] from a reader+writer that speaks the official
    /// [configuration protocol](https://www.wireguard.com/xplatform/#configuration-protocol).
    pub fn from_read_write<RW>(rw: RW) -> Self
    where
        RW: Send + Sync + 'static,
        for<'a> &'a RW: Read + Write,
    {
        let (tx, rx) = Self::new();
        tx.wrap_read_write(rw);
        rx
    }

    /// Wait for a [`Request`] from a client.
    ///
    /// The response should be sent back using the provided [`oneshot`] sender.
    ///
    /// Returns `None` when all clients have disconnected.
    pub(crate) async fn recv(&mut self) -> Option<(Request, oneshot::Sender<Response>)> {
        let (request, response_tx) = self.rx.recv().await?;

        Some((request, response_tx))
    }
}

/// Drives a single UAPI connection to completion.
///
/// Reads WireGuard text-protocol commands from `r`, dispatches them through `client`, and writes
/// responses to `w`. Used by both the Unix (via [`UapiClient::wrap_read_write`]) and Windows (via
/// [`UapiServer::default_named_pipe`]) code paths.
async fn run_uapi_protocol(
    client: UapiClient,
    r: impl tokio::io::AsyncRead + Unpin,
    mut w: impl tokio::io::AsyncWrite + Unpin,
) {
    use tokio::io::AsyncBufReadExt;

    let mut reader = tokio::io::BufReader::new(r).lines();
    let mut buf = String::new();

    loop {
        let line = match reader.next_line().await {
            Ok(Some(line)) => line,
            Ok(None) | Err(_) => {
                if !buf.is_empty()
                    && let Err(e) = dispatch_request(&client, &mut w, &buf).await
                {
                    tracing::error!("Failed to handle UAPI request: {e:#}");
                }
                return;
            }
        };

        // Final line of a command is empty, so if this one is not, we add it to the
        // `buf` buffer and wait for more.
        if !line.is_empty() {
            buf.push_str(&line);
            buf.push('\n');
            continue;
        }

        if buf.is_empty() {
            continue;
        }

        if let Err(e) = dispatch_request(&client, &mut w, &buf).await {
            tracing::error!("Failed to handle UAPI request: {e:#}");
            return;
        }

        buf.clear();
    }
}

async fn dispatch_request(
    client: &UapiClient,
    w: &mut (impl tokio::io::AsyncWrite + Unpin),
    s: &str,
) -> eyre::Result<()> {
    use tokio::io::AsyncWriteExt;

    let response = match Request::from_str(s) {
        Ok(request) => {
            let Some(response) = client.send(request).await.ok() else {
                bail!("Server hung up");
            };
            response
        }
        Err(error) => {
            // Like wireguard-go, reply with EINVAL to malformed requests, and keep
            // serving subsequent requests on the connection.
            tracing::warn!("Failed to parse UAPI command: {error}");
            Response::Set(SetResponse { errno: EINVAL })
        }
    };

    if let Err(e) = w.write_all(format!("{response}\n").as_bytes()).await {
        tracing::error!("Failed to write API response: {e}");
    }

    Ok(())
}

/// Synchronous counterpart of [`run_uapi_protocol`] for use with blocking [`Read`]+[`Write`]
/// streams (see [`UapiClient::wrap_read_write`]).
fn run_uapi_protocol_sync(client: UapiClient, r: impl Read, mut w: impl Write) {
    let r = BufReader::new(r);
    let mut buf = String::new();

    for line in r.lines() {
        let Ok(line) = line else {
            if !buf.is_empty()
                && let Err(e) = dispatch_request_sync(&client, &mut w, &buf)
            {
                tracing::error!("Failed to handle UAPI request: {e:#}");
            }
            return;
        };

        if !line.is_empty() {
            buf.push_str(&line);
            buf.push('\n');
            continue;
        }

        if buf.is_empty() {
            continue;
        }

        if let Err(e) = dispatch_request_sync(&client, &mut w, &buf) {
            tracing::error!("Failed to handle UAPI request: {e:#}");
            return;
        }

        buf.clear();
    }
}

fn dispatch_request_sync(client: &UapiClient, w: &mut impl Write, s: &str) -> eyre::Result<()> {
    let response = match Request::from_str(s) {
        Ok(request) => {
            let Some(response) = client.send_sync(request).ok() else {
                bail!("Server hung up");
            };
            response
        }
        Err(error) => {
            // Like wireguard-go, reply with EINVAL to malformed requests, and keep
            // serving subsequent requests on the connection.
            tracing::warn!("Failed to parse UAPI command: {error}");
            Response::Set(SetResponse { errno: EINVAL })
        }
    };

    if let Err(e) = writeln!(w, "{response}") {
        tracing::error!("Failed to write API response: {e}");
    }

    Ok(())
}

impl Debug for UapiServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("UapiServer").finish()
    }
}

#[cfg(unix)]
fn create_sock_dir() -> eyre::Result<()> {
    match std::fs::create_dir(SOCK_DIR) {
        Ok(_) => {
            tracing::info!("Created socket directory at {SOCK_DIR}");
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Directory already exists, which is fine
        }
        Err(e) => {
            bail!("Failed to create socket directory {SOCK_DIR}: {e}");
        }
    }
    Ok(())
}

pub(super) async fn handle_uapi<T: DeviceTransports>(device: WeakDevice<T>, mut uapi: UapiServer) {
    loop {
        let Some((request, respond)) = uapi.recv().await else {
            // The remote side is closed
            return;
        };
        let Some(device) = device.upgrade() else {
            return;
        };

        let response = match request {
            Request::Get(get) => {
                Response::Get(device.read(async |d| on_api_get(get, d).await).await)
            }
            Request::Set(set) => Response::Set(SetResponse {
                errno: match device
                    .write(async |d| on_api_set(set, d).await)
                    .await
                    .flatten()
                {
                    Ok(()) => 0,
                    Err(error) => {
                        tracing::error!("UAPI SET request failed: {error}");
                        errno(&error)
                    }
                },
            }),
        };

        // `Response`'s `Display` impl includes the `errno` line required by the protocol
        let _ = respond.send(response);
    }
}

/// Handle a [Get] request.
async fn on_api_get(_: Get, d: &DeviceRead<'_, impl DeviceTransports>) -> GetResponse {
    let mut peers = vec![];
    for crate::device::configure::PeerStats { peer, stats } in d.peers().await {
        #[cfg(feature = "daita-uapi")]
        let daita_stats = stats.daita.as_ref();

        let last_handshake_time = stats.last_handshake.and_then(|d| {
            SystemTime::now()
                .checked_sub(d)?
                .duration_since(SystemTime::UNIX_EPOCH)
                .ok()
        });
        peers.push(GetPeer {
            peer: peer.into(),
            last_handshake_time_sec: last_handshake_time.map(|t| t.as_secs()),
            last_handshake_time_nsec: last_handshake_time.map(|t| t.subsec_nanos()),
            rx_bytes: Some(stats.rx_bytes as u64),
            tx_bytes: Some(stats.tx_bytes as u64),
            #[cfg(feature = "daita-uapi")]
            tx_padding_bytes: daita_stats.map(|p| p.tx_padding_bytes as u64),
            #[cfg(not(feature = "daita-uapi"))]
            tx_padding_bytes: None,
            #[cfg(feature = "daita-uapi")]
            tx_decoy_packet_bytes: daita_stats.map(|p| p.tx_decoy_packet_bytes as u64),
            #[cfg(not(feature = "daita-uapi"))]
            tx_decoy_packet_bytes: None,
            #[cfg(feature = "daita-uapi")]
            rx_padding_bytes: daita_stats.map(|p| p.rx_padding_bytes as u64),
            #[cfg(not(feature = "daita-uapi"))]
            rx_padding_bytes: None,
            #[cfg(feature = "daita-uapi")]
            rx_decoy_packet_bytes: daita_stats.map(|p| p.rx_decoy_packet_bytes as u64),
            #[cfg(not(feature = "daita-uapi"))]
            rx_decoy_packet_bytes: None,
        });
    }

    GetResponse {
        private_key: d.private_key().as_ref().map(|k| KeyBytes(k.to_bytes())),
        listen_port: Some(d.listen_port()),
        fwmark: d.fwmark(),
        peers,
        errno: 0,
    }
}

/// Handle a [Set] request.
async fn on_api_set(
    set: Set,
    device: &mut DeviceWrite<'_, impl DeviceTransports>,
) -> Result<(), Error> {
    validate_set(&set)?;

    let Set {
        private_key,
        listen_port,
        fwmark,
        replace_peers,
        protocol_version: _,
        peers,
    } = set;

    if replace_peers {
        device.clear_peers();
    }

    if let Some(private_key) = private_key {
        device
            .set_private_key(StaticSecret::from(private_key.0))
            .await;
    }

    if let Some(listen_port) = listen_port {
        device.set_listen_port(listen_port);
    }

    if let Some(new_fwmark) = fwmark {
        #[cfg(target_os = "linux")]
        {
            let new_fwmark = match new_fwmark {
                command::SetUnset::Set(value) => u32::from(value),
                command::SetUnset::Unset => 0,
            };
            if Some(new_fwmark) != device.fwmark() {
                device.set_fwmark(new_fwmark)?;
            }
        }

        // fwmark only applies on Linux
        // TODO: return error?
        #[cfg(not(target_os = "linux"))]
        let _ = new_fwmark;
    }

    for peer in peers {
        let SetPeer {
            peer:
                Peer {
                    public_key,
                    preshared_key,
                    endpoint,
                    persistent_keepalive_interval,
                    allowed_ip,
                    #[cfg(feature = "daita-uapi")]
                    daita_settings,
                },
            remove,
            update_only,
            replace_allowed_ips,
        } = peer;

        let public_key = PublicKey::from(public_key.0);

        if remove {
            device.remove_peer(&public_key).await;
            continue;
        }

        if !update_only {
            device.add_peer(crate::device::Peer::new(public_key));
        }

        device
            .modify_peer(&public_key, |peer| {
                if let Some(endpoint) = endpoint {
                    peer.set_endpoint(Some(endpoint));
                }

                if let Some(keepalive) = persistent_keepalive_interval {
                    peer.set_keepalive(Some(keepalive));
                }

                match preshared_key {
                    Some(command::SetUnset::Set(psk)) => peer.set_preshared_key(Some(psk.0.into())),
                    Some(command::SetUnset::Unset) => peer.set_preshared_key(None),
                    None => (),
                }

                #[cfg(feature = "daita-uapi")]
                match daita_settings {
                    Some(command::SetUnset::Set(settings)) => {
                        peer.set_daita_settings(Some(settings))
                    }
                    Some(command::SetUnset::Unset) => peer.set_daita_settings(None),
                    None => (),
                }

                if replace_allowed_ips {
                    peer.clear_allowed_ips();
                }
                peer.add_allowed_ips(allowed_ip);
            })
            .await;
    }

    if let Some(error) = device.error.take() {
        return Err(error);
    }

    Ok(())
}

/// Map an [`Error`] to the closest `errno` value for a UAPI response.
fn errno(error: &Error) -> i32 {
    match error {
        Error::InvalidUapiArgument => EINVAL,
        // Malformed DAITA settings (e.g. an invalid maybenot machine) are a user-input error
        #[cfg(feature = "daita")]
        Error::DaitaHooks(_) => EINVAL,
        Error::Bind(io_error, _) | Error::IoError(io_error) => {
            io_error.raw_os_error().unwrap_or(EIO)
        }
        _ => EIO,
    }
}

fn validate_set(set: &Set) -> Result<(), Error> {
    if let Some(protocol_version) = &set.protocol_version
        && protocol_version != "1"
    {
        tracing::warn!("Invalid API protocol version: {protocol_version}");
        return Err(Error::InvalidUapiArgument);
    }

    let mut public_keys = HashSet::with_capacity(set.peers.len());
    if set
        .peers
        .iter()
        .any(|peer| !public_keys.insert(peer.peer.public_key.0))
    {
        tracing::warn!("A peer public key was specified more than once");
        return Err(Error::InvalidUapiArgument);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Error, validate_set};
    use crate::{device::uapi::command::SetPeer, serialization::KeyBytes};

    #[test]
    fn rejects_duplicate_peer_public_keys() {
        let public_key = KeyBytes([1; 32]);
        let set = super::Set {
            peers: vec![SetPeer::new(public_key.0), SetPeer::new(public_key.0)],
            ..Default::default()
        };

        assert!(matches!(
            validate_set(&set),
            Err(Error::InvalidUapiArgument)
        ));
    }

    #[cfg(feature = "daita-uapi")]
    struct CountingUdpFactory<F> {
        inner: F,
        binds: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    #[cfg(feature = "daita-uapi")]
    impl<F: crate::udp::UdpTransportFactory> crate::udp::UdpTransportFactory for CountingUdpFactory<F> {
        type Send = F::Send;
        type Recv = F::Recv;

        async fn bind(
            &mut self,
            params: &crate::udp::UdpTransportFactoryParams,
        ) -> std::io::Result<(Self::Send, Self::Recv)> {
            self.binds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.bind(params).await
        }
    }

    #[cfg(feature = "daita-uapi")]
    async fn set_daita(
        client: &super::UapiClient,
        public_key: gotatun_crypto::x25519::PublicKey,
        settings: super::command::SetUnset<crate::device::daita::DaitaSettings>,
    ) {
        let mut peer = SetPeer::new(*public_key.as_bytes());
        peer.peer.daita_settings = Some(settings);
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.send(super::Set::default().peer(peer)),
        )
        .await
        .expect("UAPI request timed out")
        .expect("UAPI request failed");
        let super::Response::Set(response) = response else {
            panic!("expected a set response");
        };
        assert_eq!(response.errno, 0);
    }

    #[cfg(feature = "daita-uapi")]
    #[tokio::test]
    async fn daita_set_updates_peer_without_rebinding() {
        use std::{
            net::{Ipv4Addr, Ipv6Addr},
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
        };

        use crate::{
            device::{DeviceBuilder, Peer, daita::DaitaSettings, tests::mock},
            udp::channel::{UdpChannelFactory, UdpChannelV4, UdpChannelV6},
        };
        use gotatun_crypto::x25519::{PublicKey, StaticSecret};
        use ipnetwork::IpNetwork;

        let (mock_tun, _app_tx, _app_rx) = mock::mock_tun();
        let (udp_v4, _network_v4) = UdpChannelV4::new_pair(8);
        let (udp_v6, _network_v6) = UdpChannelV6::new_pair(8);
        let udp = UdpChannelFactory::new(Ipv4Addr::LOCALHOST, udp_v4, Ipv6Addr::LOCALHOST, udp_v6);
        let binds = Arc::new(AtomicUsize::new(0));
        let udp = CountingUdpFactory {
            inner: udp,
            binds: binds.clone(),
        };

        let private_key = StaticSecret::random();
        let public_key = PublicKey::from(&StaticSecret::random());
        let endpoint = "127.0.0.1:51820".parse().unwrap();
        let allowed_ip: IpNetwork = "10.0.0.1/32".parse().unwrap();
        let (client, server) = super::UapiServer::new();
        let device = DeviceBuilder::new()
            .with_private_key(private_key)
            .with_ip(mock_tun)
            .with_udp(udp)
            .with_listen_port(51820)
            .with_peer(
                Peer::new(public_key)
                    .with_endpoint(endpoint)
                    .with_allowed_ip(allowed_ip),
            )
            .with_uapi(server)
            .build()
            .await
            .expect("device should build");
        assert_eq!(binds.load(Ordering::SeqCst), 1);
        let listen_port = device.read(async |device| device.listen_port()).await;
        let original_peer = device.inner.0.read().await.peers[&public_key].clone();

        set_daita(
            &client,
            public_key,
            super::command::SetUnset::Set(DaitaSettings::default()),
        )
        .await;
        assert_eq!(binds.load(Ordering::SeqCst), 1);
        assert!(device.peers().await[0].stats.daita.is_some());

        let updated_settings = DaitaSettings {
            max_decoy_frac: 0.25,
            ..Default::default()
        };
        set_daita(
            &client,
            public_key,
            super::command::SetUnset::Set(updated_settings),
        )
        .await;
        assert_eq!(binds.load(Ordering::SeqCst), 1);
        assert_eq!(
            device.peers().await[0]
                .peer
                .daita_settings
                .as_ref()
                .unwrap()
                .max_decoy_frac,
            0.25
        );

        set_daita(&client, public_key, super::command::SetUnset::Unset).await;
        assert_eq!(binds.load(Ordering::SeqCst), 1);
        let peers = device.peers().await;
        assert!(peers[0].peer.daita_settings.is_none());
        assert!(peers[0].stats.daita.is_none());

        // The peer was updated in place, and the same socket was kept throughout.
        assert_eq!(
            device.read(async |device| device.listen_port()).await,
            listen_port
        );
        assert_eq!(peers[0].peer.endpoint, Some(endpoint));
        assert_eq!(peers[0].peer.allowed_ips, vec![allowed_ip]);
        assert!(Arc::ptr_eq(
            &original_peer,
            &device.inner.0.read().await.peers[&public_key]
        ));
    }

    #[cfg(feature = "daita-uapi")]
    #[tokio::test]
    async fn daita_reconfiguration_releases_listen_socket() {
        use crate::{
            device::{DeviceBuilder, Peer, daita::DaitaSettings, tests::mock},
            udp::socket::UdpSocketFactory,
        };
        use gotatun_crypto::x25519::{PublicKey, StaticSecret};

        let (mock_tun, _app_tx, _app_rx) = mock::mock_tun();
        let private_key = StaticSecret::random();
        let public_key = PublicKey::from(&StaticSecret::random());
        let (client, server) = super::UapiServer::new();
        let device = DeviceBuilder::new()
            .with_private_key(private_key)
            .with_ip(mock_tun)
            .with_udp(UdpSocketFactory::default())
            .with_listen_port(0)
            .with_peer(Peer::new(public_key).with_endpoint("127.0.0.1:51820".parse().unwrap()))
            .with_uapi(server)
            .build()
            .await
            .expect("device should build");
        let listen_port = device.read(async |device| device.listen_port()).await;

        set_daita(
            &client,
            public_key,
            super::command::SetUnset::Set(DaitaSettings::default()),
        )
        .await;

        device
            .set_private_key(StaticSecret::random())
            .await
            .expect("reconfiguration should release the old UDP socket");
        assert_eq!(
            device.read(async |device| device.listen_port()).await,
            listen_port
        );
        assert!(device.peers().await[0].stats.daita.is_some());

        device.suspend().await;
        device
            .resume()
            .await
            .expect("resume should release the old UDP socket");
        assert_eq!(
            device.read(async |device| device.listen_port()).await,
            listen_port
        );
        assert!(device.peers().await[0].stats.daita.is_some());
    }
}

#[cfg(windows)]
mod windows {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{FALSE, LUID};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::w;

    /// RAII wrapper for a security descriptor allocated by Windows APIs.
    /// Frees the memory via `LocalFree` on drop.
    pub struct SecurityDescriptor(*mut core::ffi::c_void);

    // SAFETY: `SecurityDescriptor` is thread safe.
    unsafe impl Send for SecurityDescriptor {}
    // SAFETY: `SecurityDescriptor` is thread safe.
    unsafe impl Sync for SecurityDescriptor {}

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            // SAFETY: `self.0` was allocated by Windows in
            // `ConvertStringSecurityDescriptorToSecurityDescriptorW`, which documents that
            // the caller must release the buffer with `LocalFree`. `SecurityDescriptor` is
            // the sole owner of the pointer, so this drop runs exactly once per allocation.
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.0);
            }
        }
    }

    impl SecurityDescriptor {
        /// Build the security descriptor used for the WireGuard UAPI named pipe:
        /// owned by SYSTEM (`O:SY`) with a DACL granting full access to SYSTEM and
        /// Administrators only.
        pub fn for_wireguard_pipe() -> eyre::Result<Self> {
            let mut sd = std::ptr::null_mut();
            // SAFETY: `w!` yields a `'static` NUL-terminated UTF-16 pointer that outlives
            // the call. `&mut sd` is a valid out-pointer; on success Windows writes a
            // heap-allocated security descriptor into it which we immediately hand to
            // `SecurityDescriptor` for RAII cleanup via `LocalFree`. The trailing size
            // out-pointer is null because we don't need the length back.
            let ret = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    w!("O:SYD:(A;;GA;;;SY)(A;;GA;;;BA)"),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ret == 0 {
                eyre::bail!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            Ok(SecurityDescriptor(sd))
        }
    }

    /// Enable a Windows privilege (e.g. `SeRestorePrivilege`) on the current process token.
    pub fn enable_privilege(name: &str) -> eyre::Result<()> {
        let mut raw_token = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle that is always valid and
        // does not need to be closed. `&mut raw_token` is a valid out-pointer; on success
        // Windows writes a real process-token handle into it.
        let ret = unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut raw_token)
        };
        if ret == 0 {
            eyre::bail!(
                "OpenProcessToken failed: {}",
                std::io::Error::last_os_error()
            );
        }
        // SAFETY: `raw_token` is an owned process-token handle that may be freed via [`CloseHandle`](https://docs.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-closehandle).
        let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };

        let priv_name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        // SAFETY: A null `lpSystemName` means "the local system" per the Win32 docs.
        // `priv_name` is a NUL-terminated UTF-16 string that outlives the call, and
        // `&mut luid` is a valid out-pointer to a stack-allocated `LUID`.
        let ret = unsafe { LookupPrivilegeValueW(std::ptr::null(), priv_name.as_ptr(), &mut luid) };
        if ret == 0 {
            eyre::bail!(
                "LookupPrivilegeValueW failed: {}",
                std::io::Error::last_os_error()
            );
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [windows_sys::Win32::Security::LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: `token` is a valid handle with `TOKEN_ADJUST_PRIVILEGES` access. `&tp`
        // points to a fully-initialized `TOKEN_PRIVILEGES` whose `PrivilegeCount` matches its
        // its array length (1). We don't request the previous state, so the `BufferLength`,
        // `PreviousState`, and `ReturnLength` parameters are all zero/null.
        let ret = unsafe {
            AdjustTokenPrivileges(
                token.as_raw_handle(),
                FALSE,
                &tp,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ret == 0 {
            eyre::bail!(
                "AdjustTokenPrivileges failed: {}",
                std::io::Error::last_os_error()
            );
        }

        Ok(())
    }

    /// Create a named pipe with the given security descriptor using tokio's `ServerOptions`.
    pub fn create_named_pipe(
        pipe_path: &str,
        sd: &SecurityDescriptor,
        first: bool,
    ) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        use tokio::net::windows::named_pipe::ServerOptions;
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };

        let mut builder = ServerOptions::new();
        builder.first_pipe_instance(first);
        // SAFETY: `create_with_security_attributes_raw` requires the pointer to outlive
        // the call and to point at a valid `SECURITY_ATTRIBUTES`. `sa` lives on the stack
        // for the entire duration of the call, its `nLength` is set correctly, and
        // `lpSecurityDescriptor` borrows from `sd`, which the caller keeps alive (the
        // `&SecurityDescriptor` borrow guarantees this for the lifetime of the function).
        // The OS only reads the structure; it does not retain the pointer past return.
        unsafe {
            builder.create_with_security_attributes_raw(pipe_path, &mut sa as *mut _ as *mut _)
        }
    }
}
