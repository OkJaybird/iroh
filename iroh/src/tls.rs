//! TLS configuration for iroh.
//!
//! Currently there is one mechanism available:
//! - Raw Public Keys, using the TLS extension described in [RFC 7250]
//!
//! [RFC 7250]: https://datatracker.ietf.org/doc/html/rfc7250

use std::sync::Arc;

use iroh_base::SecretKey;
use noq::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use tracing::warn;

use self::resolver::ResolveRawPublicKeyCert;

pub(crate) mod misc;
pub(crate) mod name;
mod resolver;
mod verifier;

#[allow(deprecated)] // Re-export of backwards-compatibility item
pub use iroh_relay::tls::CaRootsConfig;
pub use iroh_relay::tls::CaTlsConfig;
#[cfg(with_crypto_provider)]
pub use iroh_relay::tls::default_provider;

/// Maximum amount of TLS tickets we will cache (by default) for 0-RTT connection
/// establishment.
///
/// 8 tickets per remote endpoint, 32 different endpoints would max out the required storage:
/// ~200 bytes per session + certificates (which are ~387 bytes)
/// So 8 * 32 * (200 + 387) = 150.272 bytes, assuming pointers to certificates
/// are never aliased pointers (they're Arc'ed).
/// I think 150KB is an acceptable default upper limit for such a cache.
pub(crate) const DEFAULT_MAX_TLS_TICKETS: usize = 8 * 32;

/// TLS settings for incoming and outgoing connections to other iroh endpoints.
///
/// Apply these settings with [`Builder::peer_tls_config`](crate::endpoint::Builder::peer_tls_config).
/// Connections to external services such as relays use [`CaTlsConfig`] instead.
#[derive(Debug, Clone, Default)]
pub struct PeerTlsConfig {
    resumption: Resumption,
}

impl PeerTlsConfig {
    /// Creates the default configuration, which allows resumption and 0-RTT.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the TLS resumption policy for both directions.
    #[must_use]
    pub fn resumption(mut self, resumption: Resumption) -> Self {
        self.resumption = resumption;
        self
    }
}

/// Whether peer connections can resume a previous TLS session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Resumption {
    /// Require a full TLS handshake on every connection. Do not issue or cache session tickets.
    Disabled,
    /// Allow session resumption, but neither offer nor accept 0-RTT data.
    WithoutEarlyData,
    /// Allow session resumption and 0-RTT. Early data can be replayed.
    #[default]
    WithEarlyData,
}

/// Configuration for TLS.
///
/// The main point of this struct is to keep state that should be kept the same
/// over multiple TLS sessions the same.
/// E.g. the `server_verifier` and `client_verifier` Arc pointers are checked to be
/// the same between different TLS session calls with 0-RTT data in rustls.
/// This makes sure that's the case.
#[derive(Debug)]
pub(crate) struct TlsConfig {
    pub(crate) secret_key: SecretKey,
    cert_resolver: Arc<ResolveRawPublicKeyCert>,
    server_verifier: Arc<verifier::ServerCertificateVerifier>,
    client_verifier: Arc<verifier::ClientCertificateVerifier>,
    peer_tls: PeerTlsConfig,
    client_resumption: rustls::client::Resumption,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
}

impl TlsConfig {
    pub(crate) fn new(
        secret_key: SecretKey,
        peer_tls: PeerTlsConfig,
        max_tls_tickets: usize,
        crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Self {
        let client_resumption = match peer_tls.resumption {
            Resumption::Disabled => rustls::client::Resumption::disabled(),
            Resumption::WithoutEarlyData | Resumption::WithEarlyData => {
                rustls::client::Resumption::in_memory_sessions(max_tls_tickets)
            }
        };
        Self {
            cert_resolver: Arc::new(ResolveRawPublicKeyCert::new(&secret_key)),
            server_verifier: Arc::new(verifier::ServerCertificateVerifier),
            client_verifier: Arc::new(verifier::ClientCertificateVerifier),
            peer_tls,
            client_resumption,
            crypto_provider,
            secret_key,
        }
    }

    /// Create a TLS client configuration.
    ///
    /// If *keylog* is `true` this will enable logging of the pre-master key to the file in the
    /// `SSLKEYLOGFILE` environment variable.  This can be used to inspect the traffic for
    /// debugging purposes.
    pub(crate) fn make_client_config(
        &self,
        keylog: bool,
    ) -> Result<QuicClientConfig, TlsConfigError> {
        Ok(QuicClientConfig::try_from(self.client_config(keylog)?)?)
    }

    fn client_config(&self, keylog: bool) -> Result<rustls::ClientConfig, TlsConfigError> {
        let mut crypto = rustls::ClientConfig::builder_with_provider(self.crypto_provider.clone())
            .with_protocol_versions(verifier::PROTOCOL_VERSIONS)?
            .dangerous()
            .with_custom_certificate_verifier(self.server_verifier.clone())
            .with_client_cert_resolver(self.cert_resolver.clone());

        crypto.resumption = self.client_resumption.clone();
        crypto.enable_early_data = self.peer_tls.resumption == Resumption::WithEarlyData;

        // The synthetic server name is used locally to select the expected endpoint ID
        // and to partition the session cache. Iroh servers do not use SNI, so do not
        // disclose the endpoint ID in the ClientHello.
        crypto.enable_sni = false;

        if keylog {
            warn!("enabling SSLKEYLOGFILE for TLS pre-master keys");
            crypto.key_log = Arc::new(rustls::KeyLogFile::new());
        }

        Ok(crypto)
    }

    /// Create a TLS server configuration.
    ///
    /// If *keylog* is `true` this will enable logging of the pre-master key to the file in the
    /// `SSLKEYLOGFILE` environment variable.  This can be used to inspect the traffic for
    /// debugging purposes.
    pub(crate) fn make_server_config(
        &self,
        keylog: bool,
    ) -> Result<QuicServerConfig, TlsConfigError> {
        Ok(QuicServerConfig::try_from(self.server_config(keylog)?)?)
    }

    fn server_config(&self, keylog: bool) -> Result<rustls::ServerConfig, TlsConfigError> {
        let mut crypto = rustls::ServerConfig::builder_with_provider(self.crypto_provider.clone())
            .with_protocol_versions(verifier::PROTOCOL_VERSIONS)?
            .with_client_cert_verifier(self.client_verifier.clone())
            .with_cert_resolver(self.cert_resolver.clone());
        if keylog {
            warn!("enabling SSLKEYLOGFILE for TLS pre-master keys");
            crypto.key_log = Arc::new(rustls::KeyLogFile::new());
        }

        // QUIC only permits 0 and u32::MAX (RFC 9001, section 4.6.1).
        crypto.max_early_data_size = match self.peer_tls.resumption {
            Resumption::WithEarlyData => u32::MAX,
            Resumption::WithoutEarlyData => 0,
            Resumption::Disabled => {
                // Suppress both unsolicited tickets and those requested by the client.
                crypto.send_tls13_tickets = 0;
                crypto.max_tls13_tickets = 0;
                crypto.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
                0
            }
        };
        Ok(crypto)
    }
}

#[allow(missing_docs)]
#[n0_error::stack_error(derive, add_meta, from_sources)]
#[non_exhaustive]
pub enum TlsConfigError {
    #[error(
        "The configured crypto provider is missing support for TLS13_AES_128_GCM_SHA256, which is required for QUIC initial packets."
    )]
    CryptoProviderNoInitialCipherSuite {
        #[error(std_err)]
        source: noq::crypto::rustls::NoInitialCipherSuite,
    },
    #[error("The configured crypto provider is incompatible with iroh and QUIC encryption")]
    CryptoProviderIncompatible {
        #[error(std_err)]
        source: rustls::Error,
    },
}

#[cfg(all(test, with_crypto_provider))]
mod tests {
    use iroh_base::EndpointId;
    use rustls::{HandshakeKind, quic};

    use super::*;

    fn config(key: SecretKey, policy: Resumption) -> TlsConfig {
        TlsConfig::new(
            key,
            PeerTlsConfig::new().resumption(policy),
            DEFAULT_MAX_TLS_TICKETS,
            default_provider(),
        )
    }

    fn handshake(
        client: &rustls::ClientConfig,
        server: &rustls::ServerConfig,
        id: EndpointId,
    ) -> (quic::ClientConnection, bool) {
        let name = name::encode(id).try_into().unwrap();
        let mut client = quic::Connection::Client(
            quic::ClientConnection::new(Arc::new(client.clone()), quic::Version::V1, name, vec![])
                .unwrap(),
        );
        let mut server = quic::Connection::Server(
            quic::ServerConnection::new(Arc::new(server.clone()), quic::Version::V1, vec![])
                .unwrap(),
        );
        let offered = client.zero_rtt_keys().is_some();

        // Transfer each encryption level separately, including post-handshake tickets.
        fn transfer(from: &mut quic::Connection, to: &mut quic::Connection) -> bool {
            let mut flight = Vec::new();
            let changed = from.write_hs(&mut flight).is_some();
            if !flight.is_empty() {
                #[allow(deprecated)] // rustls 0.23.46 does not yet provide read_hs_in_space.
                to.read_hs(&flight).unwrap();
            }
            changed || !flight.is_empty()
        }
        while transfer(&mut client, &mut server) || transfer(&mut server, &mut client) {}
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(client.handshake_kind(), server.handshake_kind());
        let quic::Connection::Client(client) = client else {
            unreachable!()
        };
        (client, offered)
    }

    #[test]
    fn peer_resumption() {
        use Resumption::*;

        let policies = [Resumption::default(), WithoutEarlyData, Disabled];
        assert_eq!(policies[0], WithEarlyData);
        for outgoing in policies {
            for incoming in policies {
                let key = SecretKey::generate();
                let id = key.public();
                let client = config(SecretKey::generate(), outgoing)
                    .client_config(false)
                    .unwrap();
                let server = config(key, incoming).server_config(false).unwrap();
                if incoming == Disabled {
                    assert!(!server.ticketer.enabled());
                    assert!(!server.session_storage.can_cache());
                    assert_eq!(server.max_tls13_tickets, 0);
                }
                let (first, offered) = handshake(&client, &server, id);
                assert!(!offered);
                assert_eq!(first.handshake_kind(), Some(HandshakeKind::Full));
                assert_eq!(first.tls13_tickets_received() == 0, incoming == Disabled);

                let (second, offered) = handshake(&client, &server, id);
                let early = outgoing == WithEarlyData && incoming == WithEarlyData;
                assert_eq!(offered, early);
                assert_eq!(second.is_early_data_accepted(), early);
                let expected = if outgoing == Disabled || incoming == Disabled {
                    HandshakeKind::Full
                } else {
                    HandshakeKind::Resumed
                };
                assert_eq!(second.handshake_kind(), Some(expected));
            }
        }
    }

    #[test]
    fn reject_early_data_with_an_existing_ticket() {
        let key = SecretKey::generate();
        let id = key.public();
        let server = config(key.clone(), Resumption::WithEarlyData)
            .server_config(false)
            .unwrap();

        for (policy, expected) in [
            (Resumption::WithoutEarlyData, HandshakeKind::Resumed),
            (Resumption::Disabled, HandshakeKind::Full),
        ] {
            let client = config(SecretKey::generate(), Resumption::WithEarlyData)
                .client_config(false)
                .unwrap();
            handshake(&client, &server, id);

            let mut restricted = config(key.clone(), policy).server_config(false).unwrap();
            if policy == Resumption::WithoutEarlyData {
                // Keep the ticket valid so a fresh handshake cannot mask acceptance of early data.
                restricted.session_storage = server.session_storage.clone();
            }
            let (second, offered) = handshake(&client, &restricted, id);
            assert!(offered);
            assert_eq!(second.handshake_kind(), Some(expected));
            assert!(!second.is_early_data_accepted());
            assert_eq!(
                second.tls13_tickets_received() == 0,
                policy == Resumption::Disabled
            );
        }
    }
}
