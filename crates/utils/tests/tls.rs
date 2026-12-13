#![cfg(not(target_family = "wasm"))]

use std::sync::Once;
use std::time::Duration;

use rstest::rstest;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{NamedGroup, ServerConfig};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint};

#[rstest]
#[case::hybrid(true, NamedGroup::X25519MLKEM768)]
#[case::classical_only(false, NamedGroup::X25519)]
#[tokio::test]
async fn grpc_key_exchange(
    #[case] hybrid: bool,
    #[case] expected: NamedGroup,
) -> anyhow::Result<()> {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| miden_node_utils::install_tls_provider().unwrap());

    // Use an independent implementation on the server and let the client choose the group.
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx_group::X25519];
    if hybrid {
        provider.kx_groups.push(kx_group::X25519MLKEM768);
    }
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    let mut server = ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key.into())?;
    server.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(std::sync::Arc::new(server));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls = ClientTlsConfig::new()
        .domain_name("localhost")
        .ca_certificate(Certificate::from_pem(cert.pem()));
    let endpoint =
        Endpoint::from_shared(format!("https://{}", listener.local_addr()?))?.tls_config(tls)?;

    let accept = async {
        let (socket, _) = listener.accept().await?;
        acceptor.accept(socket).await
    };
    let (stream, channel) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(accept, endpoint.connect())
    })
    .await?;
    let _channel = channel?;
    let stream = stream?;
    let group = stream.get_ref().1.negotiated_key_exchange_group().unwrap();
    assert_eq!(group.name(), expected);
    Ok(())
}
