use super::*;

fn resolver(sources: &[&str]) -> ClientAddressResolver {
    ClientAddressResolver::new(&RequestProperties {
        trusted_proxies: sources.iter().map(|source| source.parse().unwrap()).collect(),
        ..Default::default()
    })
}

#[tokio::test]
async fn untrusted_peers_cannot_supply_client_addresses() {
    let resolver = resolver(&["10.42.0.0/16"]);
    let peer = "192.0.2.1".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", "not-an-ip".parse().unwrap());
    headers.insert("x-envoy-external-address", "203.0.113.99".parse().unwrap());
    assert_eq!(resolver.client_ip(peer, &headers).await.unwrap(), peer);
}

#[tokio::test]
async fn trusts_only_the_proxy_tail_and_ignores_client_supplied_prefixes() {
    let resolver = resolver(&["10.42.0.0/16"]);
    let peer = "10.42.0.5".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.append("x-forwarded-for", "203.0.113.99".parse().unwrap());
    headers.append("x-forwarded-for", "198.51.100.1, 10.42.0.6".parse().unwrap());
    headers.insert("x-envoy-external-address", "203.0.113.77".parse().unwrap());
    assert_eq!(
        resolver.client_ip(peer, &headers).await.unwrap(),
        "198.51.100.1".parse::<IpAddr>().unwrap()
    );
    headers.insert("x-forwarded-for", "not-an-ip".parse().unwrap());
    assert!(resolver.client_ip(peer, &headers).await.is_err());
}

#[tokio::test]
async fn normalizes_ipv4_mapped_ipv6_and_preserves_direct_peer_fallback() {
    let resolver = resolver(&["fd00::/64"]);
    let peer = "fd00::5".parse().unwrap();
    let mut headers = HeaderMap::new();
    assert_eq!(resolver.client_ip(peer, &headers).await.unwrap(), peer);
    headers.insert("x-forwarded-for", "::ffff:198.51.100.1".parse().unwrap());
    assert_eq!(
        resolver.client_ip(peer, &headers).await.unwrap(),
        "198.51.100.1".parse::<IpAddr>().unwrap()
    );
}

#[tokio::test]
async fn dns_peers_are_cached_and_retired_addresses_expire() {
    let resolver = resolver(&["localhost"]);
    let peer = "127.0.0.1".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", "198.51.100.1".parse().unwrap());
    assert_eq!(
        resolver.client_ip(peer, &headers).await.unwrap(),
        "198.51.100.1".parse::<IpAddr>().unwrap()
    );
    let retired = "192.0.2.99".parse().unwrap();
    *resolver.peers.lock().await = Some(ProxyPeers {
        addresses: BTreeSet::from([retired]),
        expires_at: Instant::now() + Duration::from_secs(5),
    });
    assert!(resolver.trusted(retired).await);
    resolver.peers.lock().await.as_mut().unwrap().expires_at =
        Instant::now() - Duration::from_secs(1);
    assert!(!resolver.trusted(retired).await);
    assert!(resolver.trusted(peer).await);
}

#[test]
fn forwarding_sources_serialize_as_one_clean_list_of_networks_or_dns_names() {
    let sources: Vec<TrustedProxy> =
        serde_yaml::from_str("[10.42.0.0/16, envoy-gateway.namespace.svc, 'fd00::1']").unwrap();
    assert_eq!(sources.len(), 3);
    let text = serde_json::to_value(&sources).unwrap();
    assert_eq!(text[0], "10.42.0.0/16");
    assert_eq!(text[1], "envoy-gateway.namespace.svc");
    assert_eq!(text[2], "fd00::1/128");
    for invalid in [
        "",
        "10.42.0.1/99",
        "999.1.2.3",
        "https://gateway",
        "gateway:443",
        "*.namespace.svc",
        "gateway..svc",
    ] {
        assert!(invalid.parse::<TrustedProxy>().is_err(), "{invalid}");
    }
}
