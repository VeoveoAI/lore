// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
use std::sync::Arc;

use async_trait::async_trait;
pub use rs_consul::Config;
pub use rs_consul::Consul;
use rs_consul::ConsulBuilder;
use rs_consul::ConsulError;
use rs_consul::GetServiceNodesRequest;
use rs_consul::QueryOptions;
use rs_consul::ResponseMeta;
use rs_consul::ServiceNode;

use crate::consul::ConsulClient;

/// A Consul client whose HTTPS connections take their cipher suites and key exchange groups from
/// `provider`, and trust Mozilla's root certificates as rs-consul's own client does.
pub fn consul_with_provider(
    config: Config,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<Consul, rustls::Error> {
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(provider)?
        .https_or_http()
        .enable_http1()
        .build();
    let https_client = config.hyper_builder.build(https);
    Ok(ConsulBuilder::new(config)
        .with_https_client(https_client)
        .build())
}

#[derive(Debug)]
pub struct RsConsul(Consul);

impl From<rs_consul::Consul> for RsConsul {
    fn from(value: rs_consul::Consul) -> Self {
        RsConsul(value)
    }
}

#[async_trait]
impl ConsulClient for RsConsul {
    async fn get_service_nodes<'a>(
        &self,
        request: GetServiceNodesRequest<'a>,
        query_opts: Option<QueryOptions>,
    ) -> Result<ResponseMeta<Vec<ServiceNode>>, ConsulError> {
        self.0.get_service_nodes(request, query_opts).await
    }
}
