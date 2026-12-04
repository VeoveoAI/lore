// SPDX-FileCopyrightText: 2026 Epic Games, Inc.
// SPDX-License-Identifier: MIT
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use lore_base::types::RepositoryId;
use lore_base::types::ScopeId;
use lore_proto::lore::model::v1 as model;
use lore_proto::lore::repository::v1 as proto;
use lore_proto::lore::repository::v1::repository_service_server::RepositoryService as RepositoryServiceV1;
use lore_proto::lore::repository::v1::repository_service_server::RepositoryServiceServer;
use lore_transport::auth::AuthEndpoint;
use lore_transport::connection::SuppliedCredentials;
use lore_transport::error::scope_request_error;
use lore_transport::grpc::AuthzInterceptor;
use lore_transport::grpc::GRPCAuth;
use lore_transport::grpc::GRPCConnection;
use lore_transport::grpc::PARTITION_ID_KEY;
use lore_transport::grpc::repository_client;
use lore_transport::grpc::repository_client::RepositoryService;
use lore_transport::types::ScopeQuery;
use tonic::Request;
use tonic::Response;
use tonic::Status;
use tonic::service::Routes;

/// A server that predates scopes answers `UNIMPLEMENTED`, which is `NotSupported`, and the
/// remote's refusals keep their kinds: a name or an ID it refuses, and a write the scope's state
/// refuses, are `InvalidArguments`.
#[test]
fn scope_statuses_map_to_their_errors() {
    assert!(scope_request_error(Status::unimplemented(""), "scope create").is_not_supported());
    assert!(
        scope_request_error(Status::invalid_argument("scope name"), "scope create")
            .is_invalid_arguments()
    );
    assert!(
        scope_request_error(Status::failed_precondition("archived"), "scope rename")
            .is_invalid_arguments()
    );
    assert!(
        scope_request_error(Status::already_exists("scope name a"), "scope create")
            .is_already_exists()
    );
    assert!(scope_request_error(Status::not_found("scope a"), "scope lookup").is_not_found());
    assert!(scope_request_error(Status::unavailable(""), "scope create").is_disconnected());
    assert!(scope_request_error(Status::permission_denied(""), "scope rename").is_not_authorized());
}

/// Every scope request to a server without the scope requests fails as `NotSupported`.
#[tokio::test]
async fn a_server_without_scopes_fails_every_scope_request_as_not_supported() {
    let (_, channel) = super::serve_logged(Routes::default()).await;
    let auth = Arc::new(parking_lot::RwLock::new(GRPCAuth::default()));
    let service = RepositoryService::for_partition(channel, RepositoryId::from([1u8; 16]), auth);
    let id = ScopeId::from([2u8; 16]);

    let failures = [
        (
            "scope create",
            service.scope_create(id, "release").await.map(|_| ()),
        ),
        (
            "scope lookup",
            service
                .scope_get(ScopeQuery::Name("release"))
                .await
                .map(|_| ()),
        ),
        (
            "scope rename",
            service.scope_rename(id, "release").await.map(|_| ()),
        ),
        ("scope archive", service.scope_archive(id).await.map(|_| ())),
    ];

    for (verb, result) in failures {
        assert!(
            result.as_ref().is_err_and(|err| err.is_not_supported()),
            "{verb}: {result:?}"
        );
    }
}

/// A repository server that answers each scope lookup with the next of its lookups, and counts
/// them. It refuses every other request.
#[derive(Default)]
struct ScriptedScopes {
    queries: Mutex<VecDeque<ExpectedQuery>>,
    lookups: Mutex<VecDeque<Result<proto::ScopeGetResponse, Status>>>,
    looked_up: AtomicUsize,
}

/// One repository query, including its caller credential and partition metadata.
struct ExpectedQuery {
    query: proto::repository_get_request::Query,
    partition: Option<RepositoryId>,
    token: &'static str,
    answer: Result<proto::RepositoryGetResponse, Status>,
}

/// The refusal of a request no scripted test sends.
fn not_scripted<T>() -> Result<Response<T>, Status> {
    Err(Status::unimplemented("not used by this test"))
}

#[tonic::async_trait]
impl RepositoryServiceV1 for ScriptedScopes {
    async fn repository_create(
        &self,
        _: Request<proto::RepositoryCreateRequest>,
    ) -> Result<Response<proto::RepositoryCreateResponse>, Status> {
        not_scripted()
    }

    async fn repository_delete(
        &self,
        _: Request<proto::RepositoryDeleteRequest>,
    ) -> Result<Response<proto::RepositoryDeleteResponse>, Status> {
        not_scripted()
    }

    async fn repository_rename(
        &self,
        _: Request<proto::RepositoryRenameRequest>,
    ) -> Result<Response<proto::RepositoryRenameResponse>, Status> {
        not_scripted()
    }

    async fn repository_get(
        &self,
        request: Request<proto::RepositoryGetRequest>,
    ) -> Result<Response<proto::RepositoryGetResponse>, Status> {
        let expected = self
            .queries
            .lock()
            .expect("the queries' lock")
            .pop_front()
            .expect("a scripted repository query");
        let partition = request
            .metadata()
            .get_bin(PARTITION_ID_KEY)
            .map(|value| value.to_bytes().expect("partition bytes").to_vec());
        let authorization = request
            .metadata()
            .get("authorization")
            .map(|value| value.to_str().expect("authorization text"));
        if request.get_ref().query.as_ref() != Some(&expected.query)
            || partition != expected.partition.map(|id| id.data().to_vec())
            || authorization != Some(format!("Bearer {}", expected.token).as_str())
        {
            return Err(Status::not_found("repository"));
        }
        expected.answer.map(Response::new)
    }

    type RepositoryListStream =
        tokio_stream::Iter<std::vec::IntoIter<Result<proto::RepositoryListResponse, Status>>>;

    async fn repository_list(
        &self,
        _: Request<proto::RepositoryListRequest>,
    ) -> Result<Response<Self::RepositoryListStream>, Status> {
        not_scripted()
    }

    async fn repository_metadata_get(
        &self,
        _: Request<proto::RepositoryMetadataGetRequest>,
    ) -> Result<Response<proto::RepositoryMetadataGetResponse>, Status> {
        not_scripted()
    }

    async fn repository_metadata_set(
        &self,
        _: Request<proto::RepositoryMetadataSetRequest>,
    ) -> Result<Response<proto::RepositoryMetadataSetResponse>, Status> {
        not_scripted()
    }

    async fn scope_create(
        &self,
        _: Request<proto::ScopeCreateRequest>,
    ) -> Result<Response<proto::ScopeCreateResponse>, Status> {
        not_scripted()
    }

    async fn scope_get(
        &self,
        _: Request<proto::ScopeGetRequest>,
    ) -> Result<Response<proto::ScopeGetResponse>, Status> {
        self.looked_up.fetch_add(1, Ordering::SeqCst);
        let answer = self
            .lookups
            .lock()
            .expect("the lookups' lock")
            .pop_front()
            .expect("a scripted lookup");
        answer.map(Response::new)
    }

    async fn scope_rename(
        &self,
        _: Request<proto::ScopeRenameRequest>,
    ) -> Result<Response<proto::ScopeRenameResponse>, Status> {
        not_scripted()
    }

    async fn scope_archive(
        &self,
        _: Request<proto::ScopeArchiveRequest>,
    ) -> Result<Response<proto::ScopeArchiveResponse>, Status> {
        not_scripted()
    }
}

/// The scope named `name`, as the remote sends it.
fn scope_message(name: &str) -> model::Scope {
    model::Scope {
        id: vec![name.len() as u8; 16].into(),
        name: name.to_string(),
        ..model::Scope::default()
    }
}

/// A client of a [`ScriptedScopes`] server, and the server.
async fn scripted(
    server: ScriptedScopes,
) -> (RepositoryService<AuthzInterceptor>, Arc<ScriptedScopes>) {
    let server = Arc::new(server);
    let (_, channel) = super::serve_logged(Routes::new(RepositoryServiceServer::from_arc(
        server.clone(),
    )))
    .await;
    let auth = Arc::new(parking_lot::RwLock::new(GRPCAuth::default()));
    (
        RepositoryService::for_partition(channel, RepositoryId::from([1u8; 16]), auth),
        server,
    )
}

/// A scope request the remote throttles is sent again, and answers with the next answer.
#[tokio::test]
async fn a_throttled_scope_request_is_sent_again() {
    let (service, server) = scripted(ScriptedScopes {
        lookups: Mutex::new(
            [
                Err(Status::resource_exhausted("slow down")),
                Ok(proto::ScopeGetResponse {
                    scope: Some(scope_message("release")),
                }),
            ]
            .into(),
        ),
        ..ScriptedScopes::default()
    })
    .await;

    let scope = service
        .scope_get(ScopeQuery::Name("release"))
        .await
        .expect("the answer after the throttled one");

    assert_eq!(scope.name, "release");
    assert_eq!(server.looked_up.load(Ordering::SeqCst), 2);
}

/// A scope response without a scope fails as internal, rather than answering a scope with a zero
/// ID.
#[tokio::test]
async fn a_scope_response_without_a_scope_fails() {
    let (service, _) = scripted(ScriptedScopes {
        lookups: Mutex::new([Ok(proto::ScopeGetResponse { scope: None })].into()),
        ..ScriptedScopes::default()
    })
    .await;

    let looked_up = service.scope_get(ScopeQuery::Name("release")).await;

    assert!(
        looked_up.as_ref().is_err_and(|err| err.is_internal()),
        "{looked_up:?}"
    );
}

/// An explicit ID can select its existing partition credential, while discovery by name and
/// with an explicit identity preserves the native discovery credential and carries no partition.
#[tokio::test]
async fn access_only_id_queries_select_their_partition_without_changing_discovery() {
    use proto::repository_get_request::Query;

    use crate::auth::stub::AUTHN_ONE;
    use crate::auth::stub::StubAuthentication;

    let granted = RepositoryId::from([3u8; 16]);
    let forbidden = RepositoryId::from([4u8; 16]);
    let access = "openshell:resolve:env:LORE_ACCESS_TOKEN";
    let answer = || proto::RepositoryGetResponse {
        repository: Some(model::Repository {
            id: granted.into(),
            name: "granted".to_string(),
            ..Default::default()
        }),
    };
    let server = Arc::new(ScriptedScopes {
        queries: Mutex::new(
            [
                ExpectedQuery {
                    query: Query::Id(granted.into()),
                    partition: Some(granted),
                    token: access,
                    answer: Ok(answer()),
                },
                ExpectedQuery {
                    query: Query::Id(forbidden.into()),
                    partition: Some(forbidden),
                    token: access,
                    answer: Err(Status::not_found("repository")),
                },
                ExpectedQuery {
                    query: Query::Name("granted".to_string()),
                    partition: None,
                    token: access,
                    answer: Ok(answer()),
                },
                ExpectedQuery {
                    query: Query::Name(granted.to_string()),
                    partition: None,
                    token: access,
                    answer: Ok(answer()),
                },
                ExpectedQuery {
                    query: Query::Id(granted.into()),
                    partition: None,
                    token: AUTHN_ONE,
                    answer: Ok(answer()),
                },
            ]
            .into(),
        ),
        ..Default::default()
    });
    let (address, channel) = super::serve_logged(Routes::new(RepositoryServiceServer::from_arc(
        server.clone(),
    )))
    .await;
    let connection = Arc::new(GRPCConnection::for_test(
        format!("http://example.com:{}", address.port())
            .parse()
            .expect("the credential recipient URL"),
        channel,
    ));
    let stub = StubAuthentication::new(|_, _| panic!("supplied tokens must not be exchanged"));
    let endpoint = AuthEndpoint::new("stub-auth://query.invalid".to_string(), stub.clone());
    let credentials = Arc::new(SuppliedCredentials::new("", access));
    let service = repository_client(connection.clone(), &endpoint, "factory", &credentials)
        .await
        .expect("the repository client");

    assert_eq!(
        service
            .query(Some(granted), None)
            .await
            .expect("granted ID")
            .id,
        granted
    );
    assert!(
        service
            .query(Some(forbidden), None)
            .await
            .is_err_and(|error| error.is_not_found())
    );
    assert_eq!(
        service
            .query(None, Some("granted"))
            .await
            .expect("named repository")
            .id,
        granted
    );
    assert_eq!(
        service
            .query(None, Some(&granted.to_string()))
            .await
            .expect("hex-like name")
            .id,
        granted
    );

    assert_eq!(
        connection.authorization_count(),
        1,
        "ID queries retain only discovery auth"
    );

    let both = Arc::new(SuppliedCredentials::new(AUTHN_ONE, access));
    let discovery = repository_client(connection, &endpoint, "alice", &both)
        .await
        .expect("the explicit identity client");
    assert_eq!(
        discovery
            .query(Some(granted), None)
            .await
            .expect("identity discovery")
            .id,
        granted
    );
    assert!(server.queries.lock().expect("the queries' lock").is_empty());
    assert_eq!(stub.exchanges(), 0);
}
