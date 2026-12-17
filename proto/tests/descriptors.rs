use std::collections::BTreeSet;

#[test]
fn methods_have_dedicated_request_and_response_messages() {
    let descriptors = [
        miden_node_proto_build::rpc_api_descriptor(),
        miden_node_proto_build::rpc_v2_api_descriptor(),
        miden_node_proto_build::remote_prover_api_descriptor(),
        miden_node_proto_build::note_transport_api_descriptor(),
        #[cfg(feature = "internal")]
        miden_node_proto_build::ntx_builder_api_descriptor(),
        #[cfg(feature = "internal")]
        miden_node_proto_build::sequencer_api_descriptor(),
        #[cfg(feature = "internal")]
        miden_node_proto_build::sequencer_v2_api_descriptor(),
        #[cfg(feature = "internal")]
        miden_node_proto_build::validator_api_descriptor(),
    ];
    let mut services = BTreeSet::new();
    let mut messages = BTreeSet::new();

    for descriptor in &descriptors {
        for file in &descriptor.file {
            for service in &file.service {
                let service_name = format!("{}.{}", file.package(), service.name());
                if !services.insert(service_name.clone()) {
                    continue;
                }
                for method in &service.method {
                    for (message, suffix) in
                        [(method.input_type(), "Request"), (method.output_type(), "Response")]
                    {
                        let prefix = format!(".{}.", file.package());
                        assert!(
                            message.starts_with(&prefix),
                            "{service_name}.{} must own its {suffix} message: {message}",
                            method.name(),
                        );
                        assert!(
                            message.ends_with(&format!("{}{suffix}", method.name())),
                            "{service_name}.{} must name its {suffix} message after the method: {message}",
                            method.name(),
                        );
                        assert!(
                            messages.insert(message.to_owned()),
                            "{service_name}.{} shares endpoint message {message}",
                            method.name(),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn public_descriptors_exclude_internal_services() {
    for descriptor in [
        miden_node_proto_build::rpc_api_descriptor(),
        miden_node_proto_build::rpc_v2_api_descriptor(),
        miden_node_proto_build::remote_prover_api_descriptor(),
        miden_node_proto_build::note_transport_api_descriptor(),
    ] {
        for file in &descriptor.file {
            if !file.service.is_empty() {
                assert!(
                    matches!(
                        file.package(),
                        "miden.node.v1"
                            | "miden.node.v2"
                            | "miden.remote_prover.v1"
                            | "miden.note_transport.v1"
                    ),
                    "public reflection exposes {}",
                    file.package(),
                );
            }
        }
    }
}

#[test]
fn descriptors_embed_their_dependencies() {
    let descriptors = [
        miden_node_proto_build::rpc_api_descriptor(),
        miden_node_proto_build::rpc_v2_api_descriptor(),
        miden_node_proto_build::remote_prover_api_descriptor(),
        miden_node_proto_build::note_transport_api_descriptor(),
        #[cfg(feature = "internal")]
        miden_node_proto_build::ntx_builder_api_descriptor(),
        #[cfg(feature = "internal")]
        miden_node_proto_build::sequencer_api_descriptor(),
        #[cfg(feature = "internal")]
        miden_node_proto_build::sequencer_v2_api_descriptor(),
        #[cfg(feature = "internal")]
        miden_node_proto_build::validator_api_descriptor(),
    ];

    for descriptor in &descriptors {
        let file_names = descriptor
            .file
            .iter()
            .filter_map(|file| file.name.as_deref())
            .collect::<BTreeSet<_>>();

        for file in &descriptor.file {
            for dependency in &file.dependency {
                assert!(
                    file_names.contains(dependency.as_str()),
                    "{} does not embed dependency {dependency}",
                    file.name(),
                );
            }
        }
    }
}

#[test]
fn note_transport_fetch_bounds_are_message_fields() {
    let descriptor = miden_node_proto_build::note_transport_api_descriptor();
    let file = descriptor
        .file
        .iter()
        .find(|file| {
            file.package() == "miden.note_transport.v1"
                && file.message_type.iter().any(|message| message.name() == "FetchNotesRequest")
        })
        .unwrap();
    for (name, number) in [("FetchNotesRequest", 3), ("FetchNotesResponse", 4)] {
        let message = file.message_type.iter().find(|message| message.name() == name).unwrap();
        let field = message.field.iter().find(|field| field.name() == "sync_to").unwrap();
        assert_eq!(field.number(), number);
        assert_eq!(field.type_name(), ".miden.note_transport.v1.FetchNotesCursor");
    }
}

#[test]
fn node_service_versions_expose_their_sync_contracts() {
    let methods = |package: &str| {
        let descriptor = if package == "miden.node.v2" {
            miden_node_proto_build::rpc_v2_api_descriptor()
        } else {
            miden_node_proto_build::rpc_api_descriptor()
        };
        descriptor
            .file
            .iter()
            .find(|file| file.package() == package)
            .unwrap()
            .service
            .iter()
            .find(|service| service.name() == "NodeService")
            .unwrap()
            .method
            .iter()
            .map(|method| (method.name().to_owned(), method.server_streaming()))
            .collect::<BTreeSet<_>>()
    };

    let v2 = methods("miden.node.v2");
    assert_eq!(
        v2,
        BTreeSet::from(
            [
                ("Status", false),
                ("GetLimits", false),
                ("GetNetworkNoteStatus", false),
                ("GetBlockByNumber", false),
                ("GetBlockHeaderByNumber", false),
                ("GetCodeWitnesses", false),
                ("GetNotesById", false),
                ("GetNoteScriptByRoot", false),
                ("GetTransactionEncryptionKey", false),
                ("SubmitProvenTx", false),
                ("SubmitProvenTxBatch", false),
                ("BlockSubscription", true),
                ("ProofSubscription", true),
                ("GetAccountInfos", false),
                ("GetAccountWitnesses", false),
                ("GetAccountVaultWitnesses", false),
                ("GetAccountStorageWitnesses", false),
                ("GetTransactionsById", true),
                ("SyncAccount", false),
                ("SyncCodeRegistry", false),
                ("SyncChainMmr", false),
                ("SyncAccountStorageMaps", true),
                ("SyncAccountVault", true),
                ("SyncNotes", true),
                ("SyncNullifiers", true),
                ("SyncTransactions", true),
            ]
            .map(|(name, streaming)| (name.to_owned(), streaming))
        )
    );

    let v1 = methods("miden.node.v1");
    for name in ["RegisterAccount", "IsAccountAllowed", "IsInvitationCodeValid"] {
        assert!(v1.contains(&(name.to_owned(), false)));
    }
    for (name, streaming) in &v2 {
        match name.as_str() {
            "GetCodeWitnesses"
            | "GetAccountInfos"
            | "GetAccountWitnesses"
            | "GetAccountVaultWitnesses"
            | "GetAccountStorageWitnesses"
            | "SyncAccount"
            | "SyncCodeRegistry"
            | "GetTransactionsById" => {
                assert!(!v1.iter().any(|(v, _)| v == name));
            },
            name if name.starts_with("Sync") => assert!(v1.contains(&(name.to_owned(), false))),
            _ => assert!(v1.contains(&(name.clone(), *streaming))),
        }
    }
    let versioned_methods: BTreeSet<_> =
        v1.into_iter().filter(|(name, _)| name.ends_with("V2")).collect();
    assert_eq!(versioned_methods, BTreeSet::from([("SyncChainMmrV2".to_owned(), false)]));
}
