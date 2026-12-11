use std::collections::{BTreeMap, HashSet};
use std::fmt::Write;
use std::path::Path;
use std::process::Command;

use codegen::{Function, Impl, Module, Trait, Type};
use fs_err as fs;
use miden_node_proto_build::{
    note_transport_api_descriptor,
    ntx_builder_api_descriptor,
    remote_prover_api_descriptor,
    rpc_api_descriptor,
    rpc_v2_api_descriptor,
    sequencer_v2_api_descriptor,
    validator_api_descriptor,
};
use miette::{Context, IntoDiagnostic};
use prost_types::{DescriptorProto, MethodDescriptorProto, ServiceDescriptorProto};
use tonic_prost_build::FileDescriptorSet;

/// Generates Rust protobuf bindings using `miden-node-proto-build`.
fn main() -> miette::Result<()> {
    let dst_dir = build_rs::input::out_dir().join("generated");

    // Remove all existing files.
    let _ = fs::remove_dir_all(&dst_dir);
    fs::create_dir(&dst_dir)
        .into_diagnostic()
        .wrap_err("creating destination folder")?;

    let descriptor_sets = [
        note_transport_api_descriptor(),
        rpc_api_descriptor(),
        rpc_v2_api_descriptor(),
        remote_prover_api_descriptor(),
        validator_api_descriptor(),
        ntx_builder_api_descriptor(),
        sequencer_v2_api_descriptor(),
    ];

    for file_descriptors in &descriptor_sets {
        generate_bindings(file_descriptors, &dst_dir)?;
    }

    let client_dst_dir = build_rs::input::out_dir().join("client_facades");
    let _ = fs::remove_dir_all(&client_dst_dir);
    fs::create_dir_all(&client_dst_dir)
        .into_diagnostic()
        .wrap_err("creating client facade folder")?;
    generate_client_facades(&descriptor_sets, &client_dst_dir)?;
    generate_mod_rs(&client_dst_dir, "client_facades")
        .into_diagnostic()
        .wrap_err("generating client facade mod.rs")?;
    rustfmt_generated(&client_dst_dir)?;

    let server_dst_dir = dst_dir.join("server");
    fs::create_dir_all(&server_dst_dir)
        .into_diagnostic()
        .wrap_err("creating server destination folder")?;

    generate_server_modules(&descriptor_sets, &server_dst_dir)?;

    generate_mod_rs(&server_dst_dir, "generated")
        .into_diagnostic()
        .wrap_err("generating server mod.rs")?;

    generate_mod_rs(&dst_dir, "generated")
        .into_diagnostic()
        .wrap_err("generating mod.rs")?;

    rustfmt_generated(&dst_dir)?;
    Ok(())
}

/// Generates typed client declarations from every service descriptor.
///
/// The Rust macro in `clients` supplies deadline enforcement and forwarding. Descriptors supply
/// service paths, method names, and types, so adding an RPC needs no separate method or service list.
fn generate_client_facades(
    descriptor_sets: &[FileDescriptorSet],
    dst_dir: &Path,
) -> miette::Result<()> {
    let mut generated = HashSet::new();
    for file in descriptor_sets.iter().flat_map(|fds| &fds.file) {
        for service in &file.service {
            if !generated.insert((file.package(), service.name())) {
                continue;
            }
            let module = to_snake_case(service.name());
            let client = format!("{}Client", service.name());
            let package = file.package().replace('.', "::");
            let mut contents = format!(
                "grpc_client! {{ {client}, crate::generated::{package}::{module}_client::{client}<crate::clients::InterceptedChannel>, {{\n"
            );
            for method in &service.method {
                miette::ensure!(!method.client_streaming(), "client streams are not supported");
                let request = grpc_path_to_generated(method.input_type());
                let response = grpc_path_to_generated(method.output_type());
                let response = if method.server_streaming() {
                    format!("tonic::Streaming<{response}>")
                } else {
                    response
                };
                let comment = if method.server_streaming() {
                    "Establishes a subscription within the configured budget; the returned stream has no lifetime deadline."
                } else {
                    "Completes the unary response, including body and trailers, within the configured budget."
                };
                if method.options.as_ref().is_some_and(prost_types::MethodOptions::deprecated) {
                    contents.push_str("#[expect(deprecated, reason = \"forwards to the deprecated tonic method\")]\n#[deprecated]\n");
                }
                writeln!(
                    contents,
                    "/// {comment}\nfn {}({request}) -> {response};",
                    to_snake_case(method.name())
                )
                .unwrap();
            }
            contents.push_str("}}\n");
            fs::write(
                dst_dir.join(format!("{}_{}.rs", file.package().replace('.', "_"), module)),
                contents,
            )
            .into_diagnostic()
            .wrap_err("writing client facade")?;
        }
    }
    Ok(())
}

/// Generates protobuf bindings from the given file descriptor set and stores them in the given
/// destination directory.
fn generate_bindings(file_descriptors: &FileDescriptorSet, dst_dir: &Path) -> miette::Result<()> {
    let mut prost_config = tonic_prost_build::Config::new();
    for &(proto_path, rust_path) in miden_objects::EXTERN_PATHS {
        prost_config.extern_path(proto_path, rust_path);
    }
    prost_config.skip_debug(["RegisterAccountRequest", "IsInvitationCodeValidRequest"]);

    let mut messages = Vec::new();
    for file in &file_descriptors.file {
        let package = file.package();
        if package == "google.protobuf"
            || miden_objects::EXTERN_PATHS
                .iter()
                .any(|(path, _)| path.trim_start_matches('.') == package)
        {
            continue;
        }
        collect_message_names(package, &file.message_type, &mut messages);
    }
    miden_protobuf::build::configure_proto_decode_fields(
        &mut prost_config,
        file_descriptors,
        messages.iter().map(String::as_str),
    )
    .into_diagnostic()
    .wrap_err("configuring protobuf decoding")?;

    // Protobuf does not support the optional keyword on a oneof. Use a suffix match so the
    // attribute does not apply to the variants.
    prost_config.field_attribute(
        "miden.node.v1.GetAccountRequest.AccountDetailRequest.storage_request",
        "#[proto_decode(optional)]",
    );

    prost_config.field_attribute(
        "miden.node.v1.GetAccountRequest.AccountDetailRequest.vault_request",
        "#[proto_decode(optional)]",
    );

    // Generate the stub of the user facing server from its proto file
    tonic_prost_build::configure()
        .server_mod_attribute(".", "#[allow(deprecated, clippy::mixed_attributes_style)]")
        .server_attribute(
            ".",
            r#"#[deprecated(note = "use the service constructors in `miden_node_proto::server` instead")]"#,
        )
        .out_dir(dst_dir)
        .compile_fds_with_config(file_descriptors.clone(), prost_config)
        .into_diagnostic()
        .wrap_err("compiling protobufs")?;

    Ok(())
}

fn collect_message_names(parent: &str, descriptors: &[DescriptorProto], names: &mut Vec<String>) {
    for descriptor in descriptors {
        let name = format!("{parent}.{}", descriptor.name());
        // The derive adds Debug without field redaction. Keep invitation codes out of Debug output.
        if name == "miden.node.v1.RegisterAccountRequest"
            || name == "miden.node.v1.IsInvitationCodeValidRequest"
        {
            continue;
        }
        collect_message_names(&name, &descriptor.nested_type, names);
        names.push(name);
    }
}

fn rustfmt_generated(dir: &Path) -> miette::Result<()> {
    let mut rs_files = Vec::new();
    collect_rs_files(dir, &mut rs_files)?;

    if rs_files.is_empty() {
        return Ok(());
    }

    // Ignore the output and exit status. The `rustfmt` binary prints a warning and exits with
    // status code 1 when the component is not installed. Generated files can remain unformatted.
    let _output = Command::new("rustfmt")
        .args(["--edition", "2024"])
        .args(&rs_files)
        .output()
        .into_diagnostic()
        .wrap_err("running rustfmt on generated files")?;

    Ok(())
}

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> miette::Result<()> {
    for entry in fs_err::read_dir(dir).into_diagnostic()? {
        let entry = entry.into_diagnostic()?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// Generate `mod.rs` which includes all files in the folder as submodules.
fn generate_mod_rs(dst_dir: impl AsRef<Path>, include_root: &str) -> std::io::Result<()> {
    let mut modules = ModuleTree::default();
    let is_server_dir = dst_dir.as_ref().file_name().is_some_and(|name| name == "server");

    for entry in fs::read_dir(dst_dir.as_ref())? {
        let entry = entry?;
        let path = entry.path();

        if path.is_file() {
            let stem = path.file_stem().and_then(|f| f.to_str()).expect("Could not get file name");
            let file = path.file_name().and_then(|f| f.to_str()).expect("Could not get file name");
            let prefix = if is_server_dir { "server/" } else { "" };
            modules.insert(stem.split('.'), format!("{prefix}{file}"));
        } else if path.is_dir() {
            let module =
                path.file_name().and_then(|f| f.to_str()).expect("Could not get directory name");
            modules.directories.push(module.to_string());
        }
    }

    fs::write(dst_dir.as_ref().join("mod.rs"), modules.render(include_root))
}

#[derive(Default)]
struct ModuleTree {
    files: BTreeMap<String, ModuleTree>,
    directories: Vec<String>,
    path: Option<String>,
}

impl ModuleTree {
    fn insert<'a>(&mut self, mut segments: impl Iterator<Item = &'a str>, path: String) {
        if let Some(segment) = segments.next() {
            self.files.entry(segment.to_string()).or_default().insert(segments, path);
        } else {
            self.path = Some(path);
        }
    }

    fn render(&self, include_root: &str) -> String {
        let mut output = String::new();
        for directory in &self.directories {
            let _ = writeln!(output, "pub mod {directory};");
        }
        for (name, module) in &self.files {
            let _ = writeln!(output, "pub mod {name} {{");
            if let Some(path) = &module.path {
                let _ = writeln!(
                    output,
                    "include!(concat!(env!(\"OUT_DIR\"), \"/{include_root}/{path}\"));"
                );
            }
            output.push_str(&module.render(include_root));
            output.push_str("}\n");
        }
        output
    }
}

/// Generate server facade modules (one per service) from the provided descriptor sets.
fn generate_server_modules(
    descriptor_sets: &[FileDescriptorSet],
    dst_dir: &Path,
) -> miette::Result<()> {
    let mut generated: HashSet<(String, String)> = HashSet::new();

    for fds in descriptor_sets {
        for file in &fds.file {
            let package = file.package.as_deref().unwrap_or_default();

            for service in &file.service {
                let service_name = service.name.as_deref().unwrap_or("Service");
                let key = (package.to_string(), service_name.to_string());
                if !generated.insert(key) {
                    continue;
                }

                let service_name = to_snake_case(service_name);
                let module_name = format!("{}_{}", package.replace('.', "_"), service_name);

                let contents =
                    Service::from_descriptor(service, package)?.generate().scope().to_string();

                let path = dst_dir.join(format!("{module_name}.rs"));
                fs::write(path, contents).into_diagnostic().wrap_err("writing server module")?;
            }
        }
    }

    Ok(())
}

struct Service {
    name: String,
    package: String,
    unary_methods: Vec<UnaryMethod>,
    server_streams: Vec<ServerStream>,
}

struct UnaryMethod {
    name: String,
    request: String,
    response: String,
}

struct ServerStream {
    name: String,
    request: String,
    response: String,
}

impl Service {
    fn from_descriptor(descriptor: &ServiceDescriptorProto, package: &str) -> miette::Result<Self> {
        let name = descriptor.name().to_string();
        let unary_methods = descriptor
            .method
            .iter()
            .filter(|method| !method.client_streaming() && !method.server_streaming())
            .map(UnaryMethod::from_descriptor)
            .collect();
        let server_streams = descriptor
            .method
            .iter()
            .filter(|method| method.server_streaming())
            .map(ServerStream::from_descriptor)
            .collect();
        let package = package.replace('.', "::");

        // We don't have any client streams, so no need to support them.
        miette::ensure!(
            !descriptor.method.iter().any(MethodDescriptorProto::client_streaming),
            "client streams are not supported"
        );

        Ok(Self {
            name,
            package,
            unary_methods,
            server_streams,
        })
    }

    /// Generates a module containing the service's interface and implementation, including the
    /// methods.
    fn generate(&self) -> Module {
        let mut module = Module::new(&self.name);

        module.push_fn(self.service_constructor("service", "T", "new"));
        module.push_fn(self.service_constructor(
            "service_from_arc",
            "std::sync::Arc<T>",
            "from_arc",
        ));
        module.push_fn(self.service_name());
        module.push_trait(self.service_trait());
        module.push_impl(self.blanket_impl());
        module.push_impl(self.tonic_impl());

        for method in &self.unary_methods {
            module.push_trait(method.as_trait());
        }

        for stream in &self.server_streams {
            module.push_trait(stream.as_trait());
        }

        module
    }

    /// The trait describing the service's interface.
    ///
    /// This is a super trait consisting of all the gRPC method traits for this service.
    ///
    /// ```rust
    /// trait <Self::name()Service>:
    ///   method[0]::trait() +
    ///   method[1]::trait() +
    ///   ...
    ///   method[N]::trait(),
    /// {}
    /// ```
    fn service_trait(&self) -> Trait {
        let mut ret = Trait::new(format!("{}Service", self.name));
        ret.vis("pub");

        for method in &self.unary_methods {
            ret.parent(method.as_trait().ty());
        }

        for stream in &self.server_streams {
            ret.parent(stream.as_trait().ty());
        }

        ret
    }

    /// The blanket implementation of the the service's trait, for all `T` that implement all
    /// required gRPC methods.
    ///
    /// ```rust
    /// impl<T> <Self::service_trait()> for T
    /// where T:
    ///   method[0]::trait() +
    ///   method[1]::trait() +
    ///   ...
    ///   method[N]::trait(),
    /// {}
    /// ```
    fn blanket_impl(&self) -> Impl {
        let mut ret = Impl::new("T");
        ret.generic("T").impl_trait(self.service_trait().ty());

        for method in &self.unary_methods {
            ret.bound("T", method.as_trait().ty());
        }

        for stream in &self.server_streams {
            ret.bound("T", stream.as_trait().ty());
        }

        ret
    }

    /// Blanket implementation for all T that implement our service trait, for the tonic generated
    /// trait.
    ///
    /// ```rust
    /// #[tonic::async_trait]
    /// impl<T> tonic::generated::service_trait for T
    /// where T:
    ///     <Self::service_trait()> + Send + Sync + 'static {
    ///
    ///     async fn tonic_method[0](request) -> response {
    ///         <T as method[0].trait>::full(self, request.into_inner()).await.map(tonic::Response::new)
    ///     }
    ///
    ///     ...
    /// }
    /// ```
    fn tonic_impl(&self) -> Impl {
        let tonic_path = self.tonic_trait_path();

        let mut ret = Impl::new("T");
        ret.generic("T")
            .bound("T", self.service_trait().ty())
            .bound("T", "Send")
            .bound("T", "Sync")
            .bound("T", "'static")
            .impl_trait(tonic_path)
            .r#macro("#[tonic::async_trait]");

        for method in &self.unary_methods {
            ret.push_fn(method.tonic_impl());
        }

        for stream in &self.server_streams {
            ret.push_fn(stream.tonic_impl());
            ret.associate_type(stream.associated_type().0, stream.associated_type().1);
        }

        ret
    }

    /// Constructs the underlying tonic server so callers can configure its transport limits.
    fn service_constructor(&self, name: &str, input: &str, constructor: &str) -> Function {
        let mut ret = Function::new(name);
        ret.vis("pub")
            .attr("allow(deprecated)")
            .generic("T")
            .arg("service", input)
            .ret(format!("{}<T>", self.tonic_server_path()))
            .bound("T", self.service_trait().ty())
            .bound("T", "Send")
            .bound("T", "Sync")
            .bound("T", "'static")
            .line(format!("{}::{constructor}(service)", self.tonic_server_path()));

        ret
    }

    /// Returns the gRPC service name used by tonic routing and health reporting.
    fn service_name(&self) -> Function {
        let mut ret = Function::new("service_name");
        ret.vis("pub").attr("allow(deprecated)").ret("&'static str").line(format!(
            "<{}::<()> as tonic::server::NamedService>::NAME",
            self.tonic_server_path()
        ));

        ret
    }

    /// Returns the full path to the service's trait.
    fn tonic_trait_path(&self) -> String {
        format!(
            "crate::generated::{}::{}_server::{}",
            self.package,
            to_snake_case(&self.name),
            self.name
        )
    }

    /// Returns the full path to the generated server struct.
    fn tonic_server_path(&self) -> String {
        format!("{}Server", self.tonic_trait_path())
    }
}

impl UnaryMethod {
    fn from_descriptor(descriptor: &MethodDescriptorProto) -> Self {
        let name = descriptor.name().to_string();

        let request = grpc_path_to_generated(descriptor.input_type());
        let response = grpc_path_to_generated(descriptor.output_type());

        Self { name, request, response }
    }

    /// Function invoking the method handler and mapping from/to tonic's request/response.
    ///
    /// ```rust
    /// async fn <Method::name::snake_case>(
    ///     request: tonic::Request<<Method::request>>,
    /// ) -> tonic::Result<tonic::Response<<Method::response>>> {
    ///     <T as <<Method::name>>::full(self, request).await.map(tonic::Response::new)
    /// }
    /// ```
    fn tonic_impl(&self) -> Function {
        let mut ret = Function::new(to_snake_case(&self.name));
        ret.set_async(true)
            .arg_ref_self()
            .arg("request", format!("tonic::Request<{}>", self.request))
            .ret(format!("tonic::Result<tonic::Response<{}>>", self.response))
            .line("#[allow(clippy::unit_arg)]")
            .line(format!(
                "<T as {}>::full(self, request).await.map(tonic::Response::new)",
                self.name
            ));

        ret
    }

    /// This method's trait definition.
    ///
    /// ```rust
    /// trait <Method::name> {
    ///     const DECODE_EXECUTION: crate::DecodeExecution = crate::DecodeExecution::Inline;
    ///     type Input: Send + 'static;
    ///     type Output;
    ///
    ///     fn decode(request: <Method::request>) -> tonic::Result<Self::Input>;
    ///     fn encode(output: Self::Output) -> tonic::Result<Method::response>;
    ///     async fn handle(
    ///         &self,
    ///         input: Self::Input,
    ///         metadata: &tonic::metadata::MetadataMap,
    ///         extensions: &tonic::codegen::http::Extensions,
    ///     ) -> tonic::Result<Self::Output>;
    ///
    ///     async fn full(
    ///         &self,
    ///         request: tonic::Request<<Method::Request>>,
    ///     ) -> tonic::Result<<Method::response>> {
    ///         let (metadata, extensions, message) = request.into_parts();
    ///         miden_node_tracing::Span::current().record("rpc.request.size", prost::Message::encoded_len(&message));
    ///         let input = Self::DECODE_EXECUTION.run(move || Self::decode(message)).await?;
    ///         let output = self.handle(input, &metadata, &extensions).await?;
    ///         let response = Self::encode(output)?;
    ///         miden_node_tracing::Span::current().record("rpc.response.size", prost::Message::encoded_len(&response));
    ///         Ok(response)
    ///     }
    /// }
    // /// ```
    fn as_trait(&self) -> Trait {
        let mut ret = Trait::new(&self.name);
        ret.vis("pub");
        ret.attr("tonic::async_trait");
        add_decode_policy(&mut ret);
        ret.associated_type("Output");
        ret.new_fn("check_admission")
            .doc("Checks whether the service can accept the request before domain decoding.")
            .arg_ref_self()
            .ret("tonic::Result<()>")
            .line("Ok(())");

        ret.new_fn("decode")
            .arg("request", &self.request)
            .ret("tonic::Result<Self::Input>");

        ret.new_fn("encode")
            .arg("output", "Self::Output")
            .ret(format!("tonic::Result<{}>", self.response));

        ret.new_fn("handle")
            .set_async(true)
            .arg_ref_self()
            .arg("input", "Self::Input")
            .arg("metadata", "&tonic::metadata::MetadataMap")
            .arg("extensions", "&tonic::codegen::http::Extensions")
            .ret("tonic::Result<Self::Output>");

        ret.new_fn("full")
            .set_async(true)
            .arg_ref_self()
            .arg("request", format!("tonic::Request<{}>", self.request))
            .ret(format!("tonic::Result<{}>", self.response))
            .line("let (metadata, extensions, message) = request.into_parts();")
            .line(
                r#"miden_node_tracing::Span::current().record("rpc.request.size", prost::Message::encoded_len(&message));"#,
            )
            .line("self.check_admission()?;")
            .line("let input = Self::DECODE_EXECUTION.run(move || Self::decode(message)).await?;")
            .line("let output = self.handle(input, &metadata, &extensions).await?;")
            .line("let response = Self::encode(output)?;")
            .line(
                r#"miden_node_tracing::Span::current().record("rpc.response.size", prost::Message::encoded_len(&response));"#,
            )
            .line("Ok(response)");

        ret
    }
}

/// Adds the execution policy shared by unary and server-streaming request decoders.
fn add_decode_policy(method: &mut Trait) {
    // codegen emits the text after the colon verbatim, including the default initializer.
    method.associated_const(
        "DECODE_EXECUTION",
        "crate::DecodeExecution = crate::DecodeExecution::Inline",
    );
    method.associated_type("Input").bound("Send").bound("'static");
}

impl ServerStream {
    fn from_descriptor(descriptor: &MethodDescriptorProto) -> Self {
        let name = descriptor.name().to_string();

        let request = grpc_path_to_generated(descriptor.input_type());
        let response = grpc_path_to_generated(descriptor.output_type());

        Self { name, request, response }
    }

    /// This stream's per-method trait definition.
    ///
    /// ```rust
    /// trait <Method::name> {
    ///     const DECODE_EXECUTION: crate::DecodeExecution = crate::DecodeExecution::Inline;
    ///     type Input: Send + 'static;
    ///     type Item;
    ///     type ItemStream: Stream<Item = tonic::Result<Self::Item>> + Send + 'static;
    ///
    ///     fn decode(request: <Method::request>) -> tonic::Result<Self::Input>;
    ///     fn encode(item: Self::Item) -> tonic::Result<Method::response>;
    ///     async fn handle(
    ///         &self,
    ///         input: Self::Input,
    ///         metadata: &tonic::metadata::MetadataMap,
    ///         extensions: &tonic::codegen::http::Extensions,
    ///     ) -> tonic::Result<Self::ItemStream>;
    ///
    ///     async fn full(&self, request: tonic::Request<<Method::request>>) -> tonic::Result<Pin<Box<dyn Stream<...>>>> {
    ///         use tokio_stream::StreamExt as _;
    ///         let (metadata, extensions, message) = request.into_parts();
    ///         miden_node_tracing::Span::current().record("rpc.request.size", prost::Message::encoded_len(&message));
    ///         let input = Self::DECODE_EXECUTION.run(move || Self::decode(message)).await?;
    ///         let stream = self.handle(input, &metadata, &extensions).await?;
    ///         Ok(Box::pin(stream.map(|item| item.and_then(Self::encode))))
    ///     }
    /// }
    /// ```
    fn as_trait(&self) -> Trait {
        let stream_bound =
            "tonic::codegen::tokio_stream::Stream<Item = tonic::Result<Self::Item>>".to_string();
        let boxed_stream = format!(
            "std::pin::Pin<Box<dyn tonic::codegen::tokio_stream::Stream<Item = tonic::Result<{}>> + Send + 'static>>",
            self.response
        );

        let mut ret = Trait::new(&self.name);
        ret.vis("pub");
        ret.attr("tonic::async_trait");
        add_decode_policy(&mut ret);
        ret.associated_type("Item");
        ret.associated_type("ItemStream")
            .bound(&stream_bound)
            .bound("Send")
            .bound("'static");

        ret.new_fn("decode")
            .arg("request", &self.request)
            .ret("tonic::Result<Self::Input>");

        ret.new_fn("encode")
            .arg("item", "Self::Item")
            .ret(format!("tonic::Result<{}>", self.response));

        ret.new_fn("handle")
            .set_async(true)
            .arg_ref_self()
            .arg("input", "Self::Input")
            .arg("metadata", "&tonic::metadata::MetadataMap")
            .arg("extensions", "&tonic::codegen::http::Extensions")
            .ret("tonic::Result<Self::ItemStream>");

        ret.new_fn("full")
            .set_async(true)
            .arg_ref_self()
            .arg("request", format!("tonic::Request<{}>", self.request))
            .ret(format!("tonic::Result<{boxed_stream}>"))
            .line("use tonic::codegen::tokio_stream::StreamExt as _;")
            .line("let (metadata, extensions, message) = request.into_parts();")
            .line(
                r#"miden_node_tracing::Span::current().record("rpc.request.size", prost::Message::encoded_len(&message));"#,
            )
            .line("let input = Self::DECODE_EXECUTION.run(move || Self::decode(message)).await?;")
            .line("let stream = self.handle(input, &metadata, &extensions).await?;")
            .line("Ok(Box::pin(stream.map(|item| item.and_then(Self::encode))))");

        ret
    }

    fn tonic_impl(&self) -> Function {
        let mut ret = Function::new(to_snake_case(&self.name));
        ret.set_async(true)
            .arg_ref_self()
            .arg("request", format!("tonic::Request<{}>", self.request))
            .ret(format!("tonic::Result<tonic::Response<Self::{}>>", self.associated_type().0))
            .line("#[allow(clippy::unit_arg)]")
            .line(format!(
                "<T as {}>::full(self, request).await.map(tonic::Response::new)",
                self.name
            ));

        ret
    }

    fn associated_type(&self) -> (String, Type) {
        (
            format!("{}Stream", self.name),
            Type::new(format!(
                "std::pin::Pin<Box<dyn tonic::codegen::tokio_stream::Stream<Item = tonic::Result<{}>> + Send + 'static>>",
                self.response
            )),
        )
    }
}

/// Converts a string to `snake_case`.
fn to_snake_case(s: &str) -> String {
    let mut ret = String::new();

    for c in s.chars() {
        if c.is_uppercase() {
            if !ret.is_empty() {
                ret.push('_');
            }
        }
        ret.push(c.to_ascii_lowercase());
    }

    ret
}

/// Translates a gRPC protobuf path to the corresponding generated Rust path. This is used to
/// translate the protobuf type definitions to their tonic generated Rust types.
///
/// i.e. `.x.y.z` -> `crate::generated::x::y::z`
///
/// It also handles the case where the path is `.google.protobuf.Empty` by returning `()`.
fn grpc_path_to_generated(path: &str) -> String {
    if path == ".google.protobuf.Empty" {
        return "()".to_string();
    }

    let path = path.trim_start_matches('.').replace('.', "::");
    format!("crate::generated::{path}")
}
