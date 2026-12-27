use std::io::Write;

pub(crate) fn setup() -> anyhow::Result<()> {
    miden_node_tracing::setup_tracing(miden_node_tracing::OpenTelemetry::Disabled)?;
    // A panic can contain decoded inputs. Do not forward its payload to tracing or stderr.
    std::panic::set_hook(Box::new(|info| {
        let location = info.location().map_or_else(
            || "unknown location".to_owned(),
            |at| {
                let file = std::path::Path::new(at.file()).file_name().unwrap_or_default();
                format!("{}:{}", file.to_string_lossy(), at.line())
            },
        );
        // The process can terminate even when the operator has filtered out all tracing events.
        let _ = writeln!(std::io::stderr(), "ERROR Private processor panicked at {location}");
        let error = anyhow::Error::msg(location);
        miden_node_tracing::error!(&error, target: "miden::process", "Private processor panic", panic = true);
    }));
    Ok(())
}
