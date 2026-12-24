//! Process management: signal handling.

pub type SignalReceiver = tokio::sync::mpsc::Receiver<String>;

/// Listen for Ctrl-C and, on Unix, for SIGTERM, which a service manager sends to
/// stop a program. The first one is passed on through the returned receiver.
///
/// # Errors
/// The system does not let this process listen for them.
pub fn install_signal_handlers() -> crate::NodeResult<SignalReceiver> {
    use tokio::signal;

    let (tx, rx) = tokio::sync::mpsc::channel(1);
    // Before anything starts: from here on SIGTERM no longer kills the process.
    #[cfg(unix)]
    let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate()).map_err(|e| {
        crate::NodeError::InitializationFailed { subsystem: "signals".to_string(), reason: e.to_string() }
    })?;
    tokio::spawn(async move {
        #[cfg(unix)]
        let asked = async { terminate.recv().await };
        #[cfg(not(unix))]
        let asked = std::future::pending::<Option<()>>();
        let name = tokio::select! {
            _ = signal::ctrl_c() => "SIGINT",
            _ = asked => "SIGTERM",
        };
        tx.send(name.into()).await.ok();
    });
    Ok(rx)
}

#[cfg(all(test, unix))]
mod tests {
    #[tokio::test]
    async fn sigterm_is_passed_on_instead_of_killing_the_process() {
        let mut signals = super::install_signal_handlers().unwrap();
        // To this test process itself.
        let sent = std::process::Command::new("kill").args(["-TERM", &std::process::id().to_string()]).status().unwrap();
        assert!(sent.success());
        assert_eq!(signals.recv().await.as_deref(), Some("SIGTERM"));
    }
}
