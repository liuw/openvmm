// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Run Linux VBS checks over Pipette, then power off the guest.
//!
//! Usage: linux_vbs_probe [--hold|--hold-forever] OUTPUT_DIR SHELL_SCRIPT OPENVMM [OPENVMM_ARGS...]
//! The guest image must start Pipette with its default VSock transport.
//! With --hold, publish OUTPUT_DIR/ready after the script succeeds and wait for
//! OUTPUT_DIR/stop.request or guest power-off, for at most three hours.
//! With --hold-forever, wait until explicitly stopped, with no session deadline.

#[cfg(target_os = "linux")]
mod linux {
    use anyhow::Context;
    use futures::future::Either;
    use mesh::CancelContext;
    use pal_async::DefaultDriver;
    use pal_async::socket::PolledSocket;
    use pal_async::timer::PolledTimer;
    use pipette_client::PIPETTE_PORT;
    use pipette_client::PipetteClient;
    use std::fs::File;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::process::Child;
    use std::process::Command;
    use std::process::ExitStatus;
    use std::process::Stdio;
    use std::time::Duration;
    use std::time::Instant;

    async fn wait_for_exit(
        driver: &DefaultDriver,
        child: &mut Child,
    ) -> std::io::Result<ExitStatus> {
        let mut timer = PolledTimer::new(driver);
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            timer.sleep(Duration::from_millis(100)).await;
        }
    }

    pub fn run() -> anyhow::Result<()> {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_max_level(tracing::Level::INFO)
            .init();
        let mut args = std::env::args().skip(1).peekable();
        let hold = args.next_if(|arg| matches!(arg.as_str(), "--hold" | "--hold-forever"));
        let output = PathBuf::from(args.next().context("expected new output directory")?);
        let script = std::fs::read(args.next().context("expected guest shell script")?)?;
        let executable = args.next().context("expected OpenVMM executable")?;
        std::fs::create_dir(&output)?;
        let sockets = tempfile::tempdir()?;
        let base = sockets.path().join("vsock");
        let listener_path = sockets.path().join(format!("vsock_{PIPETTE_PORT}"));

        pal_async::DefaultPool::run_with(async |driver| {
            let mut listener = PolledSocket::new(&driver, UnixListener::bind(listener_path)?)?;
            let mut child = Command::new(executable)
                .args(args)
                .arg("--vmbus-vsock-path")
                .arg(base)
                .args([
                    "--guest-shutdown-action",
                    "exit:0",
                    "--guest-reset-action",
                    "exit:42",
                    "--guest-crash-action",
                    "exit:43",
                ])
                .stdin(Stdio::piped())
                .stdout(File::create(output.join("openvmm-stdout.log"))?)
                .stderr(File::create(output.join("openvmm-stderr.log"))?)
                .spawn()
                .context("starting the Linux VBS VM")?;
            let result = async {
                // Multiple virtualization layers need a generous, bounded startup window.
                let mut timeout = CancelContext::new().with_timeout(Duration::from_secs(60 * 60));
                let connection = match timeout
                    .until_cancelled(futures::future::select(
                        Box::pin(listener.accept()),
                        Box::pin(wait_for_exit(&driver, &mut child)),
                    ))
                    .await
                    .map_err(|_| anyhow::anyhow!("Linux agent connection timed out"))?
                {
                    Either::Left((connection, _)) => connection?.0,
                    Either::Right((status, _)) => {
                        anyhow::bail!("OpenVMM exited before the Linux agent: {}", status?)
                    }
                };
                let connection = PolledSocket::new(&driver, connection)?;
                let agent = PipetteClient::new(&driver, connection, &output).await?;
                println!("LINUX_VBS_AGENT_CONNECTED");
                agent
                    .write_file("/tmp/lvbs-checks.sh", script.as_slice())
                    .await?;
                let mut timeout = CancelContext::new().with_timeout(Duration::from_secs(20 * 60));
                let checks = timeout
                    .until_cancelled(
                        agent
                            .command("/bin/bash")
                            .arg("/tmp/lvbs-checks.sh")
                            .output(),
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!("Linux VBS checks timed out"))??;
                std::fs::write(output.join("guest-stdout.log"), &checks.stdout)?;
                std::fs::write(output.join("guest-stderr.log"), &checks.stderr)?;
                println!("{}", String::from_utf8_lossy(&checks.stdout));
                anyhow::ensure!(
                    checks.status.success(),
                    "Linux VBS checks failed: {}; see guest logs",
                    checks.status
                );
                if hold.is_some() {
                    // Close the report before publishing the marker; 9p cannot rename.
                    std::fs::write(output.join("ready"), b"")?;
                    println!("LINUX_VBS_READY");
                    let deadline = (hold.as_deref() == Some("--hold"))
                        .then(|| Instant::now() + Duration::from_secs(3 * 60 * 60));
                    if deadline.is_none() {
                        println!("LINUX_VBS_HOLD_UNTIL_STOPPED");
                    }
                    let mut timer = PolledTimer::new(&driver);
                    while !output.join("stop.request").try_exists()?
                        && deadline.is_none_or(|deadline| Instant::now() < deadline)
                    {
                        if let Some(status) = child.try_wait()? {
                            anyhow::ensure!(
                                status.success(),
                                "Linux VM exited unsuccessfully: {status}"
                            );
                            println!("LINUX_VBS_GUEST_POWERED_OFF");
                            return Ok(());
                        }
                        timer.sleep(Duration::from_secs(1)).await;
                    }
                }
                let mut timeout = CancelContext::new().with_timeout(Duration::from_secs(60));
                let status = timeout
                    .until_cancelled(async {
                        agent.power_off().await?;
                        Ok::<_, anyhow::Error>(wait_for_exit(&driver, &mut child).await?)
                    })
                    .await
                    .map_err(|_| anyhow::anyhow!("Linux power-off timed out"))??;
                anyhow::ensure!(status.success(), "Linux VM shutdown failed: {status}");
                println!("LINUX_VBS_CHECKS_AND_SHUTDOWN_PASS");
                Ok::<_, anyhow::Error>(())
            }
            .await;
            let cleanup = (|| {
                if child.try_wait()?.is_none() {
                    child.kill().context("stopping the owned Linux VMM")?;
                    child.wait().context("reaping the owned Linux VMM")?;
                }
                Ok::<_, anyhow::Error>(())
            })();
            match (result, cleanup) {
                (Err(error), Err(cleanup)) => {
                    Err(error.context(format!("cleanup also failed: {cleanup:#}")))
                }
                (Err(error), _) => Err(error),
                (Ok(()), cleanup) => cleanup,
            }
        })
    }
}

fn main() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::run()
    }
    #[cfg(not(target_os = "linux"))]
    {
        anyhow::bail!("this example requires a Linux host")
    }
}
