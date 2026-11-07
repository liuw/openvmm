// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hold a Windows recording session open after provisioning it through Pipette.
//!
//! Usage: windows_vbs_demo [--reuse-rdp-account] OUTPUT_DIR SCRIPT_DIR OPENVMM [OPENVMM_ARGS...]
//! Reuse an account baked into the image without reading stdin, or provision a
//! new account using a password from stdin, never arguments or the environment.
//! SCRIPT_DIR supplies configure-rdp.ps1, Show-VBS.ps1, and
//! verify_windows_vbs.ps1. Creating OUTPUT_DIR/stop.request requests power-off.
//! The recording session is limited to three hours after readiness.

#[cfg(target_os = "linux")]
mod linux {
    use anyhow::Context;
    use futures::AsyncWriteExt;
    use futures::future::Either;
    use mesh::CancelContext;
    use pal_async::DefaultDriver;
    use pal_async::socket::PolledSocket;
    use pal_async::timer::PolledTimer;
    use pipette_client::PIPETTE_PORT;
    use pipette_client::PipetteClient;
    use pipette_client::process::Output;
    use pipette_client::process::Stdio as GuestStdio;
    use std::fs::File;
    use std::io::BufRead;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::path::PathBuf;
    use std::process::Child;
    use std::process::Command;
    use std::process::ExitStatus;
    use std::process::Stdio;
    use std::time::Duration;
    use std::time::Instant;

    fn stop_child(child: &mut Child) -> anyhow::Result<()> {
        if child.try_wait()?.is_none() {
            child.kill().context("stopping the owned OpenVMM process")?;
            child.wait().context("reaping the owned OpenVMM process")?;
        }
        Ok(())
    }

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

    fn save_output(directory: &Path, name: &str, output: &Output) -> anyhow::Result<()> {
        std::fs::write(directory.join(format!("{name}.json")), &output.stdout)
            .with_context(|| format!("saving {name} stdout"))?;
        std::fs::write(directory.join(format!("{name}-stderr.txt")), &output.stderr)
            .with_context(|| format!("saving {name} stderr"))?;
        anyhow::ensure!(
            output.status.success(),
            "{name} failed: {}; see {name}-stderr.txt and the launcher stderr log",
            output.status
        );
        Ok(())
    }

    fn read_password(reuse_account: bool, input: impl BufRead) -> anyhow::Result<Vec<u8>> {
        if reuse_account {
            return Ok(Vec::new());
        }
        let mut password = Vec::new();
        input.take(1025).read_until(b'\n', &mut password)?;
        anyhow::ensure!(
            password.ends_with(b"\n") && (13..=1024).contains(&password.len()),
            "expected one newline-terminated password, between 12 and 1023 bytes"
        );
        anyhow::ensure!(
            !password.contains(&0) && !password.contains(&b'\r'),
            "password must not contain NUL or carriage return"
        );
        Ok(password)
    }

    pub fn run() -> anyhow::Result<()> {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_max_level(tracing::Level::INFO)
            .init();
        let mut args = std::env::args().skip(1).peekable();
        let reuse_account = args.next_if(|arg| arg == "--reuse-rdp-account").is_some();
        let output_dir = PathBuf::from(args.next().context("expected new output directory")?);
        let script_dir = PathBuf::from(args.next().context("expected script directory")?);
        let executable = args.next().context("expected OpenVMM executable")?;
        let vmm_args: Vec<_> = args.collect();
        let mut password = read_password(reuse_account, std::io::stdin().lock())?;
        std::fs::create_dir(&output_dir)?;
        let sockets = tempfile::tempdir()?;
        let socket_base = sockets.path().join("vsock");
        let listener_path = sockets.path().join(format!("vsock_{PIPETTE_PORT}"));
        let stdout = File::create(output_dir.join("openvmm-stdout.log"))?;
        let stderr = File::create(output_dir.join("openvmm-stderr.log"))?;

        pal_async::DefaultPool::run_with(async |driver| {
            let mut listener = PolledSocket::new(&driver, UnixListener::bind(&listener_path)?)?;
            let mut child = Command::new(executable)
                .args(vmm_args)
                .arg("--vmbus-vsock-path")
                .arg(&socket_base)
                .args([
                    "--guest-shutdown-action",
                    "exit:0",
                    "--guest-reset-action",
                    "exit:42",
                    "--guest-crash-action",
                    "exit:43",
                ])
                .stdin(Stdio::piped())
                .stdout(stdout)
                .stderr(stderr)
                .spawn()
                .context("starting the demo's OpenVMM process")?;
            println!("L2_VMM_PID={}", child.id());

            let result = async {
                let connection = {
                    let mut timeout = CancelContext::new().with_timeout(Duration::from_secs(300));
                    match timeout
                        .until_cancelled(futures::future::select(
                            Box::pin(listener.accept()),
                            Box::pin(wait_for_exit(&driver, &mut child)),
                        ))
                        .await
                        .map_err(|_| anyhow::anyhow!("Windows agent connection timed out"))?
                    {
                        Either::Left((connection, _)) => connection?.0,
                        Either::Right((status, _)) => {
                            anyhow::bail!("OpenVMM exited before the Windows agent: {}", status?)
                        }
                    }
                };
                let connection = PolledSocket::new(&driver, connection)?;
                let agent = PipetteClient::new(&driver, connection, &output_dir).await?;
                eprintln!("Windows agent connected; preparing the demo directory.");
                let mut timeout = CancelContext::new().with_timeout(Duration::from_secs(300));
                let provisioned = timeout
                    .until_cancelled(async {
                        let directory = agent
                            .command("powershell.exe")
                            .args([
                                "-NoProfile",
                                "-NonInteractive",
                                "-Command",
                                "$ErrorActionPreference='Stop'; if (-not (Test-Path -LiteralPath C:\\VbsDemo)) { New-Item -ItemType Directory -Path C:\\VbsDemo | Out-Null }",
                            ])
                            .output()
                            .await?;
                        save_output(&output_dir, "create-directory", &directory)?;
                        eprintln!("Installing the demo scripts through the private agent.");
                        for name in [
                            "configure-rdp.ps1",
                            "Show-VBS.ps1",
                            "verify_windows_vbs.ps1",
                        ] {
                            let contents = std::fs::read(script_dir.join(name))?;
                            agent
                                .write_file(format!("C:\\VbsDemo\\{name}"), contents.as_slice())
                                .await?;
                        }
                        let mut script_args = vec![
                            "-NoProfile",
                            "-NonInteractive",
                            "-ExecutionPolicy",
                            "Bypass",
                            "-File",
                            "C:\\VbsDemo\\configure-rdp.ps1",
                        ];
                        if reuse_account {
                            script_args.push("-ReuseAccount");
                        }
                        let mut process = agent
                            .command("powershell.exe")
                            .args(script_args)
                            .stdin(GuestStdio::piped())
                            .stdout(GuestStdio::piped())
                            .stderr(GuestStdio::inherit())
                            .spawn()
                            .await?;
                        let mut input = process.stdin.take().context("missing provisioning stdin")?;
                        let written = input.write_all(&password).await;
                        password.fill(0);
                        written.context("sending the demo password over the private agent pipe")?;
                        input.close().await?;
                        drop(input);
                        process.wait_with_output().await
                    })
                    .await
                    .map_err(|_| anyhow::anyhow!("Windows RDP provisioning timed out"))??;
                save_output(&output_dir, "provisioning", &provisioned)?;
                let _: serde_json::Value = serde_json::from_slice(&provisioned.stdout)
                    .context("invalid provisioning report")?;
                std::fs::write(output_dir.join("ready.json"), &provisioned.stdout)
                    .context("writing the Windows readiness report")?;
                // The 9p share does not support rename. Publish only after closing the report.
                std::fs::write(output_dir.join("ready"), b"")
                    .context("publishing the Windows readiness marker")?;
                println!("WINDOWS_VBS_RDP_READY");

                let deadline = Instant::now() + Duration::from_secs(3 * 60 * 60);
                let mut timer = PolledTimer::new(&driver);
                let status = loop {
                    if let Some(status) = child.try_wait()? {
                        break status;
                    }
                    if output_dir.join("stop.request").try_exists()? || Instant::now() >= deadline {
                        let mut timeout =
                            CancelContext::new().with_timeout(Duration::from_secs(120));
                        let output = timeout
                            .until_cancelled(
                                agent
                                    .command("powershell.exe")
                                    .args([
                                        "-NoProfile",
                                        "-NonInteractive",
                                        "-Command",
                                        "$ErrorActionPreference='Stop'; \
                                         $vbs = & C:\\VbsDemo\\verify_windows_vbs.ps1 -RunStress $false | ConvertFrom-Json; \
                                         $rdp = $null; \
                                         if (Test-Path C:\\VbsDemo\\rdp-session.json) { \
                                             $rdp = Get-Content -Raw C:\\VbsDemo\\rdp-session.json | ConvertFrom-Json \
                                         }; \
                                         $proofError = $null; \
                                         if (Test-Path C:\\VbsDemo\\rdp-session-error.txt) { \
                                             $proofError = Get-Content -Raw C:\\VbsDemo\\rdp-session-error.txt \
                                         }; \
                                         $task = Get-ScheduledTask -TaskName 'VBS Demo Proof'; \
                                         $info = $task | Get-ScheduledTaskInfo; \
                                         [ordered]@{ \
                                             Vbs=$vbs; RdpSession=$rdp; RdpProofError=$proofError; \
                                             RdpTask=[ordered]@{ \
                                                 State=[string]$task.State; \
                                                 LastRunTimeUtc=$info.LastRunTime.ToUniversalTime().ToString('o'); \
                                                 LastTaskResult=$info.LastTaskResult \
                                             }; \
                                             Sessions=(& query.exe session | Out-String) \
                                         } \
                                         | ConvertTo-Json -Depth 12",
                                    ])
                                    .output(),
                            )
                            .await
                            .map_err(|_| anyhow::anyhow!("final Windows VBS verification timed out"))??;
                        save_output(&output_dir, "final-status", &output)?;
                        let mut timeout =
                            CancelContext::new().with_timeout(Duration::from_secs(60));
                        break timeout
                            .until_cancelled(async {
                                agent.power_off().await?;
                                Ok::<_, anyhow::Error>(wait_for_exit(&driver, &mut child).await?)
                            })
                            .await
                            .map_err(|_| anyhow::anyhow!("Windows power-off timed out"))??;
                    }
                    timer.sleep(Duration::from_secs(1)).await;
                };
                anyhow::ensure!(status.success(), "OpenVMM exited unsuccessfully: {status}");
                println!("WINDOWS_VBS_DEMO_STOPPED");
                Ok::<_, anyhow::Error>(())
            }
            .await;
            password.fill(0);
            match (result, stop_child(&mut child)) {
                (Err(error), Err(cleanup)) => {
                    Err(error.context(format!("cleanup also failed: {cleanup:#}")))
                }
                (Err(error), _) => Err(error),
                (Ok(()), cleanup) => cleanup,
            }
        })
    }

    #[cfg(test)]
    mod tests {
        use super::read_password;
        use std::io::Cursor;
        use test_with_tracing::test;

        #[test]
        fn prepared_account_does_not_consume_stdin() {
            let mut input = Cursor::new(b"unused input\n");
            assert!(read_password(true, &mut input).unwrap().is_empty());
            assert_eq!(input.position(), 0);
        }

        #[test]
        fn new_account_still_requires_a_password() {
            assert!(read_password(false, std::io::empty()).is_err());
            let password = b"Demo-test-pass!\n";
            assert_eq!(
                read_password(false, Cursor::new(password)).unwrap(),
                password
            );
        }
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
