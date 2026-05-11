use std::ffi::OsStr;
use std::io;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

pub(crate) struct CommandOutput {
    pub stdout: String,
}

pub(crate) fn run_with_timeout<I, S>(
    program: &str,
    args: I,
    timeout: Duration,
) -> io::Result<CommandOutput>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command.spawn()?;
    let stdout_reader = child.stdout.take();
    let stderr_reader = child.stderr.take();

    let (sender, receiver) = mpsc::channel();
    let pid = child.id();

    let stdout_handle = stdout_reader.map(|mut reader| {
        thread::spawn(move || {
            let mut buf = String::new();
            io::Read::read_to_string(&mut reader, &mut buf).ok();
            buf
        })
    });
    drop(stderr_reader);

    thread::spawn(move || {
        let result = child.wait();
        let _ = sender.send(result);
    });

    match receiver.recv_timeout(timeout) {
        Ok(result) => {
            result?;
            let stdout = stdout_handle
                .and_then(|handle| handle.join().ok())
                .unwrap_or_default();
            Ok(CommandOutput { stdout })
        }
        Err(_) => {
            kill_pid(pid);
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("`{program}` exceeded {timeout:?} timeout"),
            ))
        }
    }
}

#[cfg(windows)]
fn kill_pid(pid: u32) {
    let _ = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(windows))]
fn kill_pid(pid: u32) {
    let _ = Command::new("kill")
        .args(["-9", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}
