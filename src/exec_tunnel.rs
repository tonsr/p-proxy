//! exec 型隧道端点：`target: exec:<命令行>`。
//!
//! accept 之后 forkpty 起一个本机进程，把 pty 主设备当成"对端"做双向转发。
//! 与 `host:port` 端点的区别是**不经过任何上游**：进程就在本机，pty 就是远端。
//!
//! 用途：把设备上的 shell、REPL、或只认 stdio 的命令直接挂进 p-proxy 的隧道体系，
//! 不必先找一个能把进程 stdio 变成 TCP 的工具（socat / nc -e）。
//!
//! 注意：连接上来的人拿到的是**启动者 uid 的完整 shell**，`bind_address` 只能写回环地址。

use std::ffi::CString;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::fd::{FromRawFd, RawFd};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::net::{TcpListener, TcpStream};

/// 判定并取出 `exec:` 后面的命令行。不是 exec 端点则返回 None。
pub fn parse_target(target: &str) -> Option<&str> {
    let cmd = target.strip_prefix("exec:")?.trim();
    (!cmd.is_empty()).then_some(cmd)
}

/// 持续监听，每个连接拉起一个独立进程。
pub async fn run_listener(listener: TcpListener, bind: SocketAddr, cmdline: String) -> Result<()> {
    tracing::info!(%bind, cmd = %cmdline, "exec tunnel listening");
    loop {
        let (client, peer) = listener.accept().await?;
        let cmd = cmdline.clone();
        // forkpty 是阻塞调用，必须离开 async 执行器线程
        tokio::task::spawn_blocking(move || match bridge(client, &cmd) {
            Ok(()) => tracing::debug!(%peer, "exec tunnel session closed"),
            Err(e) => tracing::debug!(%peer, "exec tunnel session ended: {e:#}"),
        });
    }
}

/// 把一条 TCP 连接桥接到一个新拉起的 pty 进程上。
fn bridge(client: TcpStream, cmdline: &str) -> Result<()> {
    let client = client.into_std().context("tcp -> std")?;
    // tokio 的 socket 是非阻塞的，into_std 之后必须切回阻塞，
    // 否则下面的 read 立刻返回 WouldBlock，连接会瞬间被关掉。
    client.set_nonblocking(false).context("set_blocking")?;
    let _ = client.set_nodelay(true);

    // 参数在 fork 之前全部准备好：fork 之后子进程只能做 async-signal-safe 的事，
    // 任何分配（包括 CString::new）都可能卡在父进程的 malloc 锁上。
    let (prog, args) = split_cmd(cmdline)?;
    let mut owned: Vec<CString> = Vec::with_capacity(args.len() + 1);
    owned.push(CString::new(prog.as_str()).context("程序名含 NUL")?);
    for a in &args {
        owned.push(CString::new(a.as_str()).context("参数含 NUL")?);
    }
    let mut argp: Vec<*const libc::c_char> = owned.iter().map(|c| c.as_ptr()).collect();
    argp.push(std::ptr::null());
    let prog_ptr = argp[0];

    // Android 的 mksh 拿不到 TERM 会退化成哑终端，补一个；整个进程只设一次。
    static TERM_SET: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    TERM_SET.get_or_init(|| unsafe { std::env::set_var("TERM", "xterm-256color") });

    let mut master_fd: RawFd = -1;
    let mut winsz = libc::winsize { ws_row: 40, ws_col: 120, ws_xpixel: 0, ws_ypixel: 0 };
    let pid = unsafe { libc::forkpty(&mut master_fd, std::ptr::null_mut(), std::ptr::null(), &mut winsz) };
    if pid < 0 {
        return Err(anyhow!("forkpty 失败: {}", std::io::Error::last_os_error()));
    }
    if pid == 0 {
        // 子进程分支：pty 已经是它的控制终端，stdin/stdout/stderr 都指向 slave。
        // 这里除了 execvp 什么都不做。
        unsafe { libc::execvp(prog_ptr, argp.as_ptr()) };
        unsafe { libc::_exit(127) };
    }

    let master = unsafe { std::fs::File::from_raw_fd(master_fd) };
    let mut from_client = client.try_clone().context("clone client")?;
    let mut to_client = client;
    let mut from_pty = master.try_clone().context("clone pty")?;
    let mut to_pty = master;

    let (tx, rx) = mpsc::channel::<&'static str>();

    // 客户端 → pty
    let tx_client = tx.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match from_client.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if to_pty.write_all(&buf[..n]).and_then(|_| to_pty.flush()).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        drop(to_pty);
        let _ = tx_client.send("client");
    });

    // pty → 客户端。子进程退出后读 pty 主设备会返回 EIO，按 EOF 处理。
    std::thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match from_pty.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if to_client.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = to_client.flush();
        let _ = tx.send("pty");
    });

    // 任一侧结束就收掉子进程，避免它挂着 pty 继续跑（否则另一端会一直阻塞在 read 上）。
    let first = rx.recv().unwrap_or("pty");
    unsafe { libc::kill(pid, libc::SIGHUP) };
    if rx.recv_timeout(Duration::from_secs(3)).is_err() {
        unsafe { libc::kill(pid, libc::SIGKILL) };
        let _ = rx.recv_timeout(Duration::from_secs(1));
    }

    // 回收子进程，否则连着连几下就是一堆僵尸。
    let mut status: libc::c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    if first == "client" {
        tracing::debug!(pid, "exec tunnel: 客户端先断开，子进程已终止");
    }
    Ok(())
}

/// 按空白切分命令行。不解析引号——需要带空格的参数就用包装脚本。
fn split_cmd(cmdline: &str) -> Result<(String, Vec<String>)> {
    let mut it = cmdline.split_whitespace();
    let prog = it.next().ok_or_else(|| anyhow!("exec target 缺少命令"))?;
    Ok((prog.to_string(), it.map(str::to_string).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_split() {
        assert_eq!(parse_target("exec:/system/bin/sh"), Some("/system/bin/sh"));
        assert_eq!(parse_target("exec:  /bin/bash -i  "), Some("/bin/bash -i"));
        assert_eq!(parse_target("exec:"), None);
        assert_eq!(parse_target("127.0.0.1:22"), None);
        let (p, a) = split_cmd("/system/bin/sh -i").unwrap();
        assert_eq!(p, "/system/bin/sh");
        assert_eq!(a, vec!["-i"]);
    }
}
