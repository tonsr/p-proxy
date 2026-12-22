//! exec 型隧道端点：`target: exec:<命令行>`。
//!
//! accept 之后 forkpty 起一个本机进程，把 pty 主设备当成"对端"做双向转发。
//! 与 `host:port` 端点的区别是**不经过任何上游**：进程就在本机，pty 就是远端。
//!
//! 用途：把设备上的 shell、REPL、或只认 stdio 的命令直接挂进 p-proxy 的隧道体系，
//! 不必先找一个能把进程 stdio 变成 TCP 的工具（socat / nc -e）。
//!
//! 注意：连接上来的人拿到的是**启动者 uid 的完整 shell**，`bind_address` 只能写回环地址。

use std::net::SocketAddr;

use anyhow::{Result, anyhow};
use tokio::net::TcpListener;

#[cfg(unix)]
use anyhow::Context;
#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
#[cfg(unix)]
use std::sync::mpsc;
#[cfg(unix)]
use std::time::Duration;
#[cfg(unix)]
use tokio::net::TcpStream;

// macOS 的 forkpty 落在 libutil 里，libc crate 只声明了符号、没带 link 属性，
// 不显式链接会在 macOS 上表现为 `Undefined symbols: _forkpty`。
// edition 2024 起 extern 块本身也要 unsafe。
#[cfg(target_os = "macos")]
#[link(name = "util")]
unsafe extern "C" {}

#[cfg(unix)]
type PtyAsyncFd = tokio::io::unix::AsyncFd<FdGuard>;

/// 判定并取出 `exec:` 后面的命令行。不是 exec 端点则返回 None。
pub fn parse_target(target: &str) -> Option<&str> {
    let cmd = target.strip_prefix("exec:")?.trim();
    (!cmd.is_empty()).then_some(cmd)
}

/// 持续监听，每个连接拉起一个独立进程。
#[cfg(unix)]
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
#[cfg(unix)]
fn bridge(client: TcpStream, cmdline: &str) -> Result<()> {
    let client = client.into_std().context("tcp -> std")?;
    // tokio 的 socket 是非阻塞的，into_std 之后必须切回阻塞，
    // 否则下面的 read 立刻返回 WouldBlock，连接会瞬间被关掉。
    client.set_nonblocking(false).context("set_blocking")?;
    let _ = client.set_nodelay(true);

    let (master_fd, pid) = fork_pty_raw(cmdline, 40, 120)?;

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
#[cfg(unix)]
fn split_cmd(cmdline: &str) -> Result<(String, Vec<String>)> {
    let mut it = cmdline.split_whitespace();
    let prog = it.next().ok_or_else(|| anyhow!("exec target 缺少命令"))?;
    Ok((prog.to_string(), it.map(str::to_string).collect()))
}

/// forkpty 起一个进程，返回 (主设备 fd, 子进程 pid)。
///
/// 所有分配（CString、argv 数组）都在 fork 之前做完：fork 之后子进程只能调
/// async-signal-safe 的东西，碰 malloc 有卡在父进程锁上的风险。
#[cfg(unix)]
fn fork_pty_raw(cmdline: &str, rows: u16, cols: u16) -> Result<(RawFd, libc::pid_t)> {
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
    let mut winsz = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // termp 的指针可变性在 BSD 和 Linux 上不一样：
    // apple(bsd) 是 *mut termios，linux/android 是 *const termios，按平台分开写。
    let pid = {
        #[cfg(target_os = "macos")]
        unsafe {
            libc::forkpty(&mut master_fd, std::ptr::null_mut(), std::ptr::null_mut(), &mut winsz)
        }
        #[cfg(not(target_os = "macos"))]
        unsafe {
            libc::forkpty(&mut master_fd, std::ptr::null_mut(), std::ptr::null(), &mut winsz)
        }
    };
    if pid < 0 {
        return Err(anyhow!("forkpty 失败: {}", std::io::Error::last_os_error()));
    }
    if pid == 0 {
        // 子进程分支：pty 已经是它的控制终端，stdin/stdout/stderr 都指向 slave。
        // 这里除了 execvp 什么都不做。
        unsafe { libc::execvp(prog_ptr, argp.as_ptr()) };
        unsafe { libc::_exit(127) };
    }
    Ok((master_fd, pid))
}

/// 收掉子进程：先 SIGHUP（pty 是它的控制终端），不退再 SIGKILL，最后 waitpid 防僵尸。
#[cfg(unix)]
fn reap(pid: libc::pid_t) {
    unsafe { libc::kill(pid, libc::SIGHUP) };
    for _ in 0..20 {
        let r = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        if r != 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    unsafe { libc::kill(pid, libc::SIGKILL) };
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
}

// ===== 异步 pty：反向隧道数据面要把 pty 当成异步双向流来用 =====

#[cfg(unix)]
struct FdGuard(RawFd);

#[cfg(unix)]
impl std::os::fd::AsRawFd for FdGuard {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

#[cfg(unix)]
impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { libc::close(self.0) };
        }
    }
}

/// 一个跑在 pty 上的子进程，可以直接当异步双向流读写。
#[cfg(unix)]
pub struct PtyProcess {
    fd: PtyAsyncFd,
    pid: libc::pid_t,
}

#[cfg(unix)]
impl PtyProcess {
    pub fn spawn(cmdline: &str) -> Result<Self> {
        let (fd, pid) = fork_pty_raw(cmdline, 40, 120)?;
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
            unsafe { libc::close(fd) };
            return Err(anyhow!("pty 主设备设置非阻塞失败"));
        }
        Ok(Self { fd: tokio::io::unix::AsyncFd::new(FdGuard(fd))?, pid })
    }
}

#[cfg(unix)]
impl Drop for PtyProcess {
    fn drop(&mut self) {
        // fd 由 AsyncFd 里的 FdGuard 关闭；这里只负责把子进程收掉
        reap(self.pid);
    }
}

#[cfg(unix)]
impl tokio::io::AsyncRead for PtyProcess {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let me = self.get_mut();
        loop {
            let mut guard = match me.fd.poll_read_ready_mut(cx) {
                std::task::Poll::Ready(Ok(g)) => g,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            };
            let res = guard.try_io(|inner| {
                let dst = buf.initialize_unfilled();
                let n = unsafe {
                    libc::read(inner.get_ref().as_raw_fd(), dst.as_mut_ptr() as *mut _, dst.len())
                };
                if n < 0 {
                    let e = std::io::Error::last_os_error();
                    // 子进程退出后读 pty 主设备固定返回 EIO，按 EOF 处理
                    if e.raw_os_error() == Some(libc::EIO) {
                        return Ok(0);
                    }
                    Err(e)
                } else {
                    Ok(n as usize)
                }
            });
            match res {
                Ok(Ok(0)) => return std::task::Poll::Ready(Ok(())),
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return std::task::Poll::Ready(Ok(()));
                }
                Ok(Err(e)) => return std::task::Poll::Ready(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }
}

#[cfg(unix)]
impl tokio::io::AsyncWrite for PtyProcess {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        loop {
            let mut guard = match me.fd.poll_write_ready_mut(cx) {
                std::task::Poll::Ready(Ok(g)) => g,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            };
            let res = guard.try_io(|inner| {
                let n = unsafe {
                    libc::write(inner.get_ref().as_raw_fd(), data.as_ptr() as *const _, data.len())
                };
                if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
            });
            match res {
                Ok(r) => return std::task::Poll::Ready(r),
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // pty 没有用户态缓冲，写进去就是进内核队列
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // 语义上"这边写完了"，对端是子进程：发 SIGHUP 让它收尾，
        // 但不能关 fd，否则另一方向还没读完的数据会丢。
        unsafe { libc::kill(self.pid, libc::SIGHUP) };
        std::task::Poll::Ready(Ok(()))
    }
}

// ===== 非 Unix 平台的降级实现 =====

/// Windows 没有 forkpty：exec 端点直接报错，其他能力（HTTP / SOCKS / ws 隧道）不受影响。
#[cfg(not(unix))]
pub async fn run_listener(
    _listener: TcpListener,
    bind: SocketAddr,
    cmdline: String,
) -> Result<()> {
    Err(anyhow!("exec 端点依赖 forkpty，当前平台不支持（bind={bind}, cmd={cmdline}）"))
}

/// Windows 没有 fd / forkpty 这一套，反向隧道的 exec 数据面同样不可用。
#[cfg(not(unix))]
pub struct PtyProcess;

#[cfg(not(unix))]
impl PtyProcess {
    pub fn spawn(cmdline: &str) -> Result<Self> {
        Err(anyhow!("exec 端点依赖 forkpty，当前平台不支持: {cmdline}"))
    }
}

// spawn 永远返回 Err；这两个 impl 只是让 data_channel 里的泛型约束在 Windows 上也能通过类型检查。
#[cfg(not(unix))]
impl tokio::io::AsyncRead for PtyProcess {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "exec tunnel unsupported on this platform",
        )))
    }
}

#[cfg(not(unix))]
impl tokio::io::AsyncWrite for PtyProcess {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "exec tunnel unsupported on this platform",
        )))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(all(test, unix))]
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
