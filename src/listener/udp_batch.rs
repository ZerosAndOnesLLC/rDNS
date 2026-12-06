//! High-performance UDP I/O using recvmmsg/sendmmsg on Linux via the
//! safe `nix` wrappers. Falls back to standard recv_from/send_to on
//! other platforms.
//!
//! This module is `#![forbid(unsafe_code)]` — every syscall goes
//! through an audited `nix` wrapper.

#![forbid(unsafe_code)]

use std::io;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::net::{SocketAddrV4, SocketAddrV6};

/// Maximum packets to receive/send in a single syscall
const BATCH_SIZE: usize = 64;
/// Maximum DNS UDP packet size
const PKT_SIZE: usize = 4096;

/// A received UDP packet with its source address and length.
pub struct RecvPacket {
    pub buf: [u8; PKT_SIZE],
    pub len: usize,
    pub src: SocketAddr,
}

/// A response to send.
pub struct SendPacket {
    pub data: Vec<u8>,
    pub dest: SocketAddr,
}

#[cfg(target_os = "linux")]
type Headers = nix::sys::socket::MultiHeaders<nix::sys::socket::SockaddrStorage>;

/// Per-thread scratch reused by every batch syscall on this thread, so a
/// reactor wakeup allocates nothing. nix's `MultiHeaders` holds raw
/// pointers and is not `Send`, so it cannot live in the (Send) receive
/// task; a thread-local is the safe home for it. The closures that use it
/// run synchronously inside `async_io`, never across an `.await`.
///
/// Receive headers are kept per address family: nix does not reset
/// `msg_namelen` between `recvmmsg` calls, and the kernel leaves it at the
/// last source's address length, which is only safe to reuse for sockets
/// of the same family (an AF_INET6 socket always reports a
/// `sockaddr_in6`, an AF_INET socket a `sockaddr_in`).
#[cfg(target_os = "linux")]
struct BatchScratch {
    recv_v4: Headers,
    recv_v6: Headers,
    send: Headers,
    send_addrs: Vec<Option<nix::sys::socket::SockaddrStorage>>,
}

#[cfg(target_os = "linux")]
thread_local! {
    static SCRATCH: std::cell::RefCell<BatchScratch> = std::cell::RefCell::new(BatchScratch {
        recv_v4: Headers::preallocate(BATCH_SIZE, None),
        recv_v6: Headers::preallocate(BATCH_SIZE, None),
        send: Headers::preallocate(BATCH_SIZE, None),
        send_addrs: Vec::with_capacity(BATCH_SIZE),
    });
}

/// Batch-receive UDP packets using recvmmsg (Linux only). `ipv6` is the
/// socket's address family. Returns the number of packets received.
#[cfg(target_os = "linux")]
pub fn recvmmsg_batch(fd: i32, packets: &mut [RecvPacket], ipv6: bool) -> io::Result<usize> {
    use nix::sys::socket::{MsgFlags, recvmmsg};
    use std::io::IoSliceMut;

    let batch = packets.len().min(BATCH_SIZE);
    if batch == 0 {
        return Ok(0);
    }

    SCRATCH.with_borrow_mut(|scratch| {
        let headers = if ipv6 {
            &mut scratch.recv_v6
        } else {
            &mut scratch.recv_v4
        };

        // (bytes received, source) per message, collected on the stack so
        // the iovec borrows of `packets` end before we write the results.
        let mut results = [(0usize, None::<SocketAddr>); BATCH_SIZE];
        let count = {
            let mut bufs = packets[..batch].iter_mut();
            let mut slice_groups: [[IoSliceMut<'_>; 1]; BATCH_SIZE] =
                std::array::from_fn(|_| match bufs.next() {
                    Some(p) => [IoSliceMut::new(&mut p.buf[..])],
                    None => [IoSliceMut::new(&mut [])],
                });
            let received = recvmmsg(
                fd,
                headers,
                slice_groups[..batch].iter_mut(),
                MsgFlags::MSG_WAITFORONE,
                None,
            )
            .map_err(io::Error::from)?;

            let mut count = 0;
            for (slot, r) in results.iter_mut().zip(received) {
                *slot = (
                    r.bytes,
                    r.address.as_ref().map(sockaddr_storage_to_socketaddr),
                );
                count += 1;
            }
            count
        };

        for (pkt, (bytes, addr)) in packets.iter_mut().zip(&results[..count]) {
            pkt.len = *bytes;
            if let Some(addr) = addr {
                pkt.src = *addr;
            }
        }
        Ok(count)
    })
}

/// Batch-send UDP packets using sendmmsg (Linux only).
#[cfg(target_os = "linux")]
pub fn sendmmsg_batch(fd: i32, packets: &[SendPacket]) -> io::Result<usize> {
    use nix::sys::socket::{MsgFlags, SockaddrStorage, sendmmsg};
    use std::io::IoSlice;

    let batch = packets.len().min(BATCH_SIZE);
    if batch == 0 {
        return Ok(0);
    }

    SCRATCH.with_borrow_mut(|scratch| {
        let BatchScratch {
            send, send_addrs, ..
        } = scratch;
        send_addrs.clear();
        send_addrs.extend(
            packets[..batch]
                .iter()
                .map(|p| Some(SockaddrStorage::from(p.dest))),
        );

        let mut datas = packets[..batch].iter();
        let slice_groups: [[IoSlice<'_>; 1]; BATCH_SIZE] =
            std::array::from_fn(|_| match datas.next() {
                Some(p) => [IoSlice::new(&p.data)],
                None => [IoSlice::new(&[])],
            });

        let results = sendmmsg(
            fd,
            send,
            slice_groups[..batch].iter(),
            &send_addrs[..],
            [],
            MsgFlags::empty(),
        )
        .map_err(io::Error::from)?;

        Ok(results.count())
    })
}

#[cfg(target_os = "linux")]
fn sockaddr_storage_to_socketaddr(ss: &nix::sys::socket::SockaddrStorage) -> SocketAddr {
    if let Some(sa4) = ss.as_sockaddr_in() {
        SocketAddr::V4(SocketAddrV4::new(sa4.ip(), sa4.port()))
    } else if let Some(sa6) = ss.as_sockaddr_in6() {
        SocketAddr::V6(SocketAddrV6::new(
            sa6.ip(),
            sa6.port(),
            sa6.flowinfo(),
            sa6.scope_id(),
        ))
    } else {
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
    }
}

// Non-Linux stubs
#[cfg(not(target_os = "linux"))]
pub fn recvmmsg_batch(_fd: i32, _packets: &mut [RecvPacket], _ipv6: bool) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "recvmmsg not available",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn sendmmsg_batch(_fd: i32, _packets: &[SendPacket]) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "sendmmsg not available",
    ))
}

/// Create pre-allocated receive packet batch.
pub fn alloc_recv_batch(count: usize) -> Vec<RecvPacket> {
    (0..count)
        .map(|_| RecvPacket {
            buf: [0u8; PKT_SIZE],
            len: 0,
            src: SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
        })
        .collect()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    /// Scratch reuse across sockets of both families on one thread keeps
    /// every source address intact, and repeated batches work.
    #[test]
    fn batches_reuse_scratch_across_families() {
        let v4 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        // None when there is no IPv6 loopback in this environment.
        let v6 = std::net::UdpSocket::bind("[::1]:0").ok();
        let c4 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let c6 = v6
            .as_ref()
            .map(|_| std::net::UdpSocket::bind("[::1]:0").unwrap());
        let mut pkts = alloc_recv_batch(8);

        for round in 0..3u8 {
            for i in 0..3u8 {
                c4.send_to(&[round, i], v4.local_addr().unwrap()).unwrap();
            }
            let n = recv_all(&v4, &mut pkts, false, 3);
            assert_eq!(n, 3);
            for p in &pkts[..n] {
                assert_eq!(p.src, c4.local_addr().unwrap());
                assert_eq!(p.buf[0], round);
            }

            if let (Some(v6), Some(c6)) = (&v6, &c6) {
                c6.send_to(&[round], v6.local_addr().unwrap()).unwrap();
                let n = recv_all(v6, &mut pkts, true, 1);
                assert_eq!(n, 1);
                assert_eq!(pkts[0].src, c6.local_addr().unwrap());
            }
        }

        // Batched send back to the clients.
        let out = [
            SendPacket {
                data: vec![1],
                dest: c4.local_addr().unwrap(),
            },
            SendPacket {
                data: vec![2, 2],
                dest: c4.local_addr().unwrap(),
            },
        ];
        assert_eq!(sendmmsg_batch(v4.as_raw_fd(), &out).unwrap(), 2);
        let mut b = [0u8; 8];
        assert_eq!(c4.recv(&mut b).unwrap(), 1);
        assert_eq!(c4.recv(&mut b).unwrap(), 2);
    }

    fn recv_all(
        sock: &std::net::UdpSocket,
        pkts: &mut [RecvPacket],
        ipv6: bool,
        want: usize,
    ) -> usize {
        sock.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        // MSG_WAITFORONE blocks for the first datagram; loop until all
        // `want` have arrived (they may straddle calls).
        let mut got = 0;
        let mut tmp = alloc_recv_batch(pkts.len());
        while got < want {
            let n = recvmmsg_batch(sock.as_raw_fd(), &mut tmp, ipv6).unwrap();
            for (i, p) in tmp.iter().take(n).enumerate() {
                pkts[got + i].buf = p.buf;
                pkts[got + i].len = p.len;
                pkts[got + i].src = p.src;
            }
            got += n;
        }
        got
    }
}
