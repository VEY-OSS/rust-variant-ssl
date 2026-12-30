//! Datagram BIO for DTLS.
//!
//! `BIO_read` and `BIO_write` move one datagram. OpenSSL 3.2+ and Tongsuo 8.5
//! also call `BIO_sendmmsg` and `BIO_recvmmsg`; those entry points are one
//! batch each. BoringSSL, AWS-LC, and LibreSSL keep the single-datagram
//! methods.

use std::io;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::net::SocketAddr;
use std::os::raw::{c_char, c_int, c_long, c_void};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::ptr;

use foreign_types::ForeignType;

use crate::error::ErrorStack;
use crate::ssl::bio::BioMethod;
use crate::{cvt, cvt_p};

use super::{Ssl, SslRef};

/// Answer returned for `BIO_CTRL_DGRAM_GET_MTU_OVERHEAD`.
#[cfg(not(any(boringssl, awslc)))]
const MTU_OVERHEAD: c_long = 48;
/// Answer returned for `BIO_CTRL_DGRAM_GET_FALLBACK_MTU`.
const FALLBACK_MTU: c_long = 1200;

/// OpenSSL caps one `BIO_sendmmsg` / `BIO_recvmmsg` translation at this size.
#[cfg(ossl320)]
const MAX_MSGS: usize = 64;

// `libc` 0.2.191 dropped the Winsock address families. OpenSSL's
// `BIO_ADDR_family` uses the same values as `windows-sys`.
#[cfg(all(ossl320, windows))]
const AF_INET: c_int = windows_sys::Win32::Networking::WinSock::AF_INET as c_int;
#[cfg(all(ossl320, windows))]
const AF_INET6: c_int = windows_sys::Win32::Networking::WinSock::AF_INET6 as c_int;
#[cfg(all(ossl320, not(windows)))]
const AF_INET: c_int = libc::AF_INET;
#[cfg(all(ossl320, not(windows)))]
const AF_INET6: c_int = libc::AF_INET6;

/// One outbound datagram passed to [`DatagramTransport::send_mmsg`].
pub struct DgramOut<'a> {
    pub data: &'a [u8],
    pub peer: Option<SocketAddr>,
}

/// One inbound datagram buffer passed to [`DatagramTransport::recv_mmsg`].
///
/// The transport writes `len` and `peer` for each datagram it accepts.
pub struct DgramIn<'a> {
    pub buf: &'a mut [u8],
    pub len: usize,
    pub peer: Option<SocketAddr>,
}

/// What `BIO_CTRL_GET_RPOLL_DESCRIPTOR` and `BIO_CTRL_GET_WPOLL_DESCRIPTOR` report.
///
/// A socket uses the platform handle. Anything else uses [`PollDescriptor::Custom`]
/// with a type of at least `BIO_POLL_DESCRIPTOR_CUSTOM_START` (8192).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PollDescriptor {
    /// `BIO_POLL_DESCRIPTOR_TYPE_SOCK_FD` stored in `value.fd`.
    #[cfg(unix)]
    Fd(std::os::fd::RawFd),
    /// Winsock `SOCKET`, stored in `value.custom_ui`.
    ///
    /// `SOCKET` does not fit in `value.fd`. On little-endian the low 32 bits
    /// are still visible as `value.fd`, which is what OpenSSL's own Windows
    /// BIOs read.
    #[cfg(windows)]
    Socket(std::os::windows::io::RawSocket),
    /// Caller-defined descriptor. `type_id` must be at least
    /// `BIO_POLL_DESCRIPTOR_CUSTOM_START`. The token is `value.custom_ui`.
    Custom { type_id: u32, token: usize },
}

/// Byte transport behind a DTLS datagram BIO.
///
/// `send` and `recv` move one datagram. `send_mmsg` and `recv_mmsg` move a
/// batch on backends that have those BIO methods. `ErrorKind::WouldBlock` asks
/// the BIO to retry. Any other error fails the operation; the transport keeps
/// that error for its caller.
pub trait DatagramTransport {
    fn send(&mut self, data: &[u8], peer: Option<SocketAddr>) -> io::Result<usize>;

    fn recv(&mut self, buf: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)>;

    fn send_mmsg(&mut self, msgs: &mut [DgramOut<'_>]) -> io::Result<usize> {
        let mut sent = 0;
        for msg in msgs {
            match self.send(msg.data, msg.peer) {
                Ok(0) => break,
                Ok(_) => sent += 1,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock && sent > 0 => break,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Err(err),
                Err(_) if sent > 0 => break,
                Err(err) => return Err(err),
            }
        }
        Ok(sent)
    }

    fn recv_mmsg(&mut self, msgs: &mut [DgramIn<'_>]) -> io::Result<usize> {
        let mut got = 0;
        for msg in msgs {
            match self.recv(msg.buf) {
                Ok((0, _)) => break,
                Ok((len, peer)) => {
                    msg.len = len;
                    msg.peer = peer;
                    got += 1;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock && got > 0 => break,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Err(err),
                Err(_) if got > 0 => break,
                Err(err) => return Err(err),
            }
        }
        Ok(got)
    }

    fn mtu(&self) -> u32;

    fn set_mtu(&mut self, mtu: u32);

    fn set_peek_mode(&mut self, enabled: bool);

    /// Descriptor for one direction.
    ///
    /// `write` is false for `BIO_CTRL_GET_RPOLL_DESCRIPTOR` and true for
    /// `BIO_CTRL_GET_WPOLL_DESCRIPTOR`. `None` leaves that control unanswered.
    /// Read and write may be different handles.
    fn poll_descriptor(&self, write: bool) -> Option<PollDescriptor> {
        let _ = write;
        None
    }
}

struct State<S> {
    transport: S,
    panic: Option<Box<dyn std::any::Any + Send>>,
}

/// DTLS [`Ssl`](Ssl) bound to a [`DatagramTransport`].
///
/// The BIO type is `BIO_TYPE_DGRAM`. Dropping this value drops the `Ssl`
/// first, so the transport is freed by the BIO destructor before the method.
pub struct SslDgram<S> {
    ssl: ManuallyDrop<Ssl>,
    method: ManuallyDrop<BioMethod>,
    _transport: PhantomData<S>,
}

impl<S: DatagramTransport> SslDgram<S> {
    pub fn new(ssl: Ssl, transport: S) -> Result<Self, ErrorStack> {
        let method = method::<S>()?;
        unsafe {
            let bio = cvt_p(ffi::BIO_new(method.as_ptr()))?;
            let state = Box::new(State {
                transport,
                panic: None,
            });
            ffi::BIO_set_data(bio, Box::into_raw(state).cast());
            ffi::BIO_set_init(bio, 1);
            ffi::SSL_set_bio(ssl.as_ptr(), bio, bio);
        }
        Ok(SslDgram {
            ssl: ManuallyDrop::new(ssl),
            method: ManuallyDrop::new(method),
            _transport: PhantomData,
        })
    }

    pub fn ssl(&self) -> &SslRef {
        &self.ssl
    }

    pub fn ssl_mut(&mut self) -> &mut SslRef {
        &mut self.ssl
    }

    pub fn get_ref(&self) -> &S {
        self.check_panic();
        unsafe { &state::<S>(self.bio()).transport }
    }

    pub fn get_mut(&mut self) -> &mut S {
        self.check_panic();
        unsafe { &mut state::<S>(self.bio()).transport }
    }

    fn bio(&self) -> *mut ffi::BIO {
        unsafe { ffi::SSL_get_rbio(self.ssl.as_ptr()) }
    }

    fn check_panic(&self) {
        let panic = unsafe { state::<S>(self.bio()).panic.take() };
        if let Some(panic) = panic {
            resume_unwind(panic);
        }
    }
}

impl<S> Drop for SslDgram<S> {
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.ssl);
            ManuallyDrop::drop(&mut self.method);
        }
    }
}

fn method<S: DatagramTransport>() -> Result<BioMethod, ErrorStack> {
    unsafe {
        let ptr = cvt_p(ffi::BIO_meth_new(
            ffi::BIO_TYPE_DGRAM,
            c"rust-dgram".as_ptr(),
        ))?;
        let method = BioMethod::from_ptr(ptr);
        cvt(ffi::BIO_meth_set_write(ptr, Some(bwrite::<S>)))?;
        cvt(ffi::BIO_meth_set_read(ptr, Some(bread::<S>)))?;
        cvt(ffi::BIO_meth_set_puts(ptr, Some(bputs::<S>)))?;
        cvt(ffi::BIO_meth_set_ctrl(ptr, Some(ctrl::<S>)))?;
        cvt(ffi::BIO_meth_set_create(ptr, Some(bcreate)))?;
        cvt(ffi::BIO_meth_set_destroy(ptr, Some(bdestroy::<S>)))?;
        #[cfg(ossl320)]
        {
            cvt(ffi::BIO_meth_set_sendmmsg(ptr, Some(bsendmmsg::<S>)))?;
            cvt(ffi::BIO_meth_set_recvmmsg(ptr, Some(brecvmmsg::<S>)))?;
        }
        Ok(method)
    }
}

unsafe fn state<'a, S>(bio: *mut ffi::BIO) -> &'a mut State<S> {
    unsafe { &mut *ffi::BIO_get_data(bio).cast() }
}

unsafe extern "C" fn bcreate(bio: *mut ffi::BIO) -> c_int {
    unsafe {
        ffi::BIO_set_init(bio, 0);
        ffi::BIO_set_data(bio, ptr::null_mut());
    }
    1
}

unsafe extern "C" fn bdestroy<S>(bio: *mut ffi::BIO) -> c_int {
    unsafe {
        let data = ffi::BIO_get_data(bio);
        if !data.is_null() {
            drop(Box::<State<S>>::from_raw(data.cast()));
            ffi::BIO_set_data(bio, ptr::null_mut());
        }
        ffi::BIO_set_init(bio, 0);
    }
    1
}

unsafe extern "C" fn bwrite<S: DatagramTransport>(
    bio: *mut ffi::BIO,
    buf: *const c_char,
    len: c_int,
) -> c_int {
    catch_bio::<S, _>(-1, bio, || unsafe {
        ffi::BIO_clear_retry_flags(bio);
        if buf.is_null() || len < 0 {
            return -1;
        }
        if len == 0 {
            return 0;
        }
        let data = crate::util::from_raw_parts(buf.cast::<u8>(), len as usize);
        match state::<S>(bio).transport.send(data, None) {
            // Callers count bytes. One datagram write is all-or-nothing.
            Ok(n) if n >= 1 => len,
            Ok(_) => {
                mark_retry(bio, false);
                -1
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                mark_retry(bio, false);
                -1
            }
            Err(_) => -1,
        }
    })
}

unsafe extern "C" fn bread<S: DatagramTransport>(
    bio: *mut ffi::BIO,
    buf: *mut c_char,
    len: c_int,
) -> c_int {
    catch_bio::<S, _>(-1, bio, || unsafe {
        ffi::BIO_clear_retry_flags(bio);
        if buf.is_null() || len <= 0 {
            return -1;
        }
        let bytes = crate::util::from_raw_parts_mut(buf.cast::<u8>(), len as usize);
        match state::<S>(bio).transport.recv(bytes) {
            Ok((0, _)) => 0,
            Ok((n, _)) => n as c_int,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                mark_retry(bio, true);
                -1
            }
            Err(_) => -1,
        }
    })
}

unsafe extern "C" fn bputs<S: DatagramTransport>(bio: *mut ffi::BIO, s: *const c_char) -> c_int {
    if s.is_null() {
        return -1;
    }
    let len = unsafe { libc::strlen(s) };
    if len > c_int::MAX as usize {
        return -1;
    }
    unsafe { bwrite::<S>(bio, s, len as c_int) }
}

#[cfg_attr(not(ossl320), allow(unused_variables))]
unsafe extern "C" fn ctrl<S: DatagramTransport>(
    bio: *mut ffi::BIO,
    cmd: c_int,
    num: c_long,
    ptr: *mut c_void,
) -> c_long {
    catch_bio::<S, _>(0, bio, || unsafe {
        let transport = &mut state::<S>(bio).transport;
        match cmd {
            ffi::BIO_CTRL_FLUSH => 1,
            ffi::BIO_CTRL_EOF
            | ffi::BIO_CTRL_PENDING
            | ffi::BIO_CTRL_WPENDING
            | ffi::BIO_CTRL_DGRAM_MTU_EXCEEDED => 0,
            ffi::BIO_CTRL_DGRAM_QUERY_MTU => transport.mtu() as c_long,
            // BoringSSL has no `BIO_CTRL_DGRAM_GET_MTU`. AWS-LC and OpenSSL do.
            #[cfg(not(boringssl))]
            ffi::BIO_CTRL_DGRAM_GET_MTU => transport.mtu() as c_long,
            ffi::BIO_CTRL_DGRAM_SET_MTU => {
                // `c_long` is 32-bit on Windows, i686, and ARM. Casting
                // `u32::MAX` to `c_long` becomes `-1` there, so convert the
                // control argument to `u32` before checking the range.
                let Ok(mtu) = u32::try_from(num) else {
                    return 0;
                };
                if mtu == 0 {
                    return 0;
                }
                transport.set_mtu(mtu);
                num
            }
            ffi::BIO_CTRL_DGRAM_GET_FALLBACK_MTU => FALLBACK_MTU,
            // Present since OpenSSL 1.1. BoringSSL and AWS-LC do not send them.
            #[cfg(not(any(boringssl, awslc)))]
            ffi::BIO_CTRL_DGRAM_GET_MTU_OVERHEAD => MTU_OVERHEAD,
            #[cfg(not(any(boringssl, awslc)))]
            ffi::BIO_CTRL_DGRAM_SET_PEEK_MODE => {
                transport.set_peek_mode(num != 0);
                1
            }
            #[cfg(not(any(boringssl, awslc)))]
            ffi::BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT => 1,
            // OpenSSL 3.2. LibreSSL, BoringSSL, and AWS-LC do not have these.
            #[cfg(ossl320)]
            ffi::BIO_CTRL_DGRAM_GET_CAPS | ffi::BIO_CTRL_DGRAM_GET_EFFECTIVE_CAPS => {
                ffi::BIO_DGRAM_CAP_HANDLES_DST_ADDR | ffi::BIO_DGRAM_CAP_PROVIDES_SRC_ADDR
            }
            #[cfg(ossl320)]
            ffi::BIO_CTRL_GET_RPOLL_DESCRIPTOR | ffi::BIO_CTRL_GET_WPOLL_DESCRIPTOR => {
                write_poll_descriptor(transport, ptr, cmd == ffi::BIO_CTRL_GET_WPOLL_DESCRIPTOR)
            }
            _ => 0,
        }
    })
}

#[cfg(ossl320)]
fn write_poll_descriptor(
    transport: &impl DatagramTransport,
    ptr: *mut c_void,
    write: bool,
) -> c_long {
    if ptr.is_null() {
        return 0;
    }
    let Some(reported) = transport.poll_descriptor(write) else {
        return 0;
    };
    unsafe {
        let desc = &mut *ptr.cast::<ffi::BIO_POLL_DESCRIPTOR>();
        match reported {
            #[cfg(unix)]
            PollDescriptor::Fd(fd) => {
                desc.type_ = ffi::BIO_POLL_DESCRIPTOR_TYPE_SOCK_FD;
                desc.value.fd = fd;
            }
            #[cfg(windows)]
            PollDescriptor::Socket(socket) => {
                desc.type_ = ffi::BIO_POLL_DESCRIPTOR_TYPE_SOCK_FD;
                desc.value.custom_ui = socket as usize;
            }
            PollDescriptor::Custom { type_id, token } => {
                if type_id < ffi::BIO_POLL_DESCRIPTOR_CUSTOM_START {
                    return 0;
                }
                desc.type_ = type_id;
                desc.value.custom_ui = token;
            }
        }
    }
    1
}

fn mark_retry(bio: *mut ffi::BIO, read: bool) {
    unsafe {
        if read {
            ffi::BIO_set_retry_read(bio);
        } else {
            ffi::BIO_set_retry_write(bio);
        }
    }
}

#[cfg(ossl320)]
fn mark_batch_retry(bio: *mut ffi::BIO, read: bool) {
    // `BIO_sendmmsg` / `BIO_recvmmsg` callers use `BIO_err_is_non_fatal`.
    // `ERR_LIB_SYS` would make OpenSSL 3.5 `SSL_get_error` return
    // `SSL_ERROR_SYSCALL` before it looks at the retry flag.
    unsafe {
        ffi::ERR_new();
        ffi::ERR_set_debug(c"rust-dgram".as_ptr(), 0, c"dtls".as_ptr());
        ffi::ERR_set_error(ffi::ERR_LIB_BIO, ffi::BIO_R_NON_FATAL, ptr::null());
    }
    mark_retry(bio, read);
}

fn catch_bio<S, R: Copy>(fallback: R, bio: *mut ffi::BIO, f: impl FnOnce() -> R) -> R {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => value,
        Err(panic) => {
            unsafe {
                if !ffi::BIO_get_data(bio).is_null() {
                    state::<S>(bio).panic = Some(panic);
                }
            }
            fallback
        }
    }
}

#[cfg(ossl320)]
unsafe extern "C" fn bsendmmsg<S: DatagramTransport>(
    bio: *mut ffi::BIO,
    msg: *mut ffi::BIO_MSG,
    stride: usize,
    num_msg: usize,
    _flags: u64,
    msgs_processed: *mut usize,
) -> c_int {
    catch_bio::<S, _>(0, bio, || {
        batch_send::<S>(bio, msg, stride, num_msg, msgs_processed)
    })
}

#[cfg(ossl320)]
unsafe extern "C" fn brecvmmsg<S: DatagramTransport>(
    bio: *mut ffi::BIO,
    msg: *mut ffi::BIO_MSG,
    stride: usize,
    num_msg: usize,
    _flags: u64,
    msgs_processed: *mut usize,
) -> c_int {
    catch_bio::<S, _>(0, bio, || {
        batch_recv::<S>(bio, msg, stride, num_msg, msgs_processed)
    })
}

#[cfg(ossl320)]
fn batch_send<S: DatagramTransport>(
    bio: *mut ffi::BIO,
    msg: *mut ffi::BIO_MSG,
    stride: usize,
    num_msg: usize,
    msgs_processed: *mut usize,
) -> c_int {
    unsafe { ffi::BIO_clear_retry_flags(bio) };
    if msgs_processed.is_null() || stride < size_of::<ffi::BIO_MSG>() {
        return 0;
    }
    unsafe { *msgs_processed = 0 };
    if num_msg == 0 {
        return 1;
    }
    let count = num_msg.min(MAX_MSGS);
    let mut payloads = Vec::with_capacity(count);
    let mut peers = Vec::with_capacity(count);
    for index in 0..count {
        let message = unsafe { &*msg_at(msg, stride, index) };
        if message.data.is_null() && message.data_len > 0 {
            return 0;
        }
        let data =
            unsafe { crate::util::from_raw_parts(message.data.cast::<u8>(), message.data_len) };
        payloads.push(data);
        peers.push(addr_from_bio(message.peer));
        if !message.local.is_null() {
            unsafe { ffi::BIO_ADDR_clear(message.local) };
        }
    }
    let lens: Vec<usize> = payloads.iter().map(|data| data.len()).collect();
    let mut slots: Vec<DgramOut<'_>> = payloads
        .iter()
        .copied()
        .zip(peers)
        .map(|(data, peer)| DgramOut { data, peer })
        .collect();
    let sent = match unsafe { &mut state::<S>(bio).transport }.send_mmsg(&mut slots) {
        Ok(n) => n,
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
            mark_batch_retry(bio, false);
            return 0;
        }
        Err(_) => return 0,
    };
    drop(slots);
    drop(payloads);
    for (index, len) in lens.into_iter().enumerate().take(sent) {
        let message = unsafe { &mut *msg_at(msg, stride, index) };
        message.data_len = len;
        message.flags = 0;
    }
    unsafe { *msgs_processed = sent };
    1
}

#[cfg(ossl320)]
fn batch_recv<S: DatagramTransport>(
    bio: *mut ffi::BIO,
    msg: *mut ffi::BIO_MSG,
    stride: usize,
    num_msg: usize,
    msgs_processed: *mut usize,
) -> c_int {
    unsafe { ffi::BIO_clear_retry_flags(bio) };
    if msgs_processed.is_null() || stride < size_of::<ffi::BIO_MSG>() {
        return 0;
    }
    unsafe { *msgs_processed = 0 };
    if num_msg == 0 {
        return 1;
    }
    let count = num_msg.min(MAX_MSGS);
    let mut bufs = Vec::with_capacity(count);
    for index in 0..count {
        let message = unsafe { &mut *msg_at(msg, stride, index) };
        if message.data.is_null() || message.data_len == 0 {
            return 0;
        }
        let buf =
            unsafe { crate::util::from_raw_parts_mut(message.data.cast::<u8>(), message.data_len) };
        bufs.push(buf);
        if !message.local.is_null() {
            unsafe { ffi::BIO_ADDR_clear(message.local) };
        }
    }
    let mut slots: Vec<DgramIn<'_>> = bufs
        .iter_mut()
        .map(|buf| DgramIn {
            buf,
            len: 0,
            peer: None,
        })
        .collect();
    let got = match unsafe { &mut state::<S>(bio).transport }.recv_mmsg(&mut slots) {
        Ok(n) => n,
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
            mark_batch_retry(bio, true);
            return 0;
        }
        Err(_) => return 0,
    };
    let meta: Vec<(usize, Option<SocketAddr>)> = slots
        .iter()
        .take(got)
        .map(|slot| (slot.len, slot.peer))
        .collect();
    drop(slots);
    drop(bufs);
    for (index, (len, peer)) in meta.into_iter().enumerate() {
        let message = unsafe { &mut *msg_at(msg, stride, index) };
        message.data_len = len;
        message.flags = 0;
        if !message.peer.is_null() {
            if let Some(peer) = peer {
                addr_to_bio(peer, message.peer);
            }
        }
    }
    unsafe { *msgs_processed = got };
    1
}

#[cfg(ossl320)]
unsafe fn msg_at(base: *mut ffi::BIO_MSG, stride: usize, index: usize) -> *mut ffi::BIO_MSG {
    unsafe { base.cast::<u8>().add(index * stride).cast() }
}

#[cfg(ossl320)]
fn addr_from_bio(addr: *mut ffi::BIO_ADDR) -> Option<SocketAddr> {
    if addr.is_null() {
        return None;
    }
    unsafe {
        let family = ffi::BIO_ADDR_family(addr);
        // `BIO_ADDR_rawport` returns the port in network byte order.
        let port = u16::from_be(ffi::BIO_ADDR_rawport(addr));
        if family == AF_INET {
            let mut raw = [0u8; 4];
            let mut len = raw.len();
            if ffi::BIO_ADDR_rawaddress(addr, raw.as_mut_ptr().cast(), &mut len) != 1 {
                return None;
            }
            Some(SocketAddr::from((raw, port)))
        } else if family == AF_INET6 {
            let mut raw = [0u8; 16];
            let mut len = raw.len();
            if ffi::BIO_ADDR_rawaddress(addr, raw.as_mut_ptr().cast(), &mut len) != 1 {
                return None;
            }
            Some(SocketAddr::from((raw, port)))
        } else {
            None
        }
    }
}

#[cfg(ossl320)]
fn addr_to_bio(addr: SocketAddr, out: *mut ffi::BIO_ADDR) {
    let ok = unsafe {
        match addr {
            SocketAddr::V4(v4) => {
                let ip = v4.ip().octets();
                ffi::BIO_ADDR_rawmake(
                    out,
                    AF_INET,
                    ip.as_ptr().cast(),
                    ip.len(),
                    v4.port().to_be(),
                )
            }
            SocketAddr::V6(v6) => {
                let ip = v6.ip().octets();
                ffi::BIO_ADDR_rawmake(
                    out,
                    AF_INET6,
                    ip.as_ptr().cast(),
                    ip.len(),
                    v6.port().to_be(),
                )
            }
        }
    };
    if ok != 1 {
        unsafe { ffi::BIO_ADDR_clear(out) };
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::ptr;

    use foreign_types::ForeignTypeRef;

    use super::*;
    use crate::ssl::{SslContext, SslMethod};

    struct MemDgram {
        inbound: VecDeque<Vec<u8>>,
        outbound: Vec<Vec<u8>>,
        mtu: u32,
        peek: bool,
        block_recv: bool,
        batch_sends: usize,
        batch_recvs: usize,
    }

    impl MemDgram {
        fn new() -> Self {
            MemDgram {
                inbound: VecDeque::new(),
                outbound: Vec::new(),
                mtu: 1200,
                peek: false,
                block_recv: false,
                batch_sends: 0,
                batch_recvs: 0,
            }
        }
    }

    impl DatagramTransport for MemDgram {
        fn send(&mut self, data: &[u8], _peer: Option<SocketAddr>) -> io::Result<usize> {
            self.outbound.push(data.to_vec());
            Ok(1)
        }

        fn recv(&mut self, buf: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
            if self.block_recv {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let Some(packet) = self.inbound.pop_front() else {
                return Ok((0, None));
            };
            if self.peek {
                self.inbound.push_front(packet.clone());
            }
            let len = packet.len().min(buf.len());
            buf[..len].copy_from_slice(&packet[..len]);
            Ok((len, None))
        }

        fn send_mmsg(&mut self, msgs: &mut [DgramOut<'_>]) -> io::Result<usize> {
            self.batch_sends += 1;
            let count = msgs.len();
            for msg in &mut *msgs {
                self.outbound.push(msg.data.to_vec());
            }
            Ok(count)
        }

        fn recv_mmsg(&mut self, msgs: &mut [DgramIn<'_>]) -> io::Result<usize> {
            self.batch_recvs += 1;
            if self.block_recv {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let mut got = 0;
            for msg in msgs {
                let Some(packet) = self.inbound.pop_front() else {
                    break;
                };
                let len = packet.len().min(msg.buf.len());
                msg.buf[..len].copy_from_slice(&packet[..len]);
                msg.len = len;
                msg.peer = None;
                got += 1;
            }
            Ok(got)
        }

        fn mtu(&self) -> u32 {
            self.mtu
        }

        fn set_mtu(&mut self, mtu: u32) {
            self.mtu = mtu;
        }

        fn set_peek_mode(&mut self, enabled: bool) {
            self.peek = enabled;
        }
    }

    fn attach(transport: MemDgram) -> SslDgram<MemDgram> {
        let ctx = SslContext::builder(SslMethod::dtls_server())
            .unwrap()
            .build();
        let ssl = Ssl::new(&ctx).unwrap();
        SslDgram::new(ssl, transport).unwrap()
    }

    fn bio_of(session: &SslDgram<MemDgram>) -> *mut ffi::BIO {
        unsafe { ffi::SSL_get_rbio(session.ssl().as_ptr()) }
    }

    #[test]
    fn one_datagram_round_trips_and_mtu_is_writable() {
        let mut session = attach(MemDgram::new());
        let bio = bio_of(&session);
        let packet = b"hello";
        let wrote = unsafe { ffi::BIO_write(bio, packet.as_ptr().cast(), packet.len() as c_int) };
        assert_eq!(wrote, packet.len() as c_int);
        assert_eq!(session.get_ref().outbound, [b"hello".to_vec()]);

        session.get_mut().inbound.push_back(b"world".to_vec());
        let mut buf = [0u8; 8];
        let read = unsafe { ffi::BIO_read(bio, buf.as_mut_ptr().cast(), buf.len() as c_int) };
        assert_eq!(read, 5);
        assert_eq!(&buf[..5], b"world");

        let mtu = unsafe { ffi::BIO_ctrl(bio, ffi::BIO_CTRL_DGRAM_SET_MTU, 1300, ptr::null_mut()) };
        assert_eq!(mtu, 1300 as c_long);
        assert_eq!(session.get_ref().mtu(), 1300);
    }

    #[test]
    fn would_block_sets_the_read_retry_flag() {
        let mut session = attach(MemDgram::new());
        session.get_mut().block_recv = true;
        let bio = bio_of(&session);
        let mut buf = [0u8; 8];
        let read = unsafe { ffi::BIO_read(bio, buf.as_mut_ptr().cast(), buf.len() as c_int) };
        assert_eq!(read, -1);
        let flags =
            unsafe { ffi::BIO_test_flags(bio, ffi::BIO_FLAGS_READ | ffi::BIO_FLAGS_SHOULD_RETRY) };
        assert_ne!(flags, 0);
    }

    #[cfg(ossl320)]
    #[test]
    fn sendmmsg_and_recvmmsg_move_three_datagrams() {
        let mut session = attach(MemDgram::new());
        let bio = bio_of(&session);
        let mut payloads = [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()];
        let mut msgs: Vec<ffi::BIO_MSG> = payloads
            .iter_mut()
            .map(|payload| ffi::BIO_MSG {
                data: payload.as_mut_ptr().cast(),
                data_len: payload.len(),
                peer: ptr::null_mut(),
                local: ptr::null_mut(),
                flags: 0,
            })
            .collect();
        let mut processed = 0;
        let rc = unsafe {
            ffi::BIO_sendmmsg(
                bio,
                msgs.as_mut_ptr(),
                size_of::<ffi::BIO_MSG>(),
                msgs.len(),
                0,
                &mut processed,
            )
        };
        assert_eq!(rc, 1);
        assert_eq!(processed, 3);
        assert_eq!(session.get_ref().batch_sends, 1);
        assert_eq!(session.get_ref().outbound.len(), 3);

        session
            .get_mut()
            .inbound
            .extend([b"a".to_vec(), b"bb".to_vec(), b"ccc".to_vec()]);
        let mut bufs = [vec![0u8; 8], vec![0u8; 8], vec![0u8; 8]];
        let mut incoming: Vec<ffi::BIO_MSG> = bufs
            .iter_mut()
            .map(|buf| ffi::BIO_MSG {
                data: buf.as_mut_ptr().cast(),
                data_len: buf.len(),
                peer: ptr::null_mut(),
                local: ptr::null_mut(),
                flags: 0,
            })
            .collect();
        processed = 0;
        let rc = unsafe {
            ffi::BIO_recvmmsg(
                bio,
                incoming.as_mut_ptr(),
                size_of::<ffi::BIO_MSG>(),
                incoming.len(),
                0,
                &mut processed,
            )
        };
        assert_eq!(rc, 1);
        assert_eq!(processed, 3);
        assert_eq!(&bufs[0][..incoming[0].data_len], b"a");
        assert_eq!(&bufs[1][..incoming[1].data_len], b"bb");
        assert_eq!(&bufs[2][..incoming[2].data_len], b"ccc");
        assert_eq!(session.get_ref().batch_recvs, 1);
    }
}
