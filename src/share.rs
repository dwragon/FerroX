//! "Internet through my PC": a small filtering HTTP proxy that lives on this
//! computer and is published on the server with an SSH reverse forward.
//!
//! The server installs packages through it, so the traffic leaves from this
//! computer (and therefore through its VPN). The proxy asks for a one-time
//! password, only reaches ports 80 and 443 of public addresses, and dies on a
//! timer or together with the tab.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore};

const ALLOWED_PORTS: [u16; 2] = [80, 443];
const MAX_CLIENTS: usize = 128;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const RECENT_HOSTS: usize = 8;
/// User name in the proxy URL; the password is random for every start.
pub const USER: &str = "ferrox";

type Body = BoxBody<Bytes, hyper::Error>;

/// What the proxy has done so far, shown in the UI.
#[derive(Default)]
pub struct Stats {
    pub requests: AtomicU64,
    pub refused: AtomicU64,
    recent: Mutex<VecDeque<String>>,
}

impl Stats {
    /// Latest hosts first.
    pub fn recent(&self) -> Vec<String> {
        self.recent
            .lock()
            .map(|list| list.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn note(&self, entry: String) {
        if let Ok(mut list) = self.recent.lock() {
            list.retain(|old| old != &entry);
            list.push_front(entry);
            list.truncate(RECENT_HOSTS);
        }
    }
}

struct Shared {
    authorization: String,
    /// `host:port` of a local SOCKS5 proxy (a VPN client without TUN mode).
    upstream: Option<String>,
    stats: Arc<Stats>,
}

/// A running proxy. Dropping it closes the listener and every connection.
pub struct Proxy {
    pub port: u16,
    password: String,
    pub stats: Arc<Stats>,
    expires: Instant,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Proxy {
    pub fn start(upstream: Option<String>, lifetime: Duration) -> Result<Self, String> {
        let password = random_password()?;
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|err| format!("Не удалось открыть локальный порт: {err}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|err| err.to_string())?;
        let port = listener.local_addr().map_err(|err| err.to_string())?.port();
        let stats = Arc::new(Stats::default());
        let shared = Arc::new(Shared {
            authorization: format!("Basic {}", base64(format!("{USER}:{password}").as_bytes())),
            upstream,
            stats: Arc::clone(&stats),
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("Не удалось запустить прокси: {err}"))?;
        let (stop, stopped) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("ferrox-proxy".into())
            .spawn(move || {
                // Leaving `block_on` drops the runtime and with it all tasks.
                runtime.block_on(async move {
                    tokio::select! {
                        () = serve(listener, shared) => {}
                        () = tokio::time::sleep(lifetime) => {}
                        _ = stopped => {}
                    }
                });
            })
            .map_err(|err| format!("Не удалось запустить прокси: {err}"))?;
        Ok(Self {
            port,
            password,
            stats,
            expires: Instant::now() + lifetime,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    pub fn remaining(&self) -> Duration {
        self.expires.saturating_duration_since(Instant::now())
    }

    /// Proxy URL as the server sees it.
    pub fn url(&self, remote_port: u16) -> String {
        format!("http://{USER}:{}@127.0.0.1:{remote_port}", self.password)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn serve(listener: std::net::TcpListener, shared: Arc<Shared>) {
    let Ok(listener) = TcpListener::from_std(listener) else {
        return;
    };
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    loop {
        let Ok(slot) = Arc::clone(&slots).acquire_owned().await else {
            return;
        };
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let shared = Arc::clone(&shared);
        let slot = Arc::new(slot);
        tokio::spawn(async move {
            let held = Arc::clone(&slot);
            let service = service_fn(move |request| {
                let shared = Arc::clone(&shared);
                let slot = Arc::clone(&held);
                async move { Ok::<_, Infallible>(handle(request, shared, slot).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
        });
    }
}

async fn handle(
    request: Request<Incoming>,
    shared: Arc<Shared>,
    slot: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Response<Body> {
    let authorized = request
        .headers()
        .get(header::PROXY_AUTHORIZATION)
        .is_some_and(|value| same(value.as_bytes(), shared.authorization.as_bytes()));
    if !authorized {
        let mut response = reply(StatusCode::PROXY_AUTHENTICATION_REQUIRED, "FerroX: пароль");
        response.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"FerroX\""),
        );
        return response;
    }
    shared.stats.requests.fetch_add(1, Ordering::Relaxed);
    let result = if request.method() == Method::CONNECT {
        tunnel(request, &shared, slot).await
    } else {
        forward(request, &shared).await
    };
    result.unwrap_or_else(|(status, message)| {
        if status == StatusCode::FORBIDDEN {
            shared.stats.refused.fetch_add(1, Ordering::Relaxed);
        }
        reply(status, &format!("FerroX: {message}"))
    })
}

type Failure = (StatusCode, String);

/// HTTPS (and anything else) through `CONNECT host:443`.
async fn tunnel(
    mut request: Request<Incoming>,
    shared: &Shared,
    slot: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Result<Response<Body>, Failure> {
    let (host, port) = target(request.uri(), None)?;
    let mut server = open(&host, port, shared).await?;
    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let _slot = slot;
        if let Ok(upgraded) = upgrade.await {
            let mut client = TokioIo::new(upgraded);
            let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
        }
    });
    Ok(Response::new(empty()))
}

/// Plain HTTP with an absolute URI, which is what apt and pip send.
async fn forward(
    mut request: Request<Incoming>,
    shared: &Shared,
) -> Result<Response<Body>, Failure> {
    if request.uri().scheme_str() != Some("http") {
        return Err((StatusCode::BAD_REQUEST, "нужен адрес http://".into()));
    }
    let (host, port) = target(request.uri(), Some(80))?;
    let server = open(&host, port, shared).await?;
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str())
        .parse::<Uri>()
        .map_err(|_| (StatusCode::BAD_REQUEST, "неверный путь".to_owned()))?;
    let authority = request
        .uri()
        .authority()
        .map(|authority| authority.as_str().to_owned())
        .unwrap_or_default();
    *request.uri_mut() = path;
    strip_hop_headers(request.headers_mut());
    // The Host header must name what the filter has checked.
    let value = HeaderValue::from_str(&authority)
        .map_err(|_| (StatusCode::BAD_REQUEST, "неверный узел".to_owned()))?;
    request.headers_mut().insert(header::HOST, value);

    let bad_gateway = |err: hyper::Error| (StatusCode::BAD_GATEWAY, err.to_string());
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(server))
        .await
        .map_err(bad_gateway)?;
    tokio::spawn(connection);
    let mut response = sender.send_request(request).await.map_err(bad_gateway)?;
    strip_hop_headers(response.headers_mut());
    Ok(response.map(|body| body.boxed()))
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    for name in [
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "keep-alive",
        "te",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

/// Host and port of a request, if the filter allows them.
fn target(uri: &Uri, default_port: Option<u16>) -> Result<(String, u16), Failure> {
    let host = uri
        .host()
        .ok_or((StatusCode::BAD_REQUEST, "не указан узел".to_owned()))?;
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let port = uri
        .port_u16()
        .or(default_port)
        .ok_or((StatusCode::BAD_REQUEST, "не указан порт".to_owned()))?;
    if !ALLOWED_PORTS.contains(&port) {
        return Err((
            StatusCode::FORBIDDEN,
            "разрешены только порты 80 и 443".into(),
        ));
    }
    if local_name(&host) {
        return Err((StatusCode::FORBIDDEN, "локальные адреса закрыты".into()));
    }
    Ok((host, port))
}

fn local_name(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return forbidden(ip);
    }
    // A single label is a name of the local network (or `localhost`).
    !host.contains('.')
        || [".localhost", ".local", ".lan", ".home.arpa", ".internal"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
}

/// Addresses the server must not reach through this computer. 198.18.0.0/15
/// stays open: VPN clients with "fake IP" DNS answer with addresses from it.
fn forbidden(ip: IpAddr) -> bool {
    fn v4(ip: Ipv4Addr) -> bool {
        let [a, b, ..] = ip.octets();
        ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
            || a == 0
            || a >= 240
            || (a == 100 && (64..128).contains(&b))
    }
    fn v6(ip: Ipv6Addr) -> bool {
        let segments = ip.segments();
        if let Some(mapped) = ip.to_ipv4_mapped() {
            return v4(mapped);
        }
        // NAT64 carries an IPv4 address in the last 32 bits.
        if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
            let [a, b] = segments[6].to_be_bytes();
            let [c, d] = segments[7].to_be_bytes();
            return v4(Ipv4Addr::new(a, b, c, d));
        }
        ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || (segments[0] & 0xfe00) == 0xfc00
            || (segments[0] & 0xffc0) == 0xfe80
            || segments[..6] == [0, 0, 0, 0, 0, 0]
    }
    match ip {
        IpAddr::V4(ip) => v4(ip),
        IpAddr::V6(ip) => v6(ip),
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Resolve, check every address and connect only to an allowed one.
async fn open(host: &str, port: u16, shared: &Shared) -> Result<Box<dyn Stream>, Failure> {
    let resolved: std::io::Result<Vec<SocketAddr>> = tokio::net::lookup_host((host, port))
        .await
        .map(Iterator::collect);
    let allowed: Vec<SocketAddr> = resolved
        .as_ref()
        .map(|list| {
            list.iter()
                .copied()
                .filter(|addr| !forbidden(addr.ip()))
                .collect()
        })
        .unwrap_or_default();
    // With an upstream proxy the name may resolve only on its side, but a name
    // that points into the local network is refused all the same.
    let private_only = matches!(&resolved, Ok(list) if !list.is_empty()) && allowed.is_empty();
    if private_only {
        return Err((StatusCode::FORBIDDEN, "локальные адреса закрыты".into()));
    }
    shared.stats.note(format!("{host}:{port}"));
    let connect = async {
        let stream: Box<dyn Stream> = match &shared.upstream {
            Some(upstream) => Box::new(
                tokio_socks::tcp::Socks5Stream::connect(upstream.as_str(), (host, port))
                    .await
                    .map_err(|err| format!("SOCKS-прокси {upstream}: {err}"))?,
            ),
            None if allowed.is_empty() => return Err(format!("не найден адрес {host}")),
            None => Box::new(
                TcpStream::connect(allowed.as_slice())
                    .await
                    .map_err(|err| format!("{host}: {err}"))?,
            ),
        };
        Ok(stream)
    };
    match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
        Ok(result) => result.map_err(|message| (StatusCode::BAD_GATEWAY, message)),
        Err(_) => Err((StatusCode::GATEWAY_TIMEOUT, format!("{host} не отвечает"))),
    }
}

fn empty() -> Body {
    Empty::new().map_err(|never| match never {}).boxed()
}

fn reply(status: StatusCode, message: &str) -> Response<Body> {
    let body = Full::new(Bytes::from(format!("{message}\n")))
        .map_err(|never| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

/// Comparison that does not stop at the first different byte.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn random_password() -> Result<String, String> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|err| format!("Не удалось получить случайный пароль: {err}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut block = [0u8; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let value = u32::from_be_bytes([0, block[0], block[1], block[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(TABLE[(value >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn filter_closes_local_addresses_and_keeps_fake_ip_open() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:192.168.1.1",
            "64:ff9b::7f00:1",
        ] {
            assert!(forbidden(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "198.18.0.5", "100.128.0.1", "2606:4700::1111"] {
            assert!(!forbidden(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn only_web_ports_of_public_names() {
        let ok = |uri: &str| target(&uri.parse().unwrap(), Some(80)).is_ok();
        assert!(ok("http://deb.debian.org/debian"));
        assert!(ok("pypi.org:443"));
        for uri in [
            "pypi.org:22",
            "pypi.org:8080",
            "localhost:443",
            "router:80",
            "nas.local:443",
            "127.0.0.1:443",
            "[::1]:443",
            "http://localhost./",
        ] {
            assert!(!ok(uri), "{uri}");
        }
    }

    #[test]
    fn base64_matches_known_values() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    fn ask(port: u16, request: &str) -> String {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = [0u8; 512];
        let n = stream.read(&mut answer).unwrap();
        String::from_utf8_lossy(&answer[..n]).into_owned()
    }

    #[test]
    fn asks_for_the_password_and_refuses_local_targets() {
        let proxy = Proxy::start(None, Duration::from_secs(60)).unwrap();
        let answer = ask(proxy.port, "CONNECT pypi.org:443 HTTP/1.1\r\n\r\n");
        assert!(answer.starts_with("HTTP/1.1 407"), "{answer}");
        let url = proxy.url(1);
        let password = url.split(['@', ':']).nth(2).unwrap().to_owned();
        let auth = base64(format!("{USER}:{password}").as_bytes());
        let answer = ask(
            proxy.port,
            &format!("CONNECT 127.0.0.1:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n"),
        );
        assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
        assert_eq!(proxy.stats.refused.load(Ordering::Relaxed), 1);
        let port = proxy.port;
        drop(proxy);
        // Another test may be given the freed port at once, so a successful
        // connect alone proves nothing: what must be gone is the proxy.
        if let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = stream.write_all(b"CONNECT pypi.org:443 HTTP/1.1\r\n\r\n");
            let mut answer = [0u8; 12];
            let n = stream.read(&mut answer).unwrap_or(0);
            assert_ne!(&answer[..n], b"HTTP/1.1 407");
        }
    }
}
