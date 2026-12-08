//! Own accepted HTTP connections until the response completes or the host's drain expires.

use std::future::{Future, pending};
use std::pin::pin;
use std::time::Duration;

use axum::{Router, body::Body};
use fcp_async_core::{
    channel::watch, hyper_bridge::HyperExecutor, shutdown::wait_for_shutdown, task,
};
use fcp_host::{HostError, HostResult};
use futures_util::future::{Either, FutureExt, select};
use futures_util::stream::{FuturesUnordered, StreamExt};
use hyper::body::Incoming;
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use tower::ServiceExt;

// Per listener, so traffic on the public TCP endpoint cannot consume slots
// reserved for the private Unix egress socket.
const MAX_CONNECTIONS: usize = 256;
const REQUEST_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct Connections {
    workers: FuturesUnordered<task::JoinHandle<()>>,
    stop: watch::Receiver<bool>,
    capacity: usize,
    request_idle_timeout: Duration,
}

impl Connections {
    pub(super) fn new(stop: watch::Receiver<bool>) -> Self {
        Self {
            workers: FuturesUnordered::new(),
            stop,
            capacity: MAX_CONNECTIONS,
            request_idle_timeout: REQUEST_IDLE_TIMEOUT,
        }
    }

    /// Keep reaping finished workers even while the listener is idle.
    pub(super) async fn accept<F: Future>(&mut self, accept: F) -> Option<F::Output> {
        let mut accept = pin!(accept.fuse());
        let mut stop = pin!(wait_for_shutdown(&mut self.stop).fuse());
        let workers = &mut self.workers;
        loop {
            // Leave excess connections in the kernel's bounded backlog.
            // Do not accept a socket, allocate a worker, or poll the listener
            // while every slot is occupied.
            let at_capacity = workers.len() >= self.capacity;
            let next_socket = async {
                if at_capacity {
                    pending::<()>().await;
                }
                accept.as_mut().await
            };
            let completed = async {
                if workers.is_empty() {
                    return pending().await;
                }
                workers.next().await
            };
            futures_util::select_biased! {
                _ = stop => return None,
                result = completed.fuse() => {
                    if let Some(Err(error)) = result {
                        tracing::warn!(%error, "HTTP connection worker failed");
                    }
                }
                result = next_socket.fuse() => return Some(result),
            }
        }
    }

    pub(super) fn spawn<IO>(&mut self, io: IO, app: Router)
    where
        IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let mut stop = self.stop.clone();
        let request_idle_timeout = self.request_idle_timeout;
        self.workers.push(task::spawn(async move {
            // HTTP/2 dispatches stream work through Hyper's executor. Closing
            // its owner also cancels handlers waiting after the socket is gone.
            let (owner, closed) = watch::channel(());
            let executor = HyperExecutor::with_spawn_fn(move |future| {
                let mut closed = closed.clone();
                task::spawn_detached(async move {
                    let _ = select(pin!(closed.changed()), future).await;
                });
            });
            let mut builder = Builder::new(executor);
            builder.http2().enable_connect_protocol();
            let (started, mut requests) = watch::channel(false);
            let service = app.map_request(move |r: hyper::Request<Incoming>| {
                let _ = started.send(true);
                r.map(Body::new)
            });
            let mut conn =
                pin!(builder.serve_connection_with_upgrades(io, TowerToHyperService::new(service)));
            // Hyper's protocol auto-detection and a partial request header
            // both precede service dispatch. Bound that entire interval,
            // without imposing a response deadline on streaming operations.
            let idle = async {
                loop {
                    match fcp_async_core::time::timeout(request_idle_timeout, requests.changed())
                        .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => return pending().await,
                        Err(_) => return *requests.borrow(),
                    }
                }
            };
            let stop_accepting = async {
                match select(pin!(wait_for_shutdown(&mut stop)), pin!(idle)).await {
                    Either::Left(_) => true,
                    Either::Right((admitted, _)) => admitted,
                }
            };
            let result = match select(pin!(stop_accepting), conn.as_mut()).await {
                Either::Left((false, _)) => return,
                Either::Left((true, mut conn)) => {
                    // Stop taking new work while already admitted responses
                    // and streams finish under their own operation budgets.
                    conn.as_mut().graceful_shutdown();
                    conn.await
                }
                Either::Right((result, _)) => result,
            };
            drop(owner);
            if let Err(error) = result {
                tracing::debug!(%error, "failed to serve HTTP connection");
            }
        }));
    }

    pub(super) async fn drain(mut self, transport: &str, grace: Duration) -> HostResult<()> {
        if fcp_async_core::time::timeout(grace, self.join_workers())
            .await
            .is_ok()
        {
            return Ok(());
        }
        let count = self.workers.len();
        for worker in self.workers.iter() {
            worker.abort();
        }
        // Give cancelled handlers a bounded opportunity to release their
        // owned resources before the host retires connector processes.
        let _ = fcp_async_core::time::timeout(Duration::from_secs(1), self.join_workers()).await;
        Err(HostError::Unavailable(format!(
            "{transport} HTTP shutdown exceeded {grace:?}; requested cancellation of {count} unfinished connections, {} still stopping",
            self.workers.len()
        )))
    }

    async fn join_workers(&mut self) {
        while let Some(result) = self.workers.next().await {
            if let Err(error) = result
                && !error.is_cancelled()
            {
                tracing::warn!(%error, "HTTP connection worker failed during shutdown");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use fcp_async_core::channel::oneshot;
    use fcp_async_core::hyper_bridge::HyperIo;
    use fcp_async_core::net::{TcpListener, TcpStream};
    use fcp_async_core::time::timeout;
    use std::io::{Read, Write};

    const DEADLINE: Duration = Duration::from_secs(10);

    #[fcp_async_core::runtime::test]
    async fn saturated_listener_waits_for_worker_exit_or_shutdown_without_polling_accept() {
        let (stop, stopping) = watch::channel(false);
        let mut connections = Connections::new(stopping);
        connections.capacity = 1;
        let (release, released) = oneshot::channel();
        connections.workers.push(task::spawn(async move {
            let _ = released.await;
        }));

        let polled = std::sync::atomic::AtomicBool::new(false);
        let accept = || async {
            polled.store(true, std::sync::atomic::Ordering::SeqCst);
        };
        assert!(connections.accept(accept()).now_or_never().is_none());
        assert!(!polled.load(std::sync::atomic::Ordering::SeqCst));
        release.send(()).unwrap();
        assert_eq!(
            timeout(DEADLINE, connections.accept(accept()))
                .await
                .unwrap(),
            Some(())
        );
        assert!(polled.load(std::sync::atomic::Ordering::SeqCst));

        connections.workers.push(task::spawn(pending::<()>()));
        stop.send(true).unwrap();
        assert_eq!(
            connections
                .accept(async { panic!("accepted after shutdown") })
                .await,
            None::<()>
        );
        for worker in connections.workers.iter() {
            worker.abort();
        }
        timeout(DEADLINE, connections.join_workers()).await.unwrap();
    }

    #[fcp_async_core::runtime::test]
    async fn incomplete_tcp_request_releases_its_slot_for_the_next_client() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_stop, stopping) = watch::channel(false);
        let server = task::spawn(async move {
            let mut connections = Connections::new(stopping);
            connections.capacity = 1;
            connections.request_idle_timeout = Duration::from_millis(150);
            let app = Router::new().route("/", get(|| async { "admitted" }));
            for _ in 0..2 {
                let (stream, _) = connections
                    .accept(listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                connections.spawn(HyperIo::new(stream), app.clone());
            }
            connections.drain("tcp", DEADLINE).await
        });
        let (sent, received) = oneshot::channel();
        let slow = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect_timeout(&addr, DEADLINE).unwrap();
            stream.set_read_timeout(Some(DEADLINE)).unwrap();
            stream.write_all(b"GET /").unwrap();
            sent.send(()).unwrap();
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        });
        timeout(DEADLINE, received).await.unwrap().unwrap();
        let response = read_keep_alive_reply(move || {
            let stream = std::net::TcpStream::connect_timeout(&addr, DEADLINE)?;
            stream.set_read_timeout(Some(DEADLINE))?;
            Ok(stream)
        });
        let response = timeout(DEADLINE, response).await.unwrap().unwrap().unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("admitted"), "{response}");
        timeout(DEADLINE, server).await.unwrap().unwrap().unwrap();
        slow.join().unwrap();
    }

    fn held_response() -> (Router, watch::Receiver<bool>, watch::Sender<bool>) {
        let (entered, seen) = watch::channel(false);
        let (release, released) = watch::channel(false);
        let app = Router::new().route(
            "/",
            get(move || {
                let entered = entered.clone();
                let mut released = released.clone();
                async move {
                    entered.send(true).unwrap();
                    let _ = wait_for_shutdown(&mut released).await;
                    "admitted reply"
                }
            }),
        );
        (app, seen, release)
    }

    fn read_keep_alive_reply<S: Read + Write + Send + 'static>(
        connect: impl FnOnce() -> std::io::Result<S> + Send + 'static,
    ) -> oneshot::Receiver<std::io::Result<String>> {
        let (reply, received) = oneshot::channel();
        std::thread::spawn(move || {
            let result = (|| {
                let mut stream = connect()?;
                stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
                let mut response = String::new();
                stream.read_to_string(&mut response)?;
                Ok(response)
            })();
            let _ = reply.send(result);
        });
        received
    }

    async fn check_reply(
        mut server: task::JoinHandle<HostResult<()>>,
        stop: watch::Sender<bool>,
        mut seen: watch::Receiver<bool>,
        release: watch::Sender<bool>,
        response: oneshot::Receiver<std::io::Result<String>>,
    ) {
        timeout(DEADLINE, async {
            let _ = wait_for_shutdown(&mut seen).await;
        })
        .await
        .unwrap();
        assert!(*seen.borrow());
        stop.send(true).unwrap();
        assert!(
            timeout(Duration::from_millis(50), &mut server)
                .await
                .is_err(),
            "listener returned while its admitted handler was waiting"
        );
        release.send(true).unwrap();
        let response = timeout(DEADLINE, response).await.unwrap().unwrap().unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("admitted reply"), "{response}");
        timeout(DEADLINE, server).await.unwrap().unwrap().unwrap();
    }

    #[fcp_async_core::runtime::test]
    async fn tcp_shutdown_flushes_the_response_and_closes_keep_alive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (app, seen, release) = held_response();
        let (stop, stopping) = watch::channel(false);
        let server = task::spawn(super::super::serve_tcp(listener, app, stopping));
        let response = read_keep_alive_reply(move || {
            let stream = std::net::TcpStream::connect_timeout(&addr, DEADLINE)?;
            stream.set_read_timeout(Some(DEADLINE))?;
            Ok(stream)
        });
        check_reply(server, stop, seen, release, response).await;
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test]
    async fn unix_connection_shutdown_flushes_the_response_and_closes_keep_alive() {
        let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let stream = fcp_async_core::net::UnixStream::from_std(socket).unwrap();
        let (app, seen, release) = held_response();
        let (stop, mut stopping) = watch::channel(false);
        let server = task::spawn(async move {
            let mut connections = Connections::new(stopping.clone());
            connections.spawn(HyperIo::new(stream), app);
            let _ = wait_for_shutdown(&mut stopping).await;
            connections.drain("unix", DEADLINE).await
        });
        let response = read_keep_alive_reply(move || {
            peer.set_read_timeout(Some(DEADLINE))?;
            Ok(peer)
        });
        check_reply(server, stop, seen, release, response).await;
    }

    async fn h2_reply(
        addr: std::net::SocketAddr,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let stream = TcpStream::connect(addr).await?;
        let executor = HyperExecutor::with_spawn_fn(|future| task::spawn_detached(future));
        let (mut client, driver) =
            hyper::client::conn::http2::handshake(executor, HyperIo::new(stream)).await?;
        let _driver = task::spawn(async move {
            let _ = driver.await;
        });
        let response = client
            .send_request(hyper::Request::get("http://localhost/").body(Body::empty())?)
            .await?;
        let body = axum::body::to_bytes(Body::new(response.into_body()), 1024).await?;
        Ok(String::from_utf8(body.to_vec())?)
    }

    #[fcp_async_core::runtime::test]
    async fn idle_timeout_allows_an_admitted_http2_stream_to_finish() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (app, mut seen, release) = held_response();
        let (_stop, stopping) = watch::channel(false);
        let mut server = task::spawn(async move {
            let mut connections = Connections::new(stopping);
            connections.request_idle_timeout = Duration::from_millis(100);
            let (stream, _) = connections
                .accept(listener.accept())
                .await
                .unwrap()
                .unwrap();
            connections.spawn(HyperIo::new(stream), app);
            connections.drain("tcp", DEADLINE).await
        });
        let response = task::spawn(h2_reply(addr));
        let _ = timeout(DEADLINE, wait_for_shutdown(&mut seen))
            .await
            .unwrap();
        assert!(*seen.borrow());
        assert!(
            timeout(Duration::from_millis(250), &mut server)
                .await
                .is_err()
        );
        release.send(true).unwrap();
        assert_eq!(
            timeout(DEADLINE, response).await.unwrap().unwrap().unwrap(),
            "admitted reply"
        );
        timeout(DEADLINE, server).await.unwrap().unwrap().unwrap();
    }

    #[fcp_async_core::runtime::test]
    async fn http2_shutdown_finishes_an_admitted_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (app, mut seen, release) = held_response();
        let (stop, stopping) = watch::channel(false);
        let mut server = task::spawn(super::super::serve_tcp(listener, app, stopping));
        let response = task::spawn(h2_reply(addr));
        timeout(DEADLINE, async {
            let _ = wait_for_shutdown(&mut seen).await;
        })
        .await
        .unwrap();
        assert!(*seen.borrow());
        stop.send(true).unwrap();
        assert!(
            timeout(Duration::from_millis(50), &mut server)
                .await
                .is_err()
        );
        release.send(true).unwrap();
        assert_eq!(
            timeout(DEADLINE, response).await.unwrap().unwrap().unwrap(),
            "admitted reply"
        );
        timeout(DEADLINE, server).await.unwrap().unwrap().unwrap();
    }

    #[fcp_async_core::runtime::test]
    async fn expired_drain_cancels_a_waiting_http2_handler() {
        struct Running(watch::Sender<bool>);
        impl Drop for Running {
            fn drop(&mut self) {
                let _ = self.0.send(true);
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (entered, mut seen) = watch::channel(false);
        let (dropped, mut cancelled) = watch::channel(false);
        let app = Router::new().route(
            "/",
            get(move || {
                let entered = entered.clone();
                let dropped = dropped.clone();
                async move {
                    let _running = Running(dropped);
                    entered.send(true).unwrap();
                    pending::<&'static str>().await
                }
            }),
        );
        let (stop, mut stopping) = watch::channel(false);
        let server = task::spawn(async move {
            let mut connections = Connections::new(stopping.clone());
            let (stream, _) = connections
                .accept(listener.accept())
                .await
                .unwrap()
                .unwrap();
            connections.spawn(HyperIo::new(stream), app);
            let _ = wait_for_shutdown(&mut stopping).await;
            drop(listener);
            connections.drain("tcp", Duration::from_millis(75)).await
        });

        let response = task::spawn(h2_reply(addr));
        timeout(DEADLINE, async {
            let _ = wait_for_shutdown(&mut seen).await;
        })
        .await
        .unwrap();
        assert!(*seen.borrow());
        stop.send(true).unwrap();
        let error = timeout(DEADLINE, server)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(
            error.to_string().contains("1 unfinished connections"),
            "{error}"
        );
        timeout(DEADLINE, async {
            let _ = wait_for_shutdown(&mut cancelled).await;
        })
        .await
        .unwrap();
        assert!(
            *cancelled.borrow(),
            "HTTP/2 stream handler outlived its owner"
        );
        assert!(timeout(DEADLINE, response).await.unwrap().unwrap().is_err());
    }
}
