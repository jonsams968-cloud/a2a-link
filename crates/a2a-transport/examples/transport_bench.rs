//! Re-runnable release benchmark for Wave 2A:
//!   baseline: short-lived WS connection per request (HPKE-style single packet)
//!   optimized: pooled long-lived WS connection + session AEAD + concurrency
//!
//! Usage: cargo run --release -p a2a-transport --example transport_bench -- [baseline_n] [pooled_n] [concurrency]

use a2a_transport::{
    send_envelope_with_config, ClientConfig, ConnectionPool, SessionInitiator, SessionResponder,
};
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[index]
}

fn summarize(label: &str, mut samples: Vec<f64>, elapsed: Duration) {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = percentile(&samples, 0.50);
    let p95 = percentile(&samples, 0.95);
    let mean = samples.iter().sum::<f64>() / samples.len().max(1) as f64;
    let throughput = samples.len() as f64 / elapsed.as_secs_f64();
    println!(
        "{label}: n={} p50={p50:.0}us p95={p95:.0}us mean={mean:.0}us throughput={throughput:.0} req/s",
        samples.len()
    );
}

async fn spawn_echo_server() -> std::io::Result<(String, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(message)) = socket.next().await {
                    match message {
                        Message::Binary(bytes) => {
                            if socket.send(Message::Binary(bytes)).await.is_err() {
                                break;
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
        }
    });
    Ok((format!("ws://{addr}"), handle))
}

fn session_pair() -> (a2a_transport::SessionCipher, a2a_transport::SessionCipher) {
    let (in_sig, in_ver) = a2a_crypto::ed25519_generate_keypair();
    let (re_sig, re_ver) = a2a_crypto::ed25519_generate_keypair();
    let responder = SessionResponder::new("bench-responder");
    let initiator = SessionInitiator::new("bench-initiator");
    let initiator_hello = initiator.hello(&in_sig).unwrap();
    let (responder_hello, responder_cipher) = responder
        .accept(&re_sig, &initiator_hello, &in_ver, "bench-initiator")
        .unwrap();
    let initiator_cipher = initiator
        .establish(&responder_hello, &re_ver, "bench-responder")
        .unwrap();
    (initiator_cipher, responder_cipher)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let baseline_n: usize = args.first().and_then(|v| v.parse().ok()).unwrap_or(200);
    let pooled_n: usize = args.get(1).and_then(|v| v.parse().ok()).unwrap_or(2000);
    let concurrency: usize = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(16);
    let config = ClientConfig {
        allow_insecure_loopback: true,
    };
    let (url, server) = spawn_echo_server().await.expect("bind echo server");
    let payload =
        br#"{"resource":"a2a://bench.local","operation":"resource.read","parameters":{"n":1}}"#;
    let aad = b"a2a-session-bench-aad";

    // Baseline: one new WebSocket + one packet per request, sequential.
    let started = Instant::now();
    let mut baseline_samples = Vec::with_capacity(baseline_n);
    for _ in 0..baseline_n {
        let request_started = Instant::now();
        let response = send_envelope_with_config(&url, payload.to_vec(), config)
            .await
            .expect("baseline send");
        assert_eq!(response, payload);
        baseline_samples.push(request_started.elapsed().as_secs_f64() * 1_000_000.0);
    }
    summarize(
        "baseline(short-conn single-packet)",
        baseline_samples,
        started.elapsed(),
    );

    // Optimized: pooled long-lived connection + per-message session AEAD + concurrency.
    let pool = Arc::new(ConnectionPool::new(&url, config, concurrency).unwrap());
    let per_task = pooled_n.div_ceil(concurrency);
    let started = Instant::now();
    let mut tasks = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let pool = Arc::clone(&pool);
        tasks.push(tokio::spawn(async move {
            let (mut client, mut server_cipher) = session_pair();
            let mut samples = Vec::with_capacity(per_task);
            for _ in 0..per_task {
                let request_started = Instant::now();
                let frame = client.seal(aad, payload).expect("seal");
                let response = pool.send(frame).await.expect("pooled send");
                let opened = server_cipher.open(aad, &response).expect("open");
                assert_eq!(opened, payload);
                samples.push(request_started.elapsed().as_secs_f64() * 1_000_000.0);
            }
            samples
        }));
    }
    let mut pooled_samples = Vec::with_capacity(pooled_n);
    for task in tasks {
        pooled_samples.extend(task.await.unwrap());
    }
    summarize(
        &format!("optimized(pooled+session-AEAD+{concurrency}concurrency)"),
        pooled_samples,
        started.elapsed(),
    );
    server.abort();
}
