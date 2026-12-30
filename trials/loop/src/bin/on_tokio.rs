use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use loop_trial::{counted, idle_deadline, refresh, report, serve, setup};
use tokio::net::TcpListener;
use tokio::task::{LocalSet, spawn_local};

struct Ticking<F>(Pin<Box<F>>);

impl<F: Future> Future for Ticking<F> {
    type Output = F::Output;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<F::Output> {
        refresh();
        self.0.as_mut().poll(cx)
    }
}

fn main() -> std::io::Result<()> {
    let setup = setup();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let set = LocalSet::new();
    runtime.block_on(Ticking(Box::pin(set.run_until(async move {
        let reports = TcpListener::bind(("127.0.0.1", setup.port + 1)).await?;
        spawn_local(async move {
            while let Ok((stream, _)) = reports.accept().await { report(stream).await; }
        });
        let listener = TcpListener::bind(("127.0.0.1", setup.port)).await?;
        loop {
            let (stream, _) = listener.accept().await?;
            stream.set_nodelay(true)?;
            let task = serve(stream, tokio::time::sleep_until(idle_deadline().into()));
            if setup.count { spawn_local(Box::pin(counted(task))) } else { spawn_local(Box::pin(task)) };
        }
    }))))
}
