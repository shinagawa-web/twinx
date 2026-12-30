use loop_trial::{Ticking, counted, idle_deadline, lateness, report, serve, setup};
use tokio::net::TcpListener;
use tokio::task::{LocalSet, spawn_local};

fn main() -> std::io::Result<()> {
    let setup = setup();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let set = LocalSet::new();
    runtime.block_on(Ticking(Box::pin(set.run_until(async move {
        let reports = TcpListener::bind(("127.0.0.1", setup.port + 1)).await?;
        spawn_local(async move {
            while let Ok((stream, _)) = reports.accept().await { report(stream).await; }
        });
        if setup.timer { spawn_local(lateness()); }
        let listener = TcpListener::bind(("127.0.0.1", setup.port)).await?;
        loop {
            let (stream, _) = listener.accept().await?;
            stream.set_nodelay(true)?;
            let task = serve(stream, tokio::time::sleep_until(idle_deadline().into()));
            if setup.count { spawn_local(Box::pin(counted(task))) } else { spawn_local(Box::pin(task)) };
        }
    }))))
}
