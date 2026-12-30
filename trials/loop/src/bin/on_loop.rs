use std::net::TcpListener;

use loop_trial::event_loop::{Source, Timer, block_on, spawn};
use loop_trial::{counted, idle_deadline, report, serve, setup};

fn listen(port: u16) -> std::io::Result<Source<TcpListener>> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    listener.set_nonblocking(true)?;
    Source::new(listener)
}

fn main() -> std::io::Result<()> {
    let setup = setup();
    block_on(async move {
        let reports = listen(setup.port + 1)?;
        spawn(async move {
            while let Ok(stream) = reports.accept().await {
                if let Ok(stream) = Source::new(stream) { report(stream).await; }
            }
        });
        let listener = listen(setup.port)?;
        loop {
            let stream = listener.accept().await?;
            stream.set_nonblocking(true)?;
            stream.set_nodelay(true)?;
            let task = serve(Source::new(stream)?, Timer::new(idle_deadline()));
            if setup.count { spawn(counted(task)) } else { spawn(task) }
        }
    })?
}
