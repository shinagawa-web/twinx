use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

pub fn spawn_local<F: Future<Output = ()> + 'static>(fut: F) {
    if const { size_of::<F>() <= 64 } {
        tokio::task::spawn_local(fut);
    } else {
        tokio::task::spawn_local(Box::pin(fut));
    }
}

pub async fn begin<F: Future<Output = ()> + 'static>(mut fut: Pin<Box<F>>) {
    let first = std::future::poll_fn(|cx| {
        let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fut.as_mut().poll(cx).is_ready()));
        Poll::Ready(polled.unwrap_or(true))
    });
    if !tokio::task::coop::unconstrained(first).await {
        spawn_local(fut);
    }
}

thread_local! {
    static DRIVING: Cell<*const PassEnd> = const { Cell::new(std::ptr::null()) };
}

struct PassEnd { task: Waker, waiting: AtomicBool }

impl std::task::Wake for PassEnd {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let driving = DRIVING.try_with(Cell::get).unwrap_or(std::ptr::null());
        if !driving.is_null() && driving != Arc::as_ptr(self) {
            self.task.wake_by_ref();
        } else if !self.waiting.swap(true, Ordering::AcqRel) {
            let _ = std::pin::pin!(tokio::task::yield_now()).poll(&mut Context::from_waker(&self.task));
        }
    }
}

pub struct OncePerPass<F> { driver: F, waker: Option<(Arc<PassEnd>, Waker)> }

impl<F> OncePerPass<F> {
    pub fn new(driver: F) -> Self {
        OncePerPass { driver, waker: None }
    }
}

impl<F: Future<Output = ()> + Unpin> Future for OncePerPass<F> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        if this.waker.as_ref().is_none_or(|(end, _)| !end.task.will_wake(cx.waker())) {
            let end = Arc::new(PassEnd { task: cx.waker().clone(), waiting: AtomicBool::new(false) });
            this.waker = Some((end.clone(), Waker::from(end)));
        }
        let Some((end, waker)) = &this.waker else { return Poll::Pending };
        end.waiting.store(false, Ordering::Release);
        let before = DRIVING.replace(Arc::as_ptr(end));
        let polled = Pin::new(&mut this.driver).poll(&mut Context::from_waker(waker));
        DRIVING.set(before);
        polled
    }
}
