// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::LxcSpawnError;
use crate::lxc_common::lxc_bindings::close_nonstandard_fds_on_exec;
use nix::errno::Errno;
use nix::sys::signal::{kill, SigSet, SigmaskHow, Signal};
use nix::unistd::{getpid, getppid, Pid};
use std::io;
use std::mem::{self, MaybeUninit};
use std::process::{Child, Command};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::OnceLock;
use std::thread::{self, ScopedJoinHandle};
use std::time::{Duration, Instant};

const SETUP_ABORTED: i32 = -1;
const SETUP_COMPLETE: i32 = -2;

pub(crate) fn lxc_child_setup_key() -> Result<libc::pthread_key_t, i32> {
    static KEY: OnceLock<Result<libc::pthread_key_t, i32>> = OnceLock::new();
    *KEY.get_or_init(|| {
        let mut key = MaybeUninit::uninit();

        // SAFETY: pthread_key_create initializes the key on success; it has no destructor.
        let error = unsafe { libc::pthread_key_create(key.as_mut_ptr(), None) };
        if error != 0 {
            return Err(error);
        }

        // SAFETY: a successful pthread_key_create initialized this process-lifetime key.
        let key = unsafe { key.assume_init() };

        // SAFETY: resolve the lookup in the parent, including for unsupervised commands.
        unsafe { libc::pthread_getspecific(key) };
        Ok(key)
    })
}

struct ChildSetupState {
    owner: AtomicI32,
    error: AtomicI32,
    parent: libc::pid_t,
}

impl ChildSetupState {
    fn abort(&self) -> io::Result<bool> {
        let mut owner = self.owner.load(Ordering::Acquire);
        while owner >= 0 {
            match self.owner.compare_exchange(
                owner,
                SETUP_ABORTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if owner > 0 {
                        match kill(Pid::from_raw(owner), Signal::SIGKILL) {
                            Ok(()) | Err(Errno::ESRCH) => {}
                            Err(error) => return Err(error.into()),
                        }
                    }
                    return Ok(true);
                }
                Err(current) => owner = current,
            }
        }
        Ok(owner == SETUP_ABORTED)
    }

    fn finish_spawn(&self) -> i32 {
        let mut owner = self.owner.load(Ordering::Acquire);
        while owner >= 0 {
            match self.owner.compare_exchange(
                owner,
                SETUP_COMPLETE,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(previous) => return previous,
                Err(current) => owner = current,
            }
        }
        owner
    }
}

struct SharedChildSetup(NonNull<ChildSetupState>);

impl SharedChildSetup {
    fn new() -> io::Result<Self> {
        // SAFETY: the anonymous shared mapping has space for one read-write setup state.
        let allocation = unsafe {
            libc::mmap(
                ptr::null_mut(),
                mem::size_of::<ChildSetupState>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if allocation == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(state) = NonNull::new(allocation.cast::<ChildSetupState>()) else {
            // SAFETY: the successful mapping still belongs to this constructor.
            unsafe { libc::munmap(allocation, mem::size_of::<ChildSetupState>()) };
            return Err(io::Error::other("LXC setup state mapped at a null address"));
        };

        // SAFETY: mmap supplies aligned, writable storage that has not been shared yet.
        unsafe {
            state.as_ptr().write(ChildSetupState {
                owner: AtomicI32::new(0),
                error: AtomicI32::new(0),
                parent: getpid().as_raw(),
            });
        }
        Ok(Self(state))
    }

    fn state(&self) -> &ChildSetupState {
        // SAFETY: this mapping owns an initialized state for the lifetime of the borrow.
        unsafe { self.0.as_ref() }
    }
}

impl Drop for SharedChildSetup {
    fn drop(&mut self) {
        // SAFETY: all parent-side borrows and the setup supervisor have finished.
        unsafe {
            libc::munmap(self.0.as_ptr().cast(), mem::size_of::<ChildSetupState>());
        }
    }
}

struct ChildSetupSlot<'a> {
    key: libc::pthread_key_t,
    previous: *mut libc::c_void,
    state: &'a ChildSetupState,
}

impl<'a> ChildSetupSlot<'a> {
    fn install(key: libc::pthread_key_t, state: &'a ChildSetupState) -> io::Result<Self> {
        // SAFETY: the key stays valid; this also resolves pthread_getspecific before fork.
        let previous = unsafe { libc::pthread_getspecific(key) };

        // SAFETY: the borrowed state outlives this thread's temporary slot value.
        let error =
            unsafe { libc::pthread_setspecific(key, ptr::from_ref(state).cast_mut().cast()) };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error));
        }
        Ok(Self {
            key,
            previous,
            state,
        })
    }
}

impl Drop for ChildSetupSlot<'_> {
    fn drop(&mut self) {
        // SAFETY: the key remains valid and restoring this allocated slot needs no allocation.
        unsafe { libc::pthread_setspecific(self.key, self.previous) };
    }
}

struct AbortIncompleteSetup<'a>(&'a ChildSetupState);

impl Drop for AbortIncompleteSetup<'_> {
    fn drop(&mut self) {
        let _ = self.0.abort();
    }
}

struct ChildSetupWatch<'scope> {
    state: &'scope ChildSetupState,
    done: &'scope AtomicBool,
    worker: Option<ScopedJoinHandle<'scope, Result<(), LxcSpawnError>>>,
    child: Option<Child>,
}

impl ChildSetupWatch<'_> {
    fn join(&mut self) -> Result<(), LxcSpawnError> {
        self.worker
            .take()
            .expect("the setup supervisor is owned until it is joined")
            .join()
            .unwrap_or_else(|_| {
                Err(LxcSpawnError::Protection(io::Error::other(
                    "LXC child setup supervisor panicked",
                )))
            })
    }
}

impl Drop for ChildSetupWatch<'_> {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = self.state.abort();
            let _ = worker.join();
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub(super) fn spawn_lxc_tool(
    command: &mut Command,
    deadline: Instant,
    cancelled: Option<fn() -> bool>,
) -> Result<Child, LxcSpawnError> {
    let key = lxc_child_setup_key()
        .map_err(|error| LxcSpawnError::Protection(io::Error::from_raw_os_error(error)))?;
    let shared = SharedChildSetup::new().map_err(LxcSpawnError::Protection)?;
    let slot = ChildSetupSlot::install(key, shared.state()).map_err(LxcSpawnError::Protection)?;
    let state = slot.state;
    let done = AtomicBool::new(false);

    thread::scope(|scope| {
        let worker = thread::Builder::new()
            .name("lxc-child-setup".into())
            .spawn_scoped(scope, || {
                monitor_child_setup(state, &done, deadline, cancelled)
            })
            .map_err(LxcSpawnError::Protection)?;
        let mut watch = ChildSetupWatch {
            state,
            done: &done,
            worker: Some(worker),
            child: None,
        };
        let spawn_error = match command.spawn() {
            Ok(child) => {
                watch.child = Some(child);
                None
            }
            Err(error) => Some(error),
        };
        let previous = state.finish_spawn();
        done.store(true, Ordering::Release);
        watch.join()?;

        if previous > 0 {
            return Err(LxcSpawnError::Protection(io::Error::other(
                "LXC tool exited before file descriptor protection completed",
            )));
        }
        if previous == SETUP_ABORTED {
            return Err(LxcSpawnError::Protection(io::Error::other(
                "LXC tool setup was interrupted",
            )));
        }
        if previous == SETUP_COMPLETE {
            let error = state.error.load(Ordering::Relaxed);
            if error != 0 {
                return Err(LxcSpawnError::Protection(io::Error::from_raw_os_error(
                    error,
                )));
            }
        }
        if let Some(error) = spawn_error {
            return Err(LxcSpawnError::Spawn(error));
        }
        Ok(watch
            .child
            .take()
            .expect("a successful spawn returned a child"))
    })
}

fn monitor_child_setup(
    state: &ChildSetupState,
    done: &AtomicBool,
    deadline: Instant,
    cancelled: Option<fn() -> bool>,
) -> Result<(), LxcSpawnError> {
    let _abort = AbortIncompleteSetup(state);
    loop {
        if done.load(Ordering::Acquire) || state.owner.load(Ordering::Acquire) == SETUP_COMPLETE {
            return Ok(());
        }
        let limit = if cancelled.is_some_and(|cancelled| cancelled()) {
            Some(LxcSpawnError::Cancelled)
        } else if Instant::now() >= deadline {
            Some(LxcSpawnError::TimedOut)
        } else {
            None
        };
        if let Some(error) = limit {
            return if state.abort().map_err(LxcSpawnError::Protection)? {
                Err(error)
            } else {
                Ok(())
            };
        }
        thread::sleep(
            Duration::from_millis(1).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

pub(crate) fn protect_lxc_child(
    key: libc::pthread_key_t,
    realtime_min: i32,
    realtime_max: i32,
) -> io::Result<()> {
    // SAFETY: GNU/musl read the parent-allocated slot without allocating; its binding is primed.
    // https://github.com/bminor/glibc/blob/glibc-2.39/nptl/pthread_getspecific.c
    // https://github.com/kraj/musl/blob/v1.2.5/src/thread/pthread_getspecific.c
    let state = unsafe { libc::pthread_getspecific(key).cast::<ChildSetupState>() };
    if state.is_null() {
        return protect_descriptors_without_caught_handlers(realtime_min, realtime_max);
    }

    // SAFETY: the spawning thread keeps the shared mapping alive through spawn and supervision.
    let state = unsafe { &*state };
    if getppid().as_raw() != state.parent {
        state.error.store(libc::ENOTSUP, Ordering::Relaxed);
        return match state.owner.compare_exchange(
            0,
            SETUP_COMPLETE,
            Ordering::Release,
            Ordering::Acquire,
        ) {
            Ok(_) => Err(io::Error::from_raw_os_error(libc::ENOTSUP)),
            Err(_) => Err(io::Error::from_raw_os_error(libc::ECANCELED)),
        };
    }
    let pid = getpid().as_raw();
    if state
        .owner
        .compare_exchange(0, pid, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(io::Error::from_raw_os_error(libc::ECANCELED));
    }

    let protected = protect_descriptors_without_caught_handlers(realtime_min, realtime_max);
    let error = match &protected {
        Ok(()) => 0,
        Err(error) => error.raw_os_error().unwrap_or(libc::EIO),
    };
    state.error.store(error, Ordering::Relaxed);
    if state
        .owner
        .compare_exchange(pid, SETUP_COMPLETE, Ordering::Release, Ordering::Acquire)
        .is_err()
    {
        loop {
            // SAFETY: pause waits without returning a hook error while the owner terminates us.
            unsafe { libc::pause() };
        }
    }
    protected
}

fn protect_descriptors_without_caught_handlers(
    realtime_min: i32,
    realtime_max: i32,
) -> io::Result<()> {
    let previous = SigSet::all().thread_swap_mask(SigmaskHow::SIG_SETMASK)?;
    let protected = reset_caught_handlers(realtime_min, realtime_max)
        .and_then(|()| close_nonstandard_fds_on_exec());
    let restored = previous.thread_set_mask().map_err(io::Error::from);
    protected.and(restored)
}

fn reset_caught_handlers(realtime_min: i32, realtime_max: i32) -> io::Result<()> {
    // SAFETY: zero initializes the signal action's integer, pointer, and mask fields.
    let mut default: libc::sigaction = unsafe { mem::zeroed() };
    default.sa_sigaction = libc::SIG_DFL;

    // SAFETY: sa_mask is valid writable storage for an empty signal set.
    Errno::result(unsafe { libc::sigemptyset(&mut default.sa_mask) })?;
    let named = Signal::iterator()
        .filter(|signal| !matches!(signal, Signal::SIGKILL | Signal::SIGSTOP))
        .map(|signal| signal as i32);
    for signal in named.chain(realtime_min..=realtime_max) {
        let mut current = MaybeUninit::<libc::sigaction>::uninit();

        // SAFETY: a query initializes the action for this valid, catchable signal.
        Errno::result(unsafe { libc::sigaction(signal, ptr::null(), current.as_mut_ptr()) })?;

        // SAFETY: the successful query initialized the current action.
        let handler = unsafe { current.assume_init() }.sa_sigaction;
        if handler != libc::SIG_DFL && handler != libc::SIG_IGN {
            // SAFETY: the signal is blocked and the replacement installs no handler function.
            Errno::result(unsafe { libc::sigaction(signal, &default, ptr::null_mut()) })?;
        }
    }
    Ok(())
}
