// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Collects the run's tagged Seatbelt reports from the macOS unified log.
//!
//! Before the workload starts, a `log stream` confirms that a tagged marker
//! deny reaches the log, then keeps reading the run's reports. After the
//! workload exits, a second marker is logged and `log show` reads the run's
//! reports from the log store; that result is complete only when both markers
//! are found. If `log show` fails or macOS stopped saving kernel log messages
//! (see [`kernel_log_quarantine`]), the report comes from the stream, which can
//! silently drop reports under heavy load, plus any reports already read from
//! the log store.

use std::ffi::CString;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use crate::learning_mode_core::capture_diagnostics::CaptureAnalysis;
use crate::seatbelt_common::capture_analysis::{
    parse_stream_line, CaptureAnalyzer, CaptureMarker, StreamLine,
};
use crate::seatbelt_common::seatbelt_runner::apply_profile_before_exec;

const LOG_TOOL: &str = "/usr/bin/log";
// `log stream` only notices a closed stdout when it next writes, so it would
// outlive a killed MXC. The shell kills it once MXC's end of stdin closes.
// Both run in their own process group so `stop` can kill them together. The
// shell signals its own group, not a saved PID that macOS may have reused.
const WATCHDOG_SHELL: &str = "/bin/sh";
const WATCHDOG_SCRIPT: &str = r#""$@" & exec >/dev/null 2>&1; read _; kill -KILL 0"#;
// `log show` can stall, so it needs the same watchdog. The shell becomes
// `log show`, so MXC gets its exit status, and a subshell reads MXC's stdin.
const SHOW_WATCHDOG_SCRIPT: &str = r#"exec 3<&0 </dev/null
{ read _ <&3; kill -KILL 0; } >/dev/null 2>&1 &
exec "$@" 3<&-"#;
const MARKER_PROBE: &str = "/bin/ls";
// Must exist: Seatbelt does not report lookups of missing paths.
const MARKER_TARGET: &str = "/private/var/empty";
// How long the ready marker may take to reach `log stream`.
const STREAM_MARKER_TIMEOUT: Duration = Duration::from_secs(10);
const MARKER_TIMEOUT: Duration = Duration::from_secs(5);
const SHOW_TIMEOUT: Duration = Duration::from_secs(20);
// On CI hosts the closing marker has taken up to 51 seconds to reach the log
// store.
pub(crate) const MAX_COLLECTION_WAIT: Duration = Duration::from_secs(60);
// When a terminal user is told that collection is taking longer than usual.
const SLOW_NOTE_AFTER: Duration = Duration::from_secs(5);
// How long to let the last progress notes print before going on.
const NOTES_TIMEOUT: Duration = Duration::from_secs(1);
// Widens the `log show` window so it still covers the ready marker.
const WINDOW_MARGIN_SECS: u64 = 2;
const RETRY: Duration = Duration::from_millis(250);
const MAX_RETRY: Duration = Duration::from_secs(4);
const POLL: Duration = Duration::from_millis(5);
const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_STDERR_BYTES: u64 = 4 * 1024;
pub(crate) const MAX_TRACE_BYTES: u64 = 1024 * 1024 * 1024;

/// The run's reports as read from the log.
#[derive(Default)]
pub(crate) struct CollectedEvents {
    analyzer: CaptureAnalyzer,
    /// An oversized line was skipped.
    lines_skipped: bool,
    ready: bool,
    done: bool,
    /// `log show` was killed at its deadline and may have missed reports.
    timed_out: bool,
    /// The last `log show` lacked denials that an earlier one listed, so it
    /// may have missed others too.
    missed_by_last_read: bool,
    /// When macOS stopped saving kernel log messages (Unix seconds). The
    /// reports then come from `log stream` and may be incomplete.
    pub(crate) kernel_log_quarantined: Option<u64>,
    /// Why `log show` failed. The reports then come from `log stream` and may
    /// be incomplete.
    pub(crate) log_show_error: Option<String>,
    /// How many different denials `log stream` received that the log store
    /// lacked. They are added to the results, which may still be incomplete.
    pub(crate) missed_by_log_store: usize,
    /// Why the trace file stopped being written, if it did.
    pub(crate) trace_error: Option<String>,
    /// The trace reached `MAX_TRACE_BYTES` and later lines were not written.
    pub(crate) trace_truncated: bool,
}

impl CollectedEvents {
    /// False when a marker was missing or `log show` timed out, so some
    /// reports may be too.
    fn drained(&self) -> bool {
        self.ready && self.done && !self.timed_out
    }

    /// False when some of the run's reports may be missing from the log store
    /// reads.
    pub(crate) fn complete(&self) -> bool {
        self.drained() && !self.missed_by_last_read
    }

    /// Adds the reports in `other` that these lack and returns how many
    /// denials were added.
    fn add_reports(&mut self, other: &CollectedEvents) -> usize {
        self.lines_skipped |= other.lines_skipped;
        self.analyzer.add_missing(&other.analyzer)
    }

    pub(crate) fn into_analysis(self) -> CaptureAnalysis {
        let missing = self.lines_skipped
            || !self.complete()
            || self.kernel_log_quarantined.is_some()
            || self.log_show_error.is_some()
            || self.missed_by_log_store > 0;
        self.analyzer.finish(missing)
    }
}

/// One run's capture, from the readiness check until its reports are read.
pub(crate) struct DenialCollector {
    tag: String,
    started: Instant,
    /// Unlike `started`, keeps counting while the Mac sleeps.
    started_at: SystemTime,
    trace: Option<File>,
    /// Print progress notes to stderr while `finish` waits.
    progress_notes: bool,
    /// Reads the run's reports live, to fill in any the log store lacks.
    /// Stopped once the closing marker reaches it.
    stream: Option<LogProcess>,
    /// What `stream` read, once stopped.
    streamed: Option<CollectedEvents>,
    /// What `stream` printed to stderr, if it exited before its closing
    /// marker.
    stream_exited: Option<String>,
    /// Markers seen by `stream`.
    markers: Receiver<CaptureMarker>,
    /// The stream's raw output, kept only for `trace` in case the report
    /// comes from the stream.
    stream_output: Option<File>,
    /// Kernel log saving had already stopped when the run started.
    quarantined_at_start: Option<u64>,
}

/// Whether `/usr/bin/log` is an executable file. Account or MDM policy can
/// still block it; each run's readiness check catches that.
pub(crate) fn log_tool_available() -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(LOG_TOOL)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

impl DenialCollector {
    /// Returns once this run's tagged Seatbelt reports are confirmed to reach
    /// `log stream`, which keeps reading them until `finish`. The raw lines of
    /// the source used for the report are copied to `trace`.
    pub(crate) fn start(
        tag: &str,
        trace: Option<File>,
        progress_notes: bool,
    ) -> Result<Self, String> {
        let started = Instant::now();
        let started_at = SystemTime::now();
        let quarantined_at_start = kernel_log_quarantine();
        let stream_output = trace
            .is_some()
            .then(tempfile::tempfile)
            .transpose()
            .map_err(|e| format!("captureDenials could not create a temporary file: {e}"))?;
        let stream_copy = stream_output
            .as_ref()
            .map(File::try_clone)
            .transpose()
            .map_err(|e| format!("could not open temporary file: {e}"))?;
        let (sender, markers) = mpsc::channel();
        let mut stream = LogProcess::stream(tag, stream_copy, sender)?;
        if let Err(error) = confirm_logging(tag, &markers) {
            return Err(with_log_stderr(error, &stream.stop().1));
        }
        Ok(Self {
            tag: tag.to_string(),
            started,
            started_at,
            trace,
            progress_notes,
            stream: Some(stream),
            streamed: None,
            stream_exited: None,
            markers,
            stream_output,
            quarantined_at_start,
        })
    }

    /// Logs the closing marker and reads the run's reports with `log show`,
    /// retrying while a marker is missing from the log store, then adds any
    /// reports only the stream received before its closing marker. Once
    /// `log show` fails or macOS is found to have stopped saving kernel log
    /// messages, waits for the stream instead of retrying.
    pub(crate) fn finish(mut self) -> Result<CollectedEvents, String> {
        let mut notes = WaitNotes::new(self.progress_notes, timeout(MAX_COLLECTION_WAIT));
        let result = self
            .collect(&mut notes)
            .map_err(|error| self.trace_stream(error));
        if notes.slow {
            match &result {
                Ok(collected)
                    if collected.kernel_log_quarantined.is_some()
                        || collected.log_show_error.is_some()
                        || collected.missed_by_log_store > 0 =>
                {
                    notes.say("MXC: read some or all denials from the live log instead.")
                }
                Ok(collected) if collected.complete() => notes.say("MXC: all denials collected."),
                Ok(_) => notes
                    .say("MXC: stopped waiting; the denials report may be missing some denials."),
                Err(_) => {}
            }
        }
        notes.finish();
        result
    }

    /// Copies the stream's output to the trace after collection failed with
    /// `error`, so the trace is not left empty.
    fn trace_stream(&mut self, error: String) -> String {
        match self.read_stream().trace_error {
            Some(trace_error) => {
                format!("{error}; could not copy the live log to the trace: {trace_error}")
            }
            None => error,
        }
    }

    fn collect(&mut self, notes: &mut WaitNotes) -> Result<CollectedEvents, String> {
        self.emit_done(notes)?;
        if let Some(since) = self.quarantined_at_start {
            let mut streamed = self.collect_from_stream(notes)?;
            streamed.kernel_log_quarantined = Some(since);
            return Ok(streamed);
        }
        let mut retry = RETRY;
        let mut earlier = CollectedEvents::default();
        let stored = loop {
            let trace = self.trace.as_ref().map(reset_trace).transpose();
            let trace = trace.map_err(|e| format!("could not reset trace file: {e}"))?;
            let window = self.elapsed().as_secs() + WINDOW_MARGIN_SECS;
            let mut log = LogProcess::show(&self.tag, window, trace)?;
            let show_deadline = (Instant::now() + timeout(SHOW_TIMEOUT)).min(notes.deadline);
            let status = wait_until(&mut log.child, show_deadline, || {
                notes.check();
                self.stop_stream_at_marker();
            });
            let (mut collected, stderr) = log.stop();
            // A read that stalled may have found less than an earlier one.
            collected.missed_by_last_read = collected.add_reports(&earlier) > 0;
            let failure = match status {
                Ok(Some(status)) if status.success() => None,
                Ok(Some(status)) => Some(with_log_stderr(
                    format!("'{LOG_TOOL} show' failed with {status}"),
                    &stderr,
                )),
                Ok(None) => {
                    collected.timed_out = true;
                    None
                }
                Err(error) => Some(format!("could not wait for '{LOG_TOOL} show': {error}")),
            };
            if failure.is_none() && collected.drained() {
                break collected;
            }
            // Missing reports will not be saved later.
            if let Some(since) = kernel_log_quarantine() {
                let mut streamed = self.collect_from_stream(notes)?;
                streamed.kernel_log_quarantined = Some(since);
                streamed.add_reports(&collected);
                return Ok(streamed);
            }
            if let Some(failure) = failure {
                let mut streamed = self
                    .collect_from_stream(notes)
                    .map_err(|error| format!("{failure}; {error}"))?;
                streamed.log_show_error = Some(failure);
                streamed.add_reports(&collected);
                return Ok(streamed);
            }
            let remaining = notes.deadline.saturating_duration_since(Instant::now());
            // After a timeout, a retry would likely be just as slow.
            if collected.timed_out || remaining <= RETRY {
                break collected;
            }
            earlier = collected;
            std::thread::sleep(retry.min(remaining - RETRY));
            retry = (retry * 2).min(MAX_RETRY);
            notes.check();
            self.stop_stream_at_marker();
            // In case macOS dropped the earlier closing marker.
            self.emit_done(notes)?;
        };
        Ok(self.add_streamed_reports(stored))
    }

    fn emit_done(&self, notes: &WaitNotes) -> Result<(), String> {
        let deadline = (Instant::now() + timeout(MARKER_TIMEOUT)).min(notes.deadline);
        emit_marker(&self.tag, CaptureMarker::Done, deadline)
    }

    /// Time since `start`, including any time the Mac slept.
    fn elapsed(&self) -> Duration {
        let wall = self.started_at.elapsed().unwrap_or_default();
        wall.max(self.started.elapsed())
    }

    /// Stops at once and returns what the stream has read, without reading
    /// the log store. For runs whose report will not be written.
    pub(crate) fn stop_now(mut self) -> CollectedEvents {
        self.read_stream()
    }

    /// Waits for the closing marker to reach the stream, logging it again in
    /// case macOS dropped it, and returns what the stream read.
    fn collect_from_stream(&mut self, notes: &mut WaitNotes) -> Result<CollectedEvents, String> {
        let mut retry = RETRY;
        loop {
            self.wait_for_marker(notes.deadline.min(Instant::now() + retry), notes);
            if self.stream.is_none() || Instant::now() >= notes.deadline {
                break;
            }
            retry = (retry * 2).min(MAX_RETRY);
            self.emit_done(notes)?;
        }
        let collected = self.read_stream();
        if let Some(stderr) = &self.stream_exited {
            return Err(with_log_stderr(
                format!("'{LOG_TOOL} stream' exited unexpectedly"),
                stderr,
            ));
        }
        Ok(collected)
    }

    /// Stops the stream and returns what it read, copying it to the trace.
    fn read_stream(&mut self) -> CollectedEvents {
        let mut collected = self.take_streamed();
        if let (Some(trace), Some(output), None) =
            (&self.trace, &self.stream_output, &collected.trace_error)
        {
            if let Err(error) = copy_trace(output, trace) {
                collected.trace_error = Some(error.to_string());
            }
        }
        collected
    }

    /// Adds to `stored` the denials the stream received but the log store
    /// lacks. The trace keeps only the log store's lines.
    fn add_streamed_reports(&mut self, mut stored: CollectedEvents) -> CollectedEvents {
        // The log store's closing marker ends the wait, so the stream gets no
        // extra time.
        let streamed = self.take_streamed();
        stored.missed_by_log_store = stored.add_reports(&streamed);
        stored
    }
}

impl DenialCollector {
    /// Stops the stream if the closing marker has reached it.
    fn stop_stream_at_marker(&mut self) {
        while self.stream.is_some() {
            match self.markers.try_recv() {
                Ok(CaptureMarker::Done) => self.stop_stream(false),
                Err(TryRecvError::Disconnected) => self.stop_stream(true),
                Ok(CaptureMarker::Ready) => {}
                Err(TryRecvError::Empty) => break,
            }
        }
    }

    /// Waits until `deadline` for the closing marker to reach the stream,
    /// which stops it.
    fn wait_for_marker(&mut self, deadline: Instant, notes: &mut WaitNotes) {
        while self.stream.is_some() && Instant::now() < deadline {
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .min(RETRY);
            match self.markers.recv_timeout(wait) {
                Ok(CaptureMarker::Done) => self.stop_stream(false),
                Err(RecvTimeoutError::Disconnected) => self.stop_stream(true),
                _ => notes.check(),
            }
        }
    }

    /// Stops the stream if it is still running and returns what it read.
    fn take_streamed(&mut self) -> CollectedEvents {
        self.stop_stream_at_marker();
        self.stop_stream(false);
        self.streamed.take().unwrap_or_default()
    }

    /// `exited` means the stream ended its output by itself.
    fn stop_stream(&mut self, exited: bool) {
        if let Some(mut stream) = self.stream.take() {
            let (streamed, stderr) = stream.stop();
            if exited && !streamed.done {
                self.stream_exited = Some(stderr);
            }
            self.streamed = Some(streamed);
        }
    }
}

/// Tells a terminal user what `finish` is waiting for. A thread prints the
/// notes, so a stderr that nobody reads cannot hold up the report.
struct WaitNotes {
    /// `None` when notes are off.
    printer: Option<Sender<String>>,
    /// Disconnects once every note is printed.
    printed: Receiver<()>,
    started: Instant,
    deadline: Instant,
    /// The slow note was printed.
    slow: bool,
}

impl WaitNotes {
    fn new(enabled: bool, limit: Duration) -> Self {
        let started = Instant::now();
        let (printer, to_print) = mpsc::channel::<String>();
        let (printing, printed) = mpsc::channel();
        if enabled {
            std::thread::spawn(move || {
                let _printing = printing;
                for note in to_print {
                    // Stderr may be closed, which must not end the run.
                    let _ = writeln!(std::io::stderr(), "{note}");
                }
            });
        }
        let notes = Self {
            printer: enabled.then_some(printer),
            printed,
            started,
            deadline: started + limit,
            slow: false,
        };
        notes.say("MXC: collecting sandbox denials from the macOS log...");
        notes
    }

    fn check(&mut self) {
        if self.printer.is_some() && !self.slow && self.started.elapsed() >= slow_note_after() {
            self.slow = true;
            let left = self.deadline.saturating_duration_since(Instant::now());
            self.say(&format!(
                "MXC: macOS is taking a while to log the denials; waiting up to {} more seconds...",
                left.as_secs_f64().round()
            ));
        }
    }

    fn say(&self, note: &str) {
        let Some(printer) = &self.printer else {
            return;
        };
        #[cfg(test)]
        if let Some(notes) = test_tools::get().notes {
            notes.lock().unwrap().push(note.to_string());
            return;
        }
        let _ = printer.send(note.to_string());
    }

    /// Lets the notes print before any later output, but not for long.
    fn finish(mut self) {
        self.printer = None;
        let _ = self.printed.recv_timeout(NOTES_TIMEOUT);
    }
}

/// The Unix time at which logd stopped saving the kernel's log messages,
/// which include every Seatbelt report. logd does this ("quarantine") after a
/// burst of logging fills its store too quickly, and keeps doing it until logd
/// restarts. `log stream` still receives the messages, but `log show` never
/// will. `None` when this cannot be determined.
fn kernel_log_quarantine() -> Option<u64> {
    #[cfg(test)]
    if let Some(path) = test_tools::get().logd_statistics {
        let statistics = std::fs::read_to_string(path).unwrap_or_default();
        return kernel_quarantine_since(&statistics, 0);
    }
    // The format of these files is undocumented.
    const STATISTICS: [&str; 2] = [
        "/private/var/db/diagnostics/logdata.statistics.1.jsonl",
        "/private/var/db/diagnostics/logdata.statistics.0.jsonl",
    ];
    let logd_started = process_start_time(find_logd_pid()?)?;
    let since_logd_started = std::time::UNIX_EPOCH + Duration::from_secs(logd_started);
    let mut statistics = Vec::new();
    for path in STATISTICS {
        let current = std::fs::metadata(path)
            .and_then(|meta| meta.modified())
            .is_ok_and(|modified| modified >= since_logd_started);
        if let (true, Ok(mut file)) = (current, File::open(path)) {
            let _ = file.read_to_end(&mut statistics);
        }
    }
    kernel_quarantine_since(&String::from_utf8_lossy(&statistics), logd_started)
}

/// The newest `/kernel` quarantine record made since `logd_started`. Records
/// look like `{"record":"logd quarantine","client":"\/kernel","unixTime":1796857704}`.
fn kernel_quarantine_since(statistics: &str, logd_started: u64) -> Option<u64> {
    statistics
        .lines()
        .filter(|line| line.contains(r#""logd quarantine""#))
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|record| record["record"] == "logd quarantine" && record["client"] == "/kernel")
        .filter_map(|record| record["unixTime"].as_u64())
        .filter(|&time| time >= logd_started)
        .max()
}

fn find_logd_pid() -> Option<libc::pid_t> {
    const LOGD: &[u8] = b"/usr/libexec/logd";
    let mut pids = vec![0 as libc::pid_t; 16 * 1024];
    let size = libc::c_int::try_from(std::mem::size_of_val(pids.as_slice())).ok()?;
    // SAFETY: `proc_listallpids` writes at most `size` bytes into `pids`.
    let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), size) };
    let count = usize::try_from(count).ok()?.min(pids.len());
    pids[..count].iter().copied().find(|&pid| {
        let mut path = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: `proc_pidpath` writes at most `path.len()` bytes into `path`.
        let len = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
        usize::try_from(len).is_ok_and(|len| path.get(..len) == Some(LOGD))
    })
}

/// When `pid` started, in Unix seconds.
fn process_start_time(pid: libc::pid_t) -> Option<u64> {
    // `proc_pidinfo` refuses other users' processes, but `sysctl` does not.
    // The start time's seconds are the first field of the returned
    // `kinfo_proc`, as `ps -o lstart` reads them.
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
    let mut info = [0u8; 1024];
    let mut len = info.len();
    // SAFETY: `sysctl` writes at most `len` bytes into `info` and updates `len`.
    let result = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            info.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    let seconds = info.get(..8).filter(|_| result == 0 && len >= 8)?;
    u64::try_from(i64::from_ne_bytes(seconds.try_into().ok()?)).ok()
}

/// How long ago `time` (Unix seconds) was, in words.
pub(crate) fn time_since(time: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |now| now.as_secs());
    match now.saturating_sub(time) / 60 {
        0..=1 => "a minute".to_string(),
        minutes @ 2..=119 => format!("{minutes} minutes"),
        minutes @ 120..=2879 => format!("{} hours", minutes / 60),
        minutes => format!("{} days", minutes / 1440),
    }
}

/// Repeats the ready marker until `log stream` reports it.
fn confirm_logging(tag: &str, markers: &Receiver<CaptureMarker>) -> Result<(), String> {
    let ready_timeout = timeout(STREAM_MARKER_TIMEOUT);
    let deadline = Instant::now() + ready_timeout;
    loop {
        emit_marker(tag, CaptureMarker::Ready, deadline)?;
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .min(RETRY);
        match markers.recv_timeout(wait) {
            Ok(CaptureMarker::Ready) => return Ok(()),
            Err(RecvTimeoutError::Disconnected) => {
                return Err(format!("'{LOG_TOOL} stream' exited unexpectedly"));
            }
            _ if Instant::now() < deadline => {}
            _ => {
                return Err(format!(
                    "captureDenials could not confirm within {}s that '{LOG_TOOL} stream' \
                     receives Seatbelt reports",
                    ready_timeout.as_secs()
                ));
            }
        }
    }
}

/// A running `log` command whose output is parsed on a background thread.
/// Leads its own process group, which its watchdog kills once `child`'s stdin
/// closes. Stopped when dropped.
struct LogProcess {
    child: Child,
    /// `child` is the watchdog shell, with `log` as its child.
    watched: bool,
    output: Option<JoinHandle<CollectedEvents>>,
    stderr: Option<JoinHandle<String>>,
}

impl LogProcess {
    fn stream(
        tag: &str,
        trace: Option<File>,
        markers: Sender<CaptureMarker>,
    ) -> Result<Self, String> {
        let mut command = Command::new(WATCHDOG_SHELL);
        command
            .args(["-c", WATCHDOG_SCRIPT, "sh"])
            .args(stream_command(tag))
            .stdin(Stdio::piped())
            .process_group(0);
        let mut stream = Self::spawn("stream", command, tag, trace, Some(markers))?;
        stream.watched = true;
        Ok(stream)
    }

    fn show(tag: &str, window_secs: u64, trace: Option<File>) -> Result<Self, String> {
        let mut command = Command::new(WATCHDOG_SHELL);
        // In its own process group, a Ctrl-C at the terminal does not kill it.
        command
            .args(["-c", SHOW_WATCHDOG_SCRIPT, "sh"])
            .args(show_command(tag, window_secs))
            .stdin(Stdio::piped())
            .process_group(0);
        Self::spawn("show", command, tag, trace, None)
    }

    fn spawn(
        name: &str,
        mut command: Command,
        tag: &str,
        trace: Option<File>,
        markers: Option<Sender<CaptureMarker>>,
    ) -> Result<Self, String> {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("captureDenials could not start '{LOG_TOOL} {name}': {e}"))?;
        let stdout = child.stdout.take().expect("stdout is piped");
        let stderr = child.stderr.take().expect("stderr is piped");
        let tag = tag.to_string();
        let output = std::thread::spawn(move || {
            let mut collected = CollectedEvents::default();
            read_log(
                &mut collected,
                BufReader::new(stdout),
                &tag,
                trace.map(BufWriter::new),
                MAX_TRACE_BYTES,
                markers,
            );
            collected
        });
        let stderr = std::thread::spawn(move || {
            let mut text = String::new();
            let mut limited = stderr.take(MAX_STDERR_BYTES);
            let _ = limited.read_to_string(&mut text);
            // Keep draining so `log` never blocks on a full stderr pipe.
            let _ = std::io::copy(&mut limited.into_inner(), &mut std::io::sink());
            text
        });
        Ok(Self {
            child,
            watched: false,
            output: Some(output),
            stderr: Some(stderr),
        })
    }

    fn kill(&mut self) {
        drop(self.child.stdin.take());
        if self.watched {
            // Kills `log stream` even if the shell already died. The unreaped
            // shell keeps its PID, and so the group ID, from being reused.
            if let Ok(pgid) = libc::pid_t::try_from(self.child.id()) {
                // SAFETY: killpg only sends a signal; it touches no memory.
                unsafe { libc::killpg(pgid, libc::SIGKILL) };
            }
        } else {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }

    /// Kills and reaps `log` and waits for its reader threads, returning what
    /// it printed.
    fn stop(&mut self) -> (CollectedEvents, String) {
        self.kill();
        let collected = self.output.take().and_then(|output| output.join().ok());
        let stderr = self.stderr.take().and_then(|stderr| stderr.join().ok());
        (collected.unwrap_or_default(), stderr.unwrap_or_default())
    }
}

impl Drop for LogProcess {
    fn drop(&mut self) {
        // The caller may unload this library next, so no thread may outlive this.
        if self.output.is_some() {
            self.stop();
        }
    }
}

/// Waits for `child` to exit. A child still running at `deadline` is killed
/// and `None` is returned.
fn wait_until(
    child: &mut Child,
    deadline: Instant,
    mut on_poll: impl FnMut(),
) -> std::io::Result<Option<ExitStatus>> {
    loop {
        match child.try_wait()? {
            Some(status) => return Ok(Some(status)),
            None if Instant::now() < deadline => {
                on_poll();
                std::thread::sleep(POLL);
            }
            None => {
                let _ = child.kill();
                child.wait()?;
                return Ok(None);
            }
        }
    }
}

fn reset_trace(trace: &File) -> std::io::Result<File> {
    trace.set_len(0)?;
    (&*trace).rewind()?;
    trace.try_clone()
}

fn copy_trace(source: &File, trace: &File) -> std::io::Result<()> {
    let mut trace = reset_trace(trace)?;
    let mut source = source.try_clone()?;
    source.rewind()?;
    std::io::copy(&mut source, &mut trace)?;
    trace.flush()
}

/// Reads `log` output into `collected`.
fn read_log(
    collected: &mut CollectedEvents,
    mut reader: impl BufRead,
    tag: &str,
    mut trace: Option<impl Write>,
    trace_limit: u64,
    markers: Option<Sender<CaptureMarker>>,
) {
    let mut line = Vec::new();
    let mut trace_bytes = 0u64;
    loop {
        line.clear();
        let limit = MAX_LINE_BYTES as u64 + 1;
        match (&mut reader).take(limit).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line.len() > MAX_LINE_BYTES {
            if !line.ends_with(b"\n") && skip_line(&mut reader).is_err() {
                break;
            }
            collected.lines_skipped = true;
            continue;
        }
        let parsed = parse_stream_line(&String::from_utf8_lossy(&line), tag);
        if let Some(writer) = trace.as_mut() {
            let line_bytes = line.len() as u64 + u64::from(!line.ends_with(b"\n"));
            let written = if trace_bytes + line_bytes > trace_limit {
                collected.trace_truncated = true;
                writer.flush()
            } else {
                trace_bytes += line_bytes;
                write_trace_line(writer, &line)
            };
            if let Err(error) = written {
                collected.trace_error = Some(error.to_string());
            }
            if collected.trace_truncated || collected.trace_error.is_some() {
                trace = None;
            }
        }
        match parsed {
            StreamLine::Marker(marker) => {
                match marker {
                    CaptureMarker::Ready => collected.ready = true,
                    CaptureMarker::Done => collected.done = true,
                }
                if let Some(markers) = &markers {
                    let _ = markers.send(marker);
                }
            }
            // Live reports after the done marker postdate the run, and the
            // log store read may not include them.
            StreamLine::Event(_) if collected.done && markers.is_some() => {}
            StreamLine::Event(event) => collected.analyzer.add(&event),
            StreamLine::Ignored => {}
        }
    }
    if let Some(Err(error)) = trace.as_mut().map(Write::flush) {
        collected.trace_error = Some(error.to_string());
    }
}

fn write_trace_line(writer: &mut impl Write, line: &[u8]) -> std::io::Result<()> {
    writer.write_all(line)?;
    if !line.ends_with(b"\n") {
        writer.write_all(b"\n")?;
    }
    Ok(())
}

fn skip_line(reader: &mut impl BufRead) -> std::io::Result<()> {
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(end) = buf.iter().position(|&b| b == b'\n') {
            reader.consume(end + 1);
            return Ok(());
        }
        let len = buf.len();
        reader.consume(len);
    }
}

/// Runs a short sandboxed probe whose only effect is one tagged deny report.
/// A probe still running at `deadline` is killed.
fn emit_marker(tag: &str, marker: CaptureMarker, deadline: Instant) -> Result<(), String> {
    let profile = format!(
        r#"(version 1)(allow default)(deny file-read-metadata (with message "{tag}:{}") (literal "{MARKER_TARGET}"))"#,
        marker.as_str()
    );
    let profile = CString::new(profile)
        .map_err(|_| "captureDenials marker profile contains a NUL byte".to_string())?;
    let mut command = marker_command();
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let sandbox_init_error = apply_profile_before_exec(&mut command, profile)
        .map_err(|e| format!("captureDenials could not run its log marker probe: {e}"))?;
    let mut probe = command.spawn().map_err(|e| {
        let reason = sandbox_init_error.reason().unwrap_or_else(|| e.to_string());
        format!("captureDenials could not run its log marker probe: {reason}")
    })?;
    wait_until(&mut probe, deadline, || {})
        .map(|_| ())
        .map_err(|e| format!("captureDenials could not wait for its log marker probe: {e}"))
}

// Sandbox reports come from the kernel. Without `processID == 0`, a running
// `log stream` makes every process send its log messages to diagnosticd,
// which adds a mach-lookup denial to sandboxed workloads.
fn predicate(tag: &str) -> String {
    format!(r#"processID == 0 AND sender == "Sandbox" AND eventMessage CONTAINS "{tag}""#)
}

fn stream_command(tag: &str) -> Vec<String> {
    #[cfg(test)]
    if let Some(command) = test_tools::get().replace_stream {
        return command;
    }
    [LOG_TOOL, "stream", "--style", "ndjson", "--predicate"]
        .into_iter()
        .map(str::to_string)
        .chain([predicate(tag)])
        .collect()
}

fn show_command(tag: &str, window_secs: u64) -> Vec<String> {
    #[cfg(test)]
    if let Some(command) = test_tools::get().replace_show {
        return command;
    }
    let window = format!("{window_secs}s");
    [
        LOG_TOOL,
        "show",
        "--style",
        "ndjson",
        "--last",
        &window,
        "--predicate",
    ]
    .into_iter()
    .map(str::to_string)
    .chain([predicate(tag)])
    .collect()
}

fn marker_command() -> Command {
    #[cfg(test)]
    if let Some(command) = test_tools::get().replace_marker {
        let mut probe = Command::new(&command[0]);
        probe.args(&command[1..]);
        return probe;
    }
    let mut probe = Command::new(MARKER_PROBE);
    probe.args(["-d", MARKER_TARGET]);
    probe
}

fn slow_note_after() -> Duration {
    #[cfg(test)]
    if let Some(after) = test_tools::get().slow_note_after {
        return after;
    }
    timeout(SLOW_NOTE_AFTER)
}

fn timeout(default: Duration) -> Duration {
    #[cfg(test)]
    if let Some(timeout) = test_tools::get().timeout {
        return timeout;
    }
    default
}

fn with_log_stderr(message: String, stderr: &str) -> String {
    let stderr = stderr.trim();
    if stderr.is_empty() {
        message
    } else {
        format!("{message}: {stderr}")
    }
}

/// Lets tests replace the collector's commands and timeouts on their thread.
#[cfg(test)]
pub(crate) mod test_tools {
    use super::{CaptureMarker, MARKER_TARGET};
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[derive(Clone, Default)]
    pub(crate) struct TestTools {
        pub(crate) replace_stream: Option<Vec<String>>,
        pub(crate) replace_show: Option<Vec<String>>,
        pub(crate) replace_marker: Option<Vec<String>>,
        /// Replaces every timeout.
        pub(crate) timeout: Option<Duration>,
        /// Replaces the delay before the slow-collection note.
        pub(crate) slow_note_after: Option<Duration>,
        /// Receives the progress notes instead of stderr.
        pub(crate) notes: Option<Arc<Mutex<Vec<String>>>>,
        /// Replaces logd's statistics files. A missing file has no records.
        pub(crate) logd_statistics: Option<PathBuf>,
    }

    thread_local! {
        static TOOLS: RefCell<TestTools> = RefCell::default();
    }

    pub(crate) fn set(tools: TestTools) {
        TOOLS.with(|current| *current.borrow_mut() = tools);
    }

    pub(super) fn get() -> TestTools {
        TOOLS.with(|current| current.borrow().clone())
    }

    pub(crate) fn report(tag: &str, path: &str) -> String {
        serde_json::json!({
            "eventMessage": format!("Sandbox: cat(7) deny(1) file-read-data {path}\n{tag}"),
        })
        .to_string()
    }

    pub(crate) fn marker(tag: &str, marker: CaptureMarker) -> String {
        serde_json::json!({
            "eventMessage": format!(
                "Sandbox: ls(8) deny(1) file-read-metadata {MARKER_TARGET}\n{tag}:{}",
                marker.as_str()
            ),
        })
        .to_string()
    }

    pub(crate) const LOGD_STATISTICS: &str = r#"{"record":"logd snapshot","client":"\/usr\/bin\/log","unixTime":1796859121}
{"record":"logd quarantine","client":"\/kernel","timeCovered":38,"unixTime":1795136610}
{"record":"logd quarantine","client":"\/usr\/libexec\/trustd","timeCovered":53,"unixTime":1796857710}
{"record":"logd quarantine","client":"\/kernel","timeCovered":53,"unixTime":1796857704}
"#;

    /// Replaces `log stream` and `log show` with scripts run from a directory
    /// holding `ready.ndjson`, `done.ndjson`, and the `/secret`, `/streamed`
    /// and `/late` denies `report.ndjson`, `streamed.ndjson` and `late.ndjson`.
    /// Copying `quarantine.ndjson` to `statistics.ndjson` quarantines the
    /// kernel log.
    pub(crate) fn fake_log(tag: &str, stream: &str, show: &str) -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        for (name, line) in [
            ("ready", marker(tag, CaptureMarker::Ready)),
            ("done", marker(tag, CaptureMarker::Done)),
            ("report", report(tag, "/secret")),
            ("streamed", report(tag, "/streamed")),
            ("late", report(tag, "/late")),
            ("quarantine", LOGD_STATISTICS.trim_end().to_string()),
        ] {
            std::fs::write(directory.path().join(format!("{name}.ndjson")), line + "\n").unwrap();
        }
        let script = |script: &str| {
            let script = format!("cd '{}' && {script}", directory.path().display());
            Some(vec!["/bin/sh".to_string(), "-c".to_string(), script])
        };
        set(TestTools {
            replace_stream: script(stream),
            replace_show: script(show),
            replace_marker: Some(vec!["/usr/bin/true".to_string()]),
            timeout: Some(Duration::from_secs(1)),
            logd_statistics: Some(directory.path().join("statistics.ndjson")),
            ..Default::default()
        });
        directory
    }

    pub(crate) const FULL_STREAM: &str =
        "cat ready.ndjson streamed.ndjson done.ndjson; exec /bin/sleep 60";
    pub(crate) const STORED_STREAM: &str =
        "cat ready.ndjson report.ndjson done.ndjson; exec /bin/sleep 60";

    /// Makes the kernel log of the current `fake_log` quarantined.
    pub(crate) fn quarantine_kernel_log() {
        let statistics = get().logd_statistics.unwrap();
        std::fs::write(statistics, LOGD_STATISTICS).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::test_tools::{
        fake_log, marker, quarantine_kernel_log, report, FULL_STREAM, LOGD_STATISTICS,
        STORED_STREAM,
    };
    use super::*;

    fn read(input: String, tag: &str, trace: Option<&mut Vec<u8>>, limit: u64) -> CollectedEvents {
        let mut collected = CollectedEvents::default();
        let input = std::io::Cursor::new(input);
        read_log(&mut collected, input, tag, trace, limit, None);
        collected
    }

    fn resources(collected: CollectedEvents) -> Vec<String> {
        let analysis = collected.into_analysis();
        analysis.denials.into_iter().map(|d| d.resource).collect()
    }

    #[test]
    fn oversized_line_is_skipped_and_flagged() {
        let tag = "mxc-capture-linetest";
        let input = format!(
            "{}\n{}\n",
            "a".repeat(MAX_LINE_BYTES * 2),
            report(tag, "/x")
        );
        let collected = read(input, tag, None, MAX_TRACE_BYTES);
        assert!(collected.lines_skipped);
        assert_eq!(resources(collected), ["/x"]);
    }

    #[test]
    fn repeats_are_counted_without_truncating() {
        const REPEATS: u64 = 150_000;
        let tag = "mxc-capture-repeattest";
        let input = format!(
            "{}\n{}{}\n{}\n",
            marker(tag, CaptureMarker::Ready),
            format!("{}\n", report(tag, "/flood")).repeat(REPEATS as usize),
            report(tag, "/late"),
            marker(tag, CaptureMarker::Done),
        );
        let collected = read(input, tag, None, MAX_TRACE_BYTES);
        assert!(collected.drained());
        let analysis = collected.into_analysis();
        let resources: Vec<_> = analysis
            .denials
            .iter()
            .map(|d| d.resource.as_str())
            .collect();
        assert_eq!(resources, ["/flood", "/late"]);
        assert!(!analysis.denied_resources_truncated);
        assert_eq!(
            analysis.network_verbose_logging.total_occurrences,
            REPEATS + 1
        );
    }

    #[test]
    fn trace_receives_raw_lines() {
        let tag = "mxc-capture-tracetest";
        let input = format!("Filtering the log data\n{{\"eventMessage\":\"x\\n{tag}\"}}");
        let mut trace = Vec::new();
        let collected = read(input.clone(), tag, Some(&mut trace), MAX_TRACE_BYTES);
        assert_eq!(String::from_utf8(trace).unwrap(), format!("{input}\n"));
        assert!(collected.trace_error.is_none());
        assert!(!collected.trace_truncated);
    }

    #[test]
    fn trace_stops_at_limit_but_analysis_continues() {
        let tag = "mxc-capture-tracelimit";
        let first = report(tag, "/first");
        let input = format!("{first}\n{}\n", report(tag, "/second"));
        let mut trace = Vec::new();
        let collected = read(input, tag, Some(&mut trace), first.len() as u64 + 1);
        assert_eq!(String::from_utf8(trace).unwrap(), format!("{first}\n"));
        assert!(collected.trace_truncated);
        assert!(collected.trace_error.is_none());
        assert_eq!(resources(collected), ["/first", "/second"]);
    }

    #[test]
    fn a_stalled_marker_probe_cannot_hold_startup_past_its_deadline() {
        test_tools::set(test_tools::TestTools {
            replace_marker: Some(vec!["/bin/sleep".to_string(), "60".to_string()]),
            timeout: Some(Duration::from_secs(1)),
            ..Default::default()
        });
        let started = Instant::now();

        let error = DenialCollector::start("mxc-capture-stalledstart", None, false)
            .err()
            .expect("readiness fails");

        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(error.contains("could not confirm within 1s"), "{error}");
    }

    /// Finishes a capture whose `log show` is replaced by `show`. The stream
    /// receives the `/secret` deny.
    fn finish_with_show(tag: &str, show: &str) -> Result<CollectedEvents, String> {
        let _directory = fake_log(tag, STORED_STREAM, show);
        DenialCollector::start(tag, None, false)?.finish()
    }

    #[test]
    fn stored_reports_are_complete_only_with_both_markers() {
        let tag = "mxc-capture-showmarkers";
        let complete = finish_with_show(tag, "cat ready.ndjson report.ndjson done.ndjson").unwrap();
        assert!(complete.drained());
        assert!(complete.kernel_log_quarantined.is_none());
        assert_eq!(complete.missed_by_log_store, 0);
        assert_eq!(resources(complete), ["/secret"]);

        let no_ready = finish_with_show(tag, "cat report.ndjson done.ndjson").unwrap();
        assert!(!no_ready.drained());
    }

    #[test]
    fn a_show_without_the_done_marker_is_retried() {
        let tag = "mxc-capture-showretry";
        let collected = finish_with_show(
            tag,
            "if [ -e tried ]; then cat ready.ndjson report.ndjson done.ndjson; \
             else touch tried; cat ready.ndjson; fi",
        )
        .unwrap();
        assert!(collected.drained());
        assert_eq!(resources(collected), ["/secret"]);
    }

    #[test]
    fn a_stalled_retry_keeps_the_denials_already_read() {
        let tag = "mxc-capture-showstall";
        let _directory = fake_log(
            tag,
            "cat ready.ndjson done.ndjson; exec /bin/sleep 60",
            "if [ -e tried ]; then exec /bin/sleep 60; \
             else touch tried; cat ready.ndjson report.ndjson; fi",
        );

        let collected = DenialCollector::start(tag, None, false)
            .unwrap()
            .finish()
            .unwrap();

        assert!(!collected.drained());
        assert_eq!(resources(collected), ["/secret"]);
    }

    #[test]
    fn a_retry_that_lacks_earlier_denials_is_not_complete() {
        let tag = "mxc-capture-showlost";
        let collected = finish_with_show(
            tag,
            "if [ -e tried ]; then cat ready.ndjson done.ndjson; \
             else touch tried; cat ready.ndjson report.ndjson; fi",
        )
        .unwrap();

        assert!(collected.drained());
        assert!(!collected.complete());
        assert_eq!(collected.missed_by_log_store, 0);
        let analysis = collected.into_analysis();
        assert!(analysis.denied_resources_truncated, "may be incomplete");
        assert_eq!(analysis.denials.len(), 1);
    }

    #[test]
    fn a_line_skipped_by_the_stream_marks_the_report_truncated() {
        let tag = "mxc-capture-streamskip";
        let _directory = fake_log(
            tag,
            "cat ready.ndjson; head -c 140000 /dev/zero | tr '\\0' a; echo; \
             cat report.ndjson done.ndjson; exec /bin/sleep 60",
            "/bin/sleep 0.3; cat ready.ndjson report.ndjson done.ndjson",
        );

        let collected = DenialCollector::start(tag, None, false)
            .unwrap()
            .finish()
            .unwrap();

        assert!(collected.drained());
        assert!(collected.into_analysis().denied_resources_truncated);
    }

    #[test]
    fn a_failed_capture_leaves_the_stream_in_the_trace() {
        let tag = "mxc-capture-failtrace";
        let _directory = fake_log(tag, STORED_STREAM, "exit 1");
        let trace = tempfile::tempfile().unwrap();

        let collector = DenialCollector::start(tag, Some(trace.try_clone().unwrap()), false);
        std::thread::sleep(Duration::from_millis(300));
        test_tools::set(test_tools::TestTools {
            replace_marker: Some(vec!["/nonexistent".to_string()]),
            ..test_tools::get()
        });
        let error = collector.unwrap().finish().err().expect("marker fails");

        assert!(!error.contains("could not copy"), "{error}");
        let mut traced = String::new();
        (&trace).rewind().unwrap();
        (&trace).read_to_string(&mut traced).unwrap();
        assert!(traced.contains("/secret"), "{traced}");
    }

    #[test]
    fn denials_missing_from_the_log_store_are_added_from_the_stream() {
        let tag = "mxc-capture-showmissed";
        let _directory = fake_log(
            tag,
            "cat ready.ndjson report.ndjson streamed.ndjson streamed.ndjson done.ndjson \
             late.ndjson; exec /bin/sleep 60",
            "cat ready.ndjson report.ndjson done.ndjson",
        );
        let trace = tempfile::tempfile().unwrap();

        let collector = DenialCollector::start(tag, Some(trace.try_clone().unwrap()), false);
        let collected = collector.unwrap().finish().unwrap();

        assert_eq!(
            collected.missed_by_log_store, 1,
            "/late followed the done marker"
        );
        let mut traced = String::new();
        (&trace).rewind().unwrap();
        (&trace).read_to_string(&mut traced).unwrap();
        assert!(traced.contains("/secret"), "{traced}");
        assert!(
            !traced.contains("/streamed"),
            "only the log store is traced"
        );
        let analysis = collected.into_analysis();
        assert!(analysis.denied_resources_truncated, "may be incomplete");
        let resources: Vec<_> = analysis.denials.into_iter().map(|d| d.resource).collect();
        assert_eq!(resources, ["/secret", "/streamed"]);
    }

    #[test]
    fn a_report_listed_after_the_stored_done_marker_is_not_counted_twice() {
        let tag = "mxc-capture-showorder";
        let _directory = fake_log(
            tag,
            STORED_STREAM,
            "cat ready.ndjson done.ndjson report.ndjson",
        );

        let collected = DenialCollector::start(tag, None, false)
            .unwrap()
            .finish()
            .unwrap();

        assert_eq!(collected.missed_by_log_store, 0);
        let analysis = collected.into_analysis();
        assert!(!analysis.denied_resources_truncated);
        assert_eq!(analysis.network_verbose_logging.total_occurrences, 1);
    }

    #[test]
    fn the_stream_gets_no_extra_time_after_the_log_store_is_drained() {
        let tag = "mxc-capture-streamslow";
        let _directory = fake_log(
            tag,
            "cat ready.ndjson; /bin/sleep 5; cat streamed.ndjson done.ndjson; exec /bin/sleep 60",
            "cat ready.ndjson report.ndjson done.ndjson",
        );
        let collector = DenialCollector::start(tag, None, false).unwrap();
        let started = Instant::now();

        let collected = collector.finish().unwrap();

        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(collected.drained());
        assert_eq!(collected.missed_by_log_store, 0);
        assert_eq!(resources(collected), ["/secret"]);
    }

    #[test]
    fn a_failed_log_show_falls_back_to_the_stream() {
        let tag = "mxc-capture-showfail";
        for (show, expected) in [
            ("echo 'log: not permitted' >&2; exit 1", &["/streamed"][..]),
            // The second read fails after the first found a denial.
            (
                "if [ -e tried ]; then echo 'log: not permitted' >&2; exit 1; \
                 else touch tried; cat ready.ndjson report.ndjson; fi",
                &["/streamed", "/secret"],
            ),
        ] {
            let _directory = fake_log(tag, FULL_STREAM, show);
            let trace = tempfile::tempfile().unwrap();

            let collector = DenialCollector::start(tag, Some(trace.try_clone().unwrap()), false);
            let collected = collector.unwrap().finish().unwrap();

            let error = collected.log_show_error.as_deref().unwrap();
            assert!(error.contains("log: not permitted"), "{error}");
            let mut traced = String::new();
            (&trace).rewind().unwrap();
            (&trace).read_to_string(&mut traced).unwrap();
            assert!(traced.contains("/streamed"), "{traced}");
            let analysis = collected.into_analysis();
            assert!(analysis.denied_resources_truncated, "may be incomplete");
            let resources: Vec<_> = analysis.denials.into_iter().map(|d| d.resource).collect();
            assert_eq!(resources, expected, "{show}");
        }
    }

    #[test]
    fn a_stalled_log_show_is_not_trusted() {
        let tag = "mxc-capture-showstalled";
        let started = Instant::now();
        let stalled = finish_with_show(
            tag,
            "cat ready.ndjson report.ndjson done.ndjson; exec /bin/sleep 60",
        )
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(!stalled.drained());
    }

    #[test]
    fn only_quarantines_since_logd_started_count() {
        assert_eq!(
            kernel_quarantine_since(LOGD_STATISTICS, 0),
            Some(1796857704)
        );
        assert_eq!(kernel_quarantine_since(LOGD_STATISTICS, 1796857705), None);
        assert_eq!(kernel_quarantine_since("", 0), None);
    }

    #[test]
    fn a_quarantined_kernel_log_is_read_from_the_stream() {
        let tag = "mxc-capture-quarantinestart";
        let _directory = fake_log(tag, FULL_STREAM, "exit 1");
        quarantine_kernel_log();
        let trace = tempfile::tempfile().unwrap();

        let collector = DenialCollector::start(tag, Some(trace.try_clone().unwrap()), false);
        let collected = collector.unwrap().finish().unwrap();

        assert_eq!(collected.kernel_log_quarantined, Some(1796857704));
        let mut traced = String::new();
        (&trace).rewind().unwrap();
        (&trace).read_to_string(&mut traced).unwrap();
        assert!(traced.contains("/streamed"), "{traced}");
        let analysis = collected.into_analysis();
        assert!(analysis.denied_resources_truncated, "may be incomplete");
        let resources: Vec<_> = analysis.denials.into_iter().map(|d| d.resource).collect();
        assert_eq!(resources, ["/streamed"]);
    }

    #[test]
    fn a_quarantine_during_the_run_switches_to_the_stream() {
        let tag = "mxc-capture-quarantinerun";
        for (show, expected) in [
            (
                "cat ready.ndjson report.ndjson",
                &["/streamed", "/secret"][..],
            ),
            (
                "cat ready.ndjson report.ndjson; exec /bin/sleep 60",
                &["/streamed", "/secret"],
            ),
            ("exit 1", &["/streamed"]),
        ] {
            let _directory = fake_log(tag, FULL_STREAM, show);
            let collector = DenialCollector::start(tag, None, false).unwrap();
            quarantine_kernel_log();

            let collected = collector.finish().unwrap();

            assert!(collected.kernel_log_quarantined.is_some(), "{show}");
            assert_eq!(resources(collected), expected, "{show}");
        }
    }

    #[test]
    fn a_stream_missing_the_done_marker_is_not_awaited_past_its_deadline() {
        let tag = "mxc-capture-quarantinedone";
        let _directory = fake_log(
            tag,
            "cat ready.ndjson streamed.ndjson; exec /bin/sleep 60",
            "exit 1",
        );
        quarantine_kernel_log();
        let started = Instant::now();

        let collected = DenialCollector::start(tag, None, false)
            .unwrap()
            .finish()
            .unwrap();

        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(!collected.drained());
        assert_eq!(resources(collected), ["/streamed"]);
    }

    #[test]
    fn a_quarantine_found_while_retrying_keeps_the_stored_denials() {
        let tag = "mxc-capture-quarantineretry";
        let _directory = fake_log(
            tag,
            FULL_STREAM,
            "cat ready.ndjson report.ndjson; cp quarantine.ndjson statistics.ndjson",
        );

        let collected = DenialCollector::start(tag, None, false)
            .unwrap()
            .finish()
            .unwrap();

        assert!(collected.kernel_log_quarantined.is_some());
        assert_eq!(resources(collected), ["/streamed", "/secret"]);
    }

    #[test]
    fn a_capture_fails_when_neither_log_can_be_read() {
        let tag = "mxc-capture-streamexit";
        for quarantined in [true, false] {
            let _directory = fake_log(
                tag,
                "cat ready.ndjson streamed.ndjson; echo 'log: stream ended' >&2",
                "echo 'log: not permitted' >&2; exit 1",
            );
            if quarantined {
                quarantine_kernel_log();
            }

            let error = DenialCollector::start(tag, None, false)
                .unwrap()
                .finish()
                .err()
                .expect("both sources failed");

            assert!(error.contains("exited unexpectedly"), "{error}");
            assert!(error.contains("log: stream ended"), "{error}");
            assert_eq!(
                error.contains("log: not permitted"),
                !quarantined,
                "{error}"
            );
        }
    }

    #[test]
    fn a_lost_done_marker_is_logged_again() {
        let tag = "mxc-capture-doneagain";
        let stored = (
            STORED_STREAM,
            "if [ \"$(wc -l < markers)\" -ge 2 ]; then cat ready.ndjson report.ndjson done.ndjson; \
             else cat ready.ndjson report.ndjson; fi",
        );
        let streamed = (
            "touch markers; cat ready.ndjson report.ndjson; \
             while [ \"$(wc -l < markers)\" -lt 2 ]; do /bin/sleep 0.02; done; \
             cat done.ndjson; exec /bin/sleep 60",
            "exit 1",
        );
        for (quarantined, (stream, show)) in [(false, stored), (true, streamed)] {
            let directory = fake_log(tag, stream, show);
            if quarantined {
                quarantine_kernel_log();
            }
            let collector = DenialCollector::start(tag, None, false).unwrap();
            let marker = format!("echo >> '{}/markers'", directory.path().display());
            test_tools::set(test_tools::TestTools {
                replace_marker: Some(vec!["/bin/sh".to_string(), "-c".to_string(), marker]),
                ..test_tools::get()
            });

            let collected = collector.finish().unwrap();

            assert!(collected.drained(), "quarantined: {quarantined}");
            assert_eq!(resources(collected), ["/secret"]);
        }
    }

    #[test]
    fn a_slow_quarantined_capture_does_not_claim_every_denial() {
        let tag = "mxc-capture-quarantinenote";
        let _directory = fake_log(
            tag,
            "cat ready.ndjson; /bin/sleep 0.5; cat streamed.ndjson done.ndjson; \
             exec /bin/sleep 60",
            "exit 1",
        );
        quarantine_kernel_log();
        let notes = std::sync::Arc::default();
        test_tools::set(test_tools::TestTools {
            slow_note_after: Some(Duration::ZERO),
            notes: Some(std::sync::Arc::clone(&notes)),
            ..test_tools::get()
        });

        let collected = DenialCollector::start(tag, None, true)
            .unwrap()
            .finish()
            .unwrap();

        assert!(collected.drained());
        let notes = notes.lock().unwrap();
        assert_eq!(
            notes.last().map(String::as_str),
            Some("MXC: read some or all denials from the live log instead."),
            "{notes:?}"
        );
    }

    #[test]
    fn a_ctrl_c_at_the_terminal_does_not_reach_log_show() {
        // Ctrl-C signals the terminal's foreground group, which MXC is in.
        let tag = "mxc-capture-showgroup";
        let directory = fake_log(
            tag,
            STORED_STREAM,
            "/bin/ps -o pgid= -p $$ >group && cat ready.ndjson report.ndjson done.ndjson",
        );
        let collector = DenialCollector::start(tag, None, false).unwrap();
        assert!(collector.finish().unwrap().drained());

        let group = std::fs::read_to_string(directory.path().join("group")).unwrap();
        let group: libc::pid_t = group.trim().parse().unwrap();
        // SAFETY: `getpgrp` has no preconditions.
        assert_ne!(group, unsafe { libc::getpgrp() });
    }

    fn process_exits(pid: libc::pid_t) -> bool {
        (0..100).any(|_| {
            // SAFETY: signal 0 only checks whether the process exists.
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            if alive {
                std::thread::sleep(Duration::from_millis(20));
            }
            !alive
        })
    }

    #[test]
    fn watchdog_kills_its_group_after_the_collector_exits() {
        // The stand-in collector exits at once and leaves a process behind.
        let mut watchdog = Command::new(WATCHDOG_SHELL)
            .args(["-c", WATCHDOG_SCRIPT, "sh", "/bin/sh", "-c"])
            .arg("/bin/sleep 60 & echo $!")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(watchdog.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let leftover: libc::pid_t = line.trim().parse().unwrap();
        std::thread::sleep(Duration::from_millis(200));

        drop(watchdog.stdin.take());
        watchdog.wait().unwrap();

        let gone = process_exits(leftover);
        if !gone {
            // SAFETY: the test owns this sleep process.
            unsafe { libc::kill(leftover, libc::SIGKILL) };
        }
        assert!(gone, "the watchdog left its process group running");
    }

    #[test]
    fn dropping_a_log_process_waits_for_its_reader() {
        let tag = "mxc-capture-dropjoin";
        let _directory = fake_log(tag, "exec /usr/bin/yes \"$(cat report.ndjson)\"", "exit 1");
        // Nothing reads the other end of the trace, so the reader gets stuck
        // writing to it.
        let (unread, trace) = std::os::unix::net::UnixStream::pair().unwrap();
        let trace = File::from(std::os::fd::OwnedFd::from(trace));
        let stream = LogProcess::stream(tag, Some(trace), mpsc::channel().0).unwrap();
        std::thread::sleep(Duration::from_millis(300));

        let dropping = std::thread::spawn(move || drop(stream));
        std::thread::sleep(Duration::from_millis(300));
        assert!(!dropping.is_finished(), "the reader outlived its process");

        // Closing it makes the write fail, which frees the reader.
        drop(unread);
        dropping.join().unwrap();
    }

    #[test]
    fn a_stalled_log_show_is_killed_when_mxc_dies() {
        let tag = "mxc-capture-showorphan";
        let _directory = fake_log(tag, STORED_STREAM, "exec /bin/sleep 60");
        let mut show = LogProcess::show(tag, 1, None).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert!(show.child.try_wait().unwrap().is_none(), "still stalled");

        // The kernel closes this pipe when MXC dies.
        drop(show.child.stdin.take());

        let deadline = Instant::now() + Duration::from_secs(5);
        let status = wait_until(&mut show.child, deadline, || {}).unwrap();
        assert!(status.is_some(), "log show outlived MXC");
    }

    #[test]
    fn collector_sees_tagged_deny() {
        let tag = "mxc-capture-collectortest";
        let trace = tempfile::tempfile().unwrap();
        let collector = DenialCollector::start(tag, Some(trace.try_clone().unwrap()), false)
            .unwrap_or_else(|error| panic!("log stream unavailable on this host: {error}"));
        let profile = format!(
            r#"(version 1)(allow default)(deny file-read-data (with message "{tag}") (literal "/private/etc/hosts"))"#
        );
        let mut command = Command::new("/bin/cat");
        command
            .arg("/private/etc/hosts")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _sandbox_init_error =
            apply_profile_before_exec(&mut command, CString::new(profile).unwrap()).unwrap();
        assert!(!command.status().unwrap().success());

        let collected = collector.finish().unwrap();
        assert!(collected.drained());
        let denials = resources(collected);
        assert!(
            denials
                .iter()
                .any(|d| d == "/private/etc/hosts" || d == "/etc/hosts"),
            "denials: {denials:?}"
        );
        let mut traced = String::new();
        (&trace).rewind().unwrap();
        (&trace).read_to_string(&mut traced).unwrap();
        assert!(traced.contains(&format!("{tag}:done")), "{traced}");
    }
}
