"""
eBPF Syscall Tracer

Uses BCC (BPF Compiler Collection) to attach to raw_syscalls tracepoints
and capture syscall events for a target process. Supports on-demand
user-space stack trace capture for boundary function resolution.

Requires: root privileges (or CAP_BPF + CAP_PERFMON)
Requires: bcc (python3-bpfcc on Ubuntu)
"""

import os
import sys
import time
import ctypes
import logging
import threading
import collections
from datetime import datetime

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# eBPF C program (embedded BCC style)
# ---------------------------------------------------------------------------
BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

// Event structure pushed to userspace via perf buffer
struct syscall_event_t {
    u64 timestamp_ns;
    u32 pid;
    u32 tid;
    long syscall_nr;
    int  stack_id;       // -1 if no stack captured
};

// Perf buffer for sending events to Python
BPF_PERF_OUTPUT(events);

// Stack trace storage (only used when stack capture is armed)
BPF_STACK_TRACE(stack_traces, 1024);

// Target PID to filter on (set from Python)
BPF_ARRAY(target_pid_map, u32, 1);

// Flag to enable stack capture (set from Python when transition detected)
BPF_ARRAY(capture_stack_flag, u32, 1);

// Set of syscall numbers that trigger stack capture (serve indicators)
// We use a hash map for O(1) lookup. Key = syscall_nr, value = 1
BPF_HASH(stack_trigger_syscalls, long, u32, 64);

TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 tid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;

    // Filter by target PID
    int key = 0;
    u32 *target_pid = target_pid_map.lookup(&key);
    if (target_pid == NULL || *target_pid == 0)
        return 0;

    // Match PID (or any thread in that process)
    if (pid != *target_pid)
        return 0;

    struct syscall_event_t event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.pid = pid;
    event.tid = tid;
    event.syscall_nr = args->id;
    event.stack_id = -1;

    // Check if we should capture a stack trace
    u32 *do_capture = capture_stack_flag.lookup(&key);
    if (do_capture != NULL && *do_capture == 1) {
        // Only capture on serve-indicator syscalls
        long sc_nr = args->id;
        u32 *is_trigger = stack_trigger_syscalls.lookup(&sc_nr);
        if (is_trigger != NULL) {
            event.stack_id = stack_traces.get_stackid(args,
                BPF_F_USER_STACK | BPF_F_REUSE_STACKID);
            // Disarm after first successful capture
            if (event.stack_id >= 0) {
                u32 zero = 0;
                capture_stack_flag.update(&key, &zero);
            }
        }
    }

    events.perf_submit(args, &event, sizeof(event));
    return 0;
}
"""


class SyscallEvent:
    """Represents a single captured syscall event."""
    __slots__ = ('timestamp_ns', 'pid', 'tid', 'syscall_nr', 'stack_id')

    def __init__(self, timestamp_ns, pid, tid, syscall_nr, stack_id):
        self.timestamp_ns = timestamp_ns
        self.pid = pid
        self.tid = tid
        self.syscall_nr = syscall_nr
        self.stack_id = stack_id

    def __repr__(self):
        return (f"SyscallEvent(ts={self.timestamp_ns}, pid={self.pid}, "
                f"tid={self.tid}, nr={self.syscall_nr}, stack={self.stack_id})")


class SyscallTracer:
    """
    eBPF-based syscall tracer using BCC.

    Traces all syscalls made by a target process and optionally captures
    user-space stack traces when a phase transition is detected.
    """

    def __init__(self, target_pid, syscall_map=None, serve_trigger_nrs=None):
        """
        Args:
            target_pid: PID of the process to trace
            syscall_map: dict mapping syscall_nr (int) -> name (str).
                         If None, built from the system at runtime.
            serve_trigger_nrs: set of syscall numbers that should trigger
                               stack trace capture when armed.
        """
        self.target_pid = target_pid
        self.syscall_map = syscall_map or {}
        self.serve_trigger_nrs = serve_trigger_nrs or set()

        # Event buffer — consumed by phase_detector
        self.events = collections.deque(maxlen=100000)
        self._lock = threading.Lock()

        # BPF state
        self._bpf = None
        self._running = False
        self._thread = None

        # Stack traces captured
        self.captured_stacks = []

    def start(self):
        """
        Attach eBPF probes and begin tracing in a background thread.
        """
        try:
            from bcc import BPF
        except ImportError:
            logger.error(
                "BCC (python3-bpfcc) is not installed. "
                "Install with: sudo apt install bpfcc-tools python3-bpfcc"
            )
            raise

        logger.info("Compiling and loading eBPF program...")
        self._bpf = BPF(text=BPF_PROGRAM)

        # Set target PID
        target_pid_map = self._bpf["target_pid_map"]
        target_pid_map[ctypes.c_int(0)] = ctypes.c_uint32(self.target_pid)

        # Set stack trigger syscalls
        trigger_map = self._bpf["stack_trigger_syscalls"]
        for nr in self.serve_trigger_nrs:
            trigger_map[ctypes.c_long(nr)] = ctypes.c_uint32(1)

        # Open perf buffer
        self._bpf["events"].open_perf_buffer(self._handle_event, page_cnt=64)

        self._running = True
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()
        logger.info("eBPF tracer started for PID %d", self.target_pid)

    def stop(self):
        """Stop tracing and cleanup."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=3)
        if self._bpf:
            self._bpf.cleanup()
            self._bpf = None
        logger.info("eBPF tracer stopped")

    def arm_stack_capture(self):
        """
        Arm the stack trace capture. The next serve-indicator syscall
        will have its user-space stack trace recorded.
        """
        if not self._bpf:
            logger.warning("Cannot arm stack capture: tracer not running")
            return
        flag_map = self._bpf["capture_stack_flag"]
        flag_map[ctypes.c_int(0)] = ctypes.c_uint32(1)
        logger.info("Stack capture armed — waiting for serve-indicator syscall")

    def get_events_since(self, since_ns):
        """
        Return all events with timestamp >= since_ns.

        Args:
            since_ns: nanosecond timestamp threshold

        Returns:
            list of SyscallEvent
        """
        with self._lock:
            return [e for e in self.events if e.timestamp_ns >= since_ns]

    def get_all_events(self):
        """Return a copy of all buffered events."""
        with self._lock:
            return list(self.events)

    def drain_events(self):
        """Return all events and clear the buffer."""
        with self._lock:
            result = list(self.events)
            self.events.clear()
            return result

    def get_stack_trace(self, stack_id):
        """
        Resolve a stack trace by its ID.

        Args:
            stack_id: stack trace ID from a SyscallEvent

        Returns:
            list of (addr, symbol_name) tuples, innermost frame first.
            symbol_name may be "[unknown]" if resolution fails.
        """
        if not self._bpf or stack_id < 0:
            return []

        stack_traces = self._bpf["stack_traces"]
        try:
            addrs = stack_traces.walk(stack_id)
        except KeyError:
            logger.warning("Stack trace ID %d not found", stack_id)
            return []

        frames = []
        for addr in addrs:
            try:
                sym = self._bpf.sym(addr, self.target_pid, show_module=True)
                if isinstance(sym, bytes):
                    sym = sym.decode('utf-8', errors='replace')
            except Exception:
                sym = "[unknown]"
            frames.append((addr, sym))

        return frames

    def resolve_syscall_name(self, nr):
        """Map syscall number to name."""
        return self.syscall_map.get(nr, f"syscall_{nr}")

    def _handle_event(self, cpu, data, size):
        """Perf buffer callback — called for each syscall event."""
        event = self._bpf["events"].event(data)
        se = SyscallEvent(
            timestamp_ns=event.timestamp_ns,
            pid=event.pid,
            tid=event.tid,
            syscall_nr=event.syscall_nr,
            stack_id=event.stack_id,
        )
        with self._lock:
            self.events.append(se)

        # If stack was captured, save it
        if se.stack_id >= 0:
            frames = self.get_stack_trace(se.stack_id)
            self.captured_stacks.append({
                'event': se,
                'frames': frames,
                'syscall_name': self.resolve_syscall_name(se.syscall_nr),
            })
            logger.info(
                "Stack trace captured on syscall %s (nr=%d), stack_id=%d, %d frames",
                self.resolve_syscall_name(se.syscall_nr),
                se.syscall_nr, se.stack_id, len(frames)
            )

    def _poll_loop(self):
        """Background thread: poll the perf buffer for events."""
        while self._running:
            try:
                self._bpf.perf_buffer_poll(timeout=100)  # 100ms timeout
            except Exception as e:
                if self._running:
                    logger.error("Error polling perf buffer: %s", e)
                break


# ---------------------------------------------------------------------------
# Standalone test mode
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="eBPF syscall tracer (standalone test)")
    parser.add_argument("--pid", type=int, required=True, help="Target PID to trace")
    parser.add_argument("--duration", type=int, default=10, help="Trace duration in seconds")
    parser.add_argument("--arm-stack", action="store_true",
                        help="Arm stack capture immediately")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

    # Build syscall map
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'python-utils'))
    import syscall as syscall_mod
    translator = syscall_mod.Syscall(logger)
    sc_map = translator.createMap()

    # Serve-indicator syscall numbers
    from ebpf.syscall_classifier import get_serve_trigger_syscalls
    inverse_map = {v: k for k, v in sc_map.items()}
    trigger_nrs = set()
    for name in get_serve_trigger_syscalls():
        if name in inverse_map:
            trigger_nrs.add(inverse_map[name])

    tracer = SyscallTracer(args.pid, syscall_map=sc_map, serve_trigger_nrs=trigger_nrs)
    tracer.start()

    if args.arm_stack:
        tracer.arm_stack_capture()

    print(f"Tracing PID {args.pid} for {args.duration} seconds...")
    try:
        time.sleep(args.duration)
    except KeyboardInterrupt:
        pass

    tracer.stop()

    events = tracer.get_all_events()
    print(f"\nCaptured {len(events)} syscall events")

    # Print syscall frequency
    freq = collections.Counter()
    for e in events:
        name = tracer.resolve_syscall_name(e.syscall_nr)
        freq[name] += 1

    print("\nSyscall frequency:")
    for name, count in freq.most_common(20):
        print(f"  {name:30s} {count:6d}")

    if tracer.captured_stacks:
        print(f"\nCaptured {len(tracer.captured_stacks)} stack trace(s):")
        for i, st in enumerate(tracer.captured_stacks):
            print(f"\n  Stack {i} (triggered by {st['syscall_name']}):")
            for addr, sym in st['frames']:
                print(f"    0x{addr:016x}  {sym}")
