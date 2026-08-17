"""
Unit tests for the phase_detector module.

These tests use a mock tracer to feed synthetic syscall events
into the phase detector, verifying transition detection without
requiring actual eBPF / root privileges.
"""

import unittest
import time
import threading
import collections
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from ebpf.phase_detector import PhaseDetector, PhaseTransition


class MockTracer:
    """
    A mock tracer that replays synthetic syscall events.
    Replaces SyscallTracer for testing without eBPF.
    """

    def __init__(self, events=None):
        self._events = events or []
        self._lock = threading.Lock()
        self.stack_capture_armed = False
        self.captured_stacks = []

    def get_all_events(self):
        with self._lock:
            return list(self._events)

    def add_events(self, new_events):
        with self._lock:
            self._events.extend(new_events)

    def arm_stack_capture(self):
        self.stack_capture_armed = True

    def clear(self):
        with self._lock:
            self._events.clear()


class MockSyscallEvent:
    """Minimal syscall event for testing."""
    def __init__(self, timestamp_ns, syscall_nr):
        self.timestamp_ns = timestamp_ns
        self.pid = 1234
        self.tid = 1234
        self.syscall_nr = syscall_nr
        self.stack_id = -1


# Syscall number mapping for tests
TEST_SYSCALL_MAP = {
    49: "bind",           # init
    50: "listen",         # init
    56: "clone",          # init
    59: "execve",         # init
    105: "setuid",        # init
    43: "accept",         # serve
    0: "read",            # serve
    1: "write",           # serve
    232: "epoll_wait",    # serve
    7: "poll",            # serve
    12: "brk",            # neutral
    9: "mmap",            # neutral
    202: "futex",         # neutral
}

INV_MAP = {v: k for k, v in TEST_SYSCALL_MAP.items()}


def make_events(syscall_names, start_ns=0, interval_ns=1_000_000):
    """Generate a list of MockSyscallEvents from syscall names."""
    events = []
    t = start_ns
    for name in syscall_names:
        nr = INV_MAP.get(name, -1)
        events.append(MockSyscallEvent(t, nr))
        t += interval_ns
    return events


class TestPhaseDetectorPureInit(unittest.TestCase):
    """Feed only init syscalls — should NOT detect transition."""

    def test_no_transition_on_pure_init(self):
        """Phase detector should timeout on pure init traffic."""
        tracer = MockTracer()

        # Prepopulate with init-phase syscalls
        init_events = make_events(
            ["bind", "listen", "clone", "setuid", "execve"] * 100,
            start_ns=int(time.time() * 1e9)
        )
        tracer.add_events(init_events)

        detector = PhaseDetector(
            tracer=tracer,
            syscall_map=TEST_SYSCALL_MAP,
            window_size_s=0.1,       # small windows for fast test
            slide_step_s=0.05,
            serve_threshold=0.3,
            stability_count=2,
            timeout_s=1.0,           # short timeout
        )

        result = detector.detect_transition()
        self.assertIsNone(result, "Should not detect transition on pure init")


class TestPhaseDetectorPureServe(unittest.TestCase):
    """Feed only serve syscalls — should detect transition quickly."""

    def test_transition_on_pure_serve(self):
        """Phase detector should detect transition on serve-only traffic."""
        tracer = MockTracer()

        # All serve syscalls
        serve_events = make_events(
            ["accept", "read", "write", "epoll_wait"] * 200,
            start_ns=int(time.time() * 1e9)
        )
        tracer.add_events(serve_events)

        detector = PhaseDetector(
            tracer=tracer,
            syscall_map=TEST_SYSCALL_MAP,
            window_size_s=0.1,
            slide_step_s=0.05,
            serve_threshold=0.3,
            stability_count=2,
            timeout_s=5.0,
        )

        result = detector.detect_transition()
        self.assertIsNotNone(result, "Should detect transition on serve traffic")
        self.assertIsInstance(result, PhaseTransition)
        self.assertGreater(result.score, 0.3)
        self.assertTrue(tracer.stack_capture_armed,
                        "Tracer stack capture should have been armed")


class TestPhaseDetectorTransition(unittest.TestCase):
    """Simulate a realistic init→serve transition."""

    def test_detects_init_to_serve_transition(self):
        """Feed init events first, then serve events dynamically."""
        tracer = MockTracer()
        base_ns = int(time.time() * 1e9)

        # Phase 1: init syscalls
        init_events = make_events(
            ["bind", "listen", "clone", "setuid"] * 50,
            start_ns=base_ns,
            interval_ns=500_000
        )
        tracer.add_events(init_events)

        detector = PhaseDetector(
            tracer=tracer,
            syscall_map=TEST_SYSCALL_MAP,
            window_size_s=0.1,
            slide_step_s=0.05,
            serve_threshold=0.3,
            stability_count=2,
            timeout_s=5.0,
        )

        # In a background thread, add serve events after a delay
        def add_serve_events():
            time.sleep(0.3)  # let detector process init events
            serve_base = base_ns + 100_000_000  # 100ms later
            serve_events = make_events(
                ["accept", "read", "write", "epoll_wait"] * 200,
                start_ns=serve_base,
                interval_ns=100_000
            )
            tracer.add_events(serve_events)

        feeder = threading.Thread(target=add_serve_events)
        feeder.start()

        result = detector.detect_transition()
        feeder.join()

        self.assertIsNotNone(result, "Should detect the init→serve transition")
        self.assertGreater(result.score, 0.0)


class TestPhaseDetectorNeutralOnly(unittest.TestCase):
    """Feed only neutral syscalls — should NOT detect transition."""

    def test_no_transition_on_neutral(self):
        """Neutral-only traffic should not trigger transition."""
        tracer = MockTracer()

        neutral_events = make_events(
            ["brk", "mmap", "futex"] * 200,
            start_ns=int(time.time() * 1e9)
        )
        tracer.add_events(neutral_events)

        detector = PhaseDetector(
            tracer=tracer,
            syscall_map=TEST_SYSCALL_MAP,
            window_size_s=0.1,
            slide_step_s=0.05,
            serve_threshold=0.3,
            stability_count=2,
            timeout_s=1.0,
        )

        result = detector.detect_transition()
        self.assertIsNone(result, "Should not detect transition on neutral-only")


class TestPhaseDetectorScoreHistory(unittest.TestCase):
    """Verify score history is recorded."""

    def test_score_history_populated(self):
        """Score history should be populated even on timeout."""
        tracer = MockTracer()

        events = make_events(
            ["bind", "listen"] * 100,
            start_ns=int(time.time() * 1e9)
        )
        tracer.add_events(events)

        detector = PhaseDetector(
            tracer=tracer,
            syscall_map=TEST_SYSCALL_MAP,
            window_size_s=0.1,
            slide_step_s=0.05,
            timeout_s=0.5,
        )

        detector.detect_transition()
        history = detector.get_score_history()
        self.assertGreater(len(history), 0, "Score history should not be empty")


if __name__ == "__main__":
    unittest.main()
