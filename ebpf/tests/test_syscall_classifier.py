"""
Unit tests for the syscall_classifier module.
"""

import unittest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from ebpf.syscall_classifier import (
    score_window,
    classify_syscall,
    summarize_window,
    get_serve_trigger_syscalls,
    INIT_SYSCALLS,
    SERVE_SYSCALLS,
    NEUTRAL_SYSCALLS,
)


class TestSyscallClassification(unittest.TestCase):
    """Tests for classify_syscall()."""

    def test_init_syscalls(self):
        """Known init syscalls should be classified as 'init'."""
        for name in ["bind", "listen", "fork", "execve", "setuid", "clone"]:
            self.assertEqual(classify_syscall(name), "init",
                             f"{name} should be classified as init")

    def test_serve_syscalls(self):
        """Known serve syscalls should be classified as 'serve'."""
        for name in ["accept", "accept4", "epoll_wait", "read", "write", "sendfile"]:
            self.assertEqual(classify_syscall(name), "serve",
                             f"{name} should be classified as serve")

    def test_neutral_syscalls(self):
        """Known neutral syscalls should be classified as 'neutral'."""
        for name in ["brk", "mmap", "futex", "clock_gettime"]:
            self.assertEqual(classify_syscall(name), "neutral",
                             f"{name} should be classified as neutral")

    def test_unknown_syscalls(self):
        """Unknown syscalls should be classified as 'unknown'."""
        self.assertEqual(classify_syscall("nonexistent_syscall"), "unknown")
        self.assertEqual(classify_syscall("my_custom_call"), "unknown")

    def test_no_overlap_init_serve(self):
        """Init and serve sets should not overlap."""
        overlap = INIT_SYSCALLS & SERVE_SYSCALLS
        self.assertEqual(len(overlap), 0,
                         f"Init and serve sets overlap: {overlap}")

    def test_no_overlap_init_neutral(self):
        """Init and neutral sets should not overlap."""
        overlap = INIT_SYSCALLS & NEUTRAL_SYSCALLS
        self.assertEqual(len(overlap), 0,
                         f"Init and neutral sets overlap: {overlap}")

    def test_no_overlap_serve_neutral(self):
        """Serve and neutral sets should not overlap."""
        overlap = SERVE_SYSCALLS & NEUTRAL_SYSCALLS
        self.assertEqual(len(overlap), 0,
                         f"Serve and neutral sets overlap: {overlap}")


class TestScoreWindow(unittest.TestCase):
    """Tests for score_window()."""

    def test_empty_window(self):
        """Empty window should score 0."""
        self.assertEqual(score_window({}), 0.0)

    def test_pure_init_window(self):
        """Window with only init syscalls should score negative."""
        counts = {"bind": 5, "listen": 3, "fork": 2, "setuid": 1}
        score = score_window(counts)
        self.assertLess(score, 0.0,
                        f"Pure init window should score < 0, got {score}")
        self.assertAlmostEqual(score, -1.0,
                               msg="Pure init should score close to -1.0")

    def test_pure_serve_window(self):
        """Window with only serve syscalls should score positive."""
        counts = {"accept": 10, "read": 50, "write": 50, "epoll_wait": 20}
        score = score_window(counts)
        self.assertGreater(score, 0.0,
                           f"Pure serve window should score > 0, got {score}")
        self.assertAlmostEqual(score, 1.0,
                               msg="Pure serve should score close to 1.0")

    def test_mixed_window_init_heavy(self):
        """Window with more init than serve should score negative."""
        counts = {"bind": 10, "listen": 5, "accept": 2, "read": 3}
        score = score_window(counts)
        self.assertLess(score, 0.0,
                        f"Init-heavy mixed window should score < 0, got {score}")

    def test_mixed_window_serve_heavy(self):
        """Window with more serve than init should score positive."""
        counts = {"bind": 1, "accept": 20, "read": 50, "write": 50}
        score = score_window(counts)
        self.assertGreater(score, 0.0,
                           f"Serve-heavy mixed window should score > 0, got {score}")

    def test_neutral_only_window(self):
        """Window with only neutral syscalls should score 0."""
        counts = {"brk": 10, "mmap": 5, "futex": 20}
        self.assertEqual(score_window(counts), 0.0)

    def test_score_range(self):
        """Score should always be in [-1.0, 1.0]."""
        test_cases = [
            {"bind": 100},
            {"accept": 100},
            {"bind": 50, "accept": 50},
            {"bind": 1, "accept": 100},
            {"bind": 100, "accept": 1},
            {"brk": 100, "futex": 100},
        ]
        for counts in test_cases:
            score = score_window(counts)
            self.assertGreaterEqual(score, -1.0,
                                    f"Score {score} < -1.0 for {counts}")
            self.assertLessEqual(score, 1.0,
                                 f"Score {score} > 1.0 for {counts}")


class TestSummarizeWindow(unittest.TestCase):
    """Tests for summarize_window()."""

    def test_summary_structure(self):
        """Summary should contain expected keys."""
        counts = {"bind": 5, "accept": 3, "brk": 10, "nonexistent": 2}
        summary = summarize_window(counts)

        self.assertIn("init_count", summary)
        self.assertIn("serve_count", summary)
        self.assertIn("neutral_count", summary)
        self.assertIn("unknown_count", summary)
        self.assertIn("score", summary)

    def test_summary_counts(self):
        """Summary counts should match classification."""
        counts = {"bind": 5, "listen": 3, "accept": 10, "brk": 7}
        summary = summarize_window(counts)

        self.assertEqual(summary["init_count"], 8)     # bind(5) + listen(3)
        self.assertEqual(summary["serve_count"], 10)    # accept(10)
        self.assertEqual(summary["neutral_count"], 7)   # brk(7)


class TestServeTriggerSyscalls(unittest.TestCase):
    """Tests for get_serve_trigger_syscalls()."""

    def test_returns_set(self):
        """Should return a set."""
        triggers = get_serve_trigger_syscalls()
        self.assertIsInstance(triggers, set)

    def test_contains_accept(self):
        """Triggers should include accept."""
        triggers = get_serve_trigger_syscalls()
        self.assertIn("accept", triggers)

    def test_contains_epoll_wait(self):
        """Triggers should include epoll_wait."""
        triggers = get_serve_trigger_syscalls()
        self.assertIn("epoll_wait", triggers)

    def test_triggers_are_serve_syscalls(self):
        """All trigger syscalls should be classified as 'serve'."""
        triggers = get_serve_trigger_syscalls()
        for t in triggers:
            self.assertEqual(classify_syscall(t), "serve",
                             f"Trigger {t} should be a serve syscall")


if __name__ == "__main__":
    unittest.main()
