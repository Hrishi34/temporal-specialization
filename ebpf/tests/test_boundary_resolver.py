"""
Unit tests for the boundary_resolver module.
"""

import unittest
import tempfile
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from ebpf.boundary_resolver import (
    is_library_frame,
    extract_function_name,
    resolve_boundary_from_stack,
    load_callgraph_functions,
)


class TestIsLibraryFrame(unittest.TestCase):
    """Tests for is_library_frame()."""

    def test_libc_frame(self):
        self.assertTrue(is_library_frame("__accept+0x10 [/lib/x86_64-linux-gnu/libc.so.6]"))

    def test_libpthread_frame(self):
        self.assertTrue(is_library_frame("pthread_create+0x20 [/lib/libpthread.so.0]"))

    def test_ld_linux_frame(self):
        self.assertTrue(is_library_frame("_dl_start+0x0 [/lib64/ld-linux-x86-64.so.2]"))

    def test_vdso_frame(self):
        self.assertTrue(is_library_frame("[unknown] [linux-vdso.so.1]"))

    def test_unknown_frame(self):
        self.assertTrue(is_library_frame("[unknown]"))

    def test_empty_frame(self):
        self.assertTrue(is_library_frame(""))

    def test_none_frame(self):
        self.assertTrue(is_library_frame(None))

    def test_application_frame(self):
        self.assertFalse(is_library_frame("child_main+0x50 [/usr/sbin/httpd]"))

    def test_application_frame_no_module(self):
        self.assertFalse(is_library_frame("ngx_worker_process_cycle"))

    def test_application_frame_with_path(self):
        self.assertFalse(is_library_frame("main+0x100 [/opt/redis/redis-server]"))


class TestExtractFunctionName(unittest.TestCase):
    """Tests for extract_function_name()."""

    def test_name_with_offset_and_module(self):
        self.assertEqual(
            extract_function_name("child_main+0x50 [/usr/sbin/httpd]"),
            "child_main"
        )

    def test_name_with_offset_only(self):
        self.assertEqual(
            extract_function_name("aeMain+0x10"),
            "aeMain"
        )

    def test_bare_name(self):
        self.assertEqual(
            extract_function_name("main"),
            "main"
        )

    def test_empty_string(self):
        self.assertEqual(extract_function_name(""), "[unknown]")

    def test_none(self):
        self.assertEqual(extract_function_name(None), "[unknown]")


class TestResolveBoundaryFromStack(unittest.TestCase):
    """Tests for resolve_boundary_from_stack()."""

    def test_typical_httpd_stack(self):
        """Simulate httpd stack: accept -> child_main -> main."""
        frames = [
            (0x7ffff7e12345, "__accept+0x10 [/lib/x86_64-linux-gnu/libc.so.6]"),
            (0x555555600100, "child_main+0x50 [/usr/sbin/httpd]"),
            (0x555555500200, "main+0x100 [/usr/sbin/httpd]"),
        ]

        result = resolve_boundary_from_stack(frames)

        self.assertEqual(result["serving_entry"], "child_main")
        # boundary is one level up from serving entry
        self.assertEqual(result["boundary_function"], "main")
        self.assertGreater(result["confidence"], 0.0)

    def test_typical_nginx_stack(self):
        """Simulate nginx stack: epoll_wait -> ngx_process_events -> ngx_worker_process_cycle -> main."""
        frames = [
            (0x7ffff7e99999, "epoll_wait+0x0 [/lib/x86_64-linux-gnu/libc.so.6]"),
            (0x555555700100, "ngx_process_events_and_timers+0x20 [/usr/sbin/nginx]"),
            (0x555555700200, "ngx_worker_process_cycle+0x100 [/usr/sbin/nginx]"),
            (0x555555500300, "main+0x200 [/usr/sbin/nginx]"),
        ]

        result = resolve_boundary_from_stack(frames)

        self.assertEqual(result["serving_entry"], "ngx_process_events_and_timers")
        self.assertEqual(result["boundary_function"], "ngx_worker_process_cycle")

    def test_single_app_frame(self):
        """Single app frame should be used as both entry and boundary."""
        frames = [
            (0x7ffff7e12345, "__accept+0x10 [/lib/libc.so.6]"),
            (0x555555600100, "server_loop+0x50 [/usr/bin/myserver]"),
        ]

        result = resolve_boundary_from_stack(frames)

        self.assertEqual(result["serving_entry"], "server_loop")
        self.assertEqual(result["boundary_function"], "server_loop")

    def test_all_library_frames(self):
        """All library frames should return None boundary."""
        frames = [
            (0x7ffff7e12345, "__accept+0x10 [/lib/libc.so.6]"),
            (0x7ffff7e99999, "__libc_start_main+0x0 [/lib/libc.so.6]"),
        ]

        result = resolve_boundary_from_stack(frames)

        self.assertIsNone(result["boundary_function"])
        self.assertEqual(result["confidence"], 0.0)

    def test_empty_stack(self):
        """Empty stack should return None."""
        result = resolve_boundary_from_stack([])
        self.assertIsNone(result["boundary_function"])

    def test_with_callgraph_validation_match(self):
        """Callgraph validation should boost confidence when function is found."""
        frames = [
            (0x7ffff7e12345, "__accept+0x10 [/lib/libc.so.6]"),
            (0x555555600100, "child_main+0x50 [/usr/sbin/httpd]"),
            (0x555555500200, "main+0x100 [/usr/sbin/httpd]"),
        ]
        callgraph_functions = {"main", "child_main", "ap_process_request"}

        result = resolve_boundary_from_stack(
            frames, callgraph_functions=callgraph_functions
        )

        self.assertEqual(result["boundary_function"], "main")
        self.assertGreaterEqual(result["confidence"], 0.9)

    def test_with_callgraph_validation_no_match(self):
        """Missing callgraph match should lower confidence."""
        frames = [
            (0x7ffff7e12345, "__accept+0x10 [/lib/libc.so.6]"),
            (0x555555600100, "unknown_func+0x50 [/usr/sbin/httpd]"),
            (0x555555500200, "also_unknown+0x100 [/usr/sbin/httpd]"),
        ]
        callgraph_functions = {"main", "child_main"}

        result = resolve_boundary_from_stack(
            frames, callgraph_functions=callgraph_functions
        )

        self.assertLessEqual(result["confidence"], 0.6)


class TestLoadCallgraphFunctions(unittest.TestCase):
    """Tests for loading function names from callgraph files."""

    def test_load_from_file(self):
        """Load functions from a temp callgraph file."""
        content = "main->child_main\nchild_main->process_request\nprocess_request->ap_read\n"
        with tempfile.NamedTemporaryFile(mode='w', suffix='.cfg',
                                         delete=False) as f:
            f.write(content)
            f.flush()
            path = f.name

        try:
            funcs = load_callgraph_functions(path)
            self.assertIn("main", funcs)
            self.assertIn("child_main", funcs)
            self.assertIn("process_request", funcs)
            self.assertIn("ap_read", funcs)
            self.assertEqual(len(funcs), 4)
        finally:
            os.unlink(path)

    def test_skip_comments(self):
        """Lines starting with # should be skipped."""
        content = "# comment\nmain->child_main\n#another comment\n"
        with tempfile.NamedTemporaryFile(mode='w', suffix='.cfg',
                                         delete=False) as f:
            f.write(content)
            f.flush()
            path = f.name

        try:
            funcs = load_callgraph_functions(path)
            self.assertEqual(len(funcs), 2)
            self.assertIn("main", funcs)
            self.assertIn("child_main", funcs)
        finally:
            os.unlink(path)

    def test_nonexistent_file(self):
        """Non-existent file should return empty set."""
        funcs = load_callgraph_functions("/nonexistent/path.cfg")
        self.assertEqual(len(funcs), 0)


if __name__ == "__main__":
    unittest.main()
