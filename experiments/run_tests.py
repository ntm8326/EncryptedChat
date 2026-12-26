"""
Windows-compatible test runner for starter-code/project2/tests/test_messenger.py.

Rule 3 of the Lab handout requires that no file in starter-code/project2/ other
than src/messenger.py be modified. Because timeout_decorator.timeout(5) uses
POSIX signal.SIGALRM by default (unavailable on Windows), this external runner
replaces timeout_decorator.timeout in memory with a thread-based 5s timeout
before executing test_messenger.py unmodified.
"""
import concurrent.futures
import functools
import os
import runpy
import sys
import timeout_decorator


def windows_safe_timeout(seconds=5, *args, **kwargs):
    def decorator(func):
        @functools.wraps(func)
        def wrapper(*f_args, **f_kwargs):
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(func, *f_args, **f_kwargs)
                try:
                    return future.result(timeout=seconds)
                except concurrent.futures.TimeoutError as exc:
                    raise TimeoutError(f"Timed Out after {seconds}s") from exc
        return wrapper
    return decorator


def main():
    if not hasattr(__import__("signal"), "SIGALRM"):
        timeout_decorator.timeout = windows_safe_timeout

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    tests_dir = os.path.join(repo_root, "starter-code", "project2", "tests")
    test_file = os.path.join(tests_dir, "test_messenger.py")

    os.chdir(tests_dir)
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)

    runpy.run_path(test_file, run_name="__main__")


if __name__ == "__main__":
    main()
