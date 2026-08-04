from importlib.metadata import version

import trace_runtime


def test_module_and_distribution_versions_match() -> None:
    assert trace_runtime.__version__ == version("trace-runtime")
