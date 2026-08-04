import sys, types

def install_shims():
    shim = types.ModuleType('jsonschema')
    class _V:
        def __init__(self, *a, **k): pass
        def validate(self, *a, **k): return None
        def iter_errors(self, *a, **k): return []
    shim.Draft202012Validator = _V
    shim.validate = lambda *a, **k: None
    ex = types.ModuleType('jsonschema.exceptions')
    class ValidationError(Exception): pass
    ex.ValidationError = ValidationError
    shim.exceptions = ex
    sys.modules['jsonschema'] = shim
    sys.modules['jsonschema.exceptions'] = ex
    ref = types.ModuleType('referencing')
    class Registry:
        def __init__(self, *a, **k): pass
        def with_resource(self, *a, **k): return self
    class Resource:
        @staticmethod
        def from_contents(*a, **k): return None
    ref.Registry = Registry
    ref.Resource = Resource
    sys.modules['referencing'] = ref

def load_runtime_minimal(B):
    """Load trace_runtime as a synthetic package WITHOUT running its __init__
    (which drags in conductor/bundle). Only canonical_json, crypto, evidence."""
    import importlib.util
    pkg = types.ModuleType('trace_runtime')
    pkg.__path__ = [B + '/src/trace_runtime']
    sys.modules['trace_runtime'] = pkg
    for name in ('canonical_json', 'crypto', 'evidence'):
        spec = importlib.util.spec_from_file_location(
            f'trace_runtime.{name}', B + f'/src/trace_runtime/{name}.py')
        mod = importlib.util.module_from_spec(spec)
        sys.modules[f'trace_runtime.{name}'] = mod
        spec.loader.exec_module(mod)
    return sys.modules['trace_runtime.evidence']
