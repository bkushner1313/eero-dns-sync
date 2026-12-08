from importlib.metadata import PackageNotFoundError, version

try:
    # ``version()`` is the modern importlib.metadata API and is available on
    # every supported Python version (3.8+).
    VERSION = version("eero-adguard-sync")
except PackageNotFoundError:
    # Fall back to the project version when the distribution metadata is not
    # installed (e.g. running from a source checkout).
    VERSION = "0.3.3"
