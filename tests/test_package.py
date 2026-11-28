"""
Environment and package sanity checks for Wiretrace.
"""

import sys
from importlib.metadata import version


def test_python_version_is_supported() -> None:
    """
    Verify the minimum Python version requirement.
    """
    assert sys.version_info >= (3, 11)


def test_package_is_importable() -> None:
    """
    Verify Wiretrace package can be imported.
    """
    import wiretrace

    assert wiretrace.__file__ is not None


def test_package_version() -> None:
    """
    Verify that the package has valid version metadata.
    """
    assert version("wiretrace")
