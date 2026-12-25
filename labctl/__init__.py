__version__ = "0.1.0"


class LabctlError(Exception):
    """A failure to report in one line. `cli.main` prints it and exits 1."""
