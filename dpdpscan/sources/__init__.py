"""Connectors. Each yields Unit objects and never writes to the source."""

from .database import read_database
from .files import read_bytes, read_path

__all__ = ["read_bytes", "read_database", "read_path"]
