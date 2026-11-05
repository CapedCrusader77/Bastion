"""Thread-safe in-memory scan history storage."""

from collections import OrderedDict
from threading import Lock
from typing import Optional
from app.config import get_settings
from app.models.response import ScanResponse


class ScanStorage:
    """Thread-safe in-memory store for previous scan results."""

    def __init__(self, max_entries: Optional[int] = None):
        self._max_entries = max_entries or get_settings().max_history_entries
        self._storage: OrderedDict[str, ScanResponse] = OrderedDict()
        self._lock = Lock()

    def save_scan(self, scan_result: ScanResponse) -> None:
        """Store a scan result, evicting oldest records if capacity is reached."""
        with self._lock:
            # If exists, move to end
            if scan_result.scan_id in self._storage:
                del self._storage[scan_result.scan_id]

            self._storage[scan_result.scan_id] = scan_result

            # Evict oldest if limit exceeded
            while len(self._storage) > self._max_entries:
                self._storage.popitem(last=False)

    def get_scan(self, scan_id: str) -> Optional[ScanResponse]:
        """Retrieve a stored scan result by its ID."""
        with self._lock:
            return self._storage.get(scan_id)

    def clear(self) -> None:
        """Clear all stored scans (useful for test isolation)."""
        with self._lock:
            self._storage.clear()


# Global singleton instance
scan_storage = ScanStorage()

