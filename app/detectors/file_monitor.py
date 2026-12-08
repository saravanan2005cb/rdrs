from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, List, Optional
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from app.core.logger import get_channel_logger

events_log = get_channel_logger("events")
sys_log = get_channel_logger("system")
err_log = get_channel_logger("errors")


@dataclass
class FileEventRecord:
    event_type: str
    file_path: str
    timestamp: str
    extension: str
    dest_path: Optional[str] = None


class _RDRSFileEventHandler(FileSystemEventHandler):
    def __init__(self, on_event: Callable[[FileEventRecord], None]) -> None:
        super().__init__()
        self._on_event = on_event

    def _build_record(self, event_type: str, src_path: str, dest_path: Optional[str] = None) -> FileEventRecord:
        target_path = Path(dest_path or src_path)
        ext = target_path.suffix.lower() if target_path.suffix else "<none>"
        ts = datetime.now(timezone.utc).isoformat()
        return FileEventRecord(
            event_type=event_type,
            file_path=str(Path(src_path)),
            timestamp=ts,
            extension=ext,
            dest_path=str(Path(dest_path)) if dest_path else None,
        )

    def _emit(self, event_type: str, event: FileSystemEvent, dest_path: Optional[str] = None) -> None:
        if event.is_directory:
            return
        try:
            record = self._build_record(event_type, str(event.src_path), dest_path)
            events_log.info(
                f"event={record.event_type} path={record.file_path} dest={record.dest_path} ext={record.extension} ts={record.timestamp}"
            )
            self._on_event(record)
        except Exception as exc:
            err_log.error(f"Failed handling file event ({event_type}): {exc}")

    def on_created(self, event: FileSystemEvent) -> None:
        self._emit("created", event)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._emit("modified", event)

    def on_moved(self, event: FileSystemEvent) -> None:
        dest = getattr(event, "dest_path", None)
        self._emit("moved", event, dest_path=str(dest) if dest else None)

    def on_deleted(self, event: FileSystemEvent) -> None:
        self._emit("deleted", event)


class RealTimeFileMonitor:
    def __init__(self, watch_directories: List[str], on_event: Optional[Callable[[FileEventRecord], None]] = None) -> None:
        self.watch_directories = watch_directories
        self._on_event = on_event or (lambda _rec: None)
        self._observer = Observer()
        self.total_events = 0

    def _handle_record(self, record: FileEventRecord) -> None:
        self.total_events += 1
        print(
            f"[Events: {self.total_events}] {record.event_type.upper()} | "
            f"{record.file_path}" + (f" -> {record.dest_path}" if record.dest_path else "") + f" | ext={record.extension}"
        )
        self._on_event(record)

    def start(self) -> None:
        handler = _RDRSFileEventHandler(self._handle_record)
        scheduled_count = 0

        for directory in self.watch_directories:
            dir_path = Path(directory)
            dir_path.mkdir(parents=True, exist_ok=True)
            self._observer.schedule(handler, str(dir_path), recursive=True)
            scheduled_count += 1
            sys_log.info(f"Watching directory: {dir_path.resolve()}")

        if scheduled_count == 0:
            raise ValueError("No directories configured to watch.")

        self._observer.start()
        sys_log.info("RealTimeFileMonitor started.")

    def stop(self) -> None:
        if self._observer.is_alive():
            self._observer.stop()
            self._observer.join(timeout=5)
        sys_log.info(f"RealTimeFileMonitor stopped. Total events captured: {self.total_events}")
