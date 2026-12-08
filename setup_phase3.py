from pathlib import Path

FILES = {
    "app/database/models.py": """from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Float, Integer, String, Text, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

Base = declarative_base()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class FileEventModel(Base):
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_type = Column(String(32), nullable=False)
    file_path = Column(String(1024), nullable=False)
    dest_path = Column(String(1024), nullable=True)
    extension = Column(String(64), nullable=False, default="<none>")
    entropy = Column(Float, nullable=True)
    timestamp = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ProcessSnapshotModel(Base):
    __tablename__ = "processes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    pid = Column(Integer, nullable=False)
    name = Column(String(255), nullable=False)
    exe_path = Column(String(1024), nullable=True)
    parent_pid = Column(Integer, nullable=True)
    parent_name = Column(String(255), nullable=True)
    cpu_percent = Column(Float, nullable=False, default=0.0)
    memory_rss = Column(Integer, nullable=False, default=0)
    write_bytes = Column(Integer, nullable=False, default=0)
    captured_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ThreatScoreModel(Base):
    __tablename__ = "scores"

    id = Column(Integer, primary_key=True, autoincrement=True)
    score = Column(Integer, nullable=False, default=0)
    level = Column(String(32), nullable=False, default="Normal")
    reasons = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class AlertModel(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    severity = Column(String(32), nullable=False)
    title = Column(String(255), nullable=False)
    details = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class IncidentModel(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, autoincrement=True)
    threat_score = Column(Integer, nullable=False, default=0)
    status = Column(String(32), nullable=False, default="Open")
    suspect_process = Column(String(255), nullable=True)
    affected_files = Column(Text, nullable=True)
    quarantine_path = Column(String(1024), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


def get_engine_and_session(db_path: str = "./data/rdrs.db"):
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(f"sqlite:///{path.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine, SessionLocal
""",
    "app/database/repository.py": """from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.database.models import FileEventModel, ProcessSnapshotModel


class RDRSRepository:
    def __init__(self, session_factory) -> None:
        self._session_factory = session_factory

    def save_file_event(
        self,
        event_type: str,
        file_path: str,
        extension: str,
        dest_path: Optional[str] = None,
        entropy: Optional[float] = None,
    ) -> int:
        db: Session = self._session_factory()
        try:
            row = FileEventModel(
                event_type=event_type,
                file_path=file_path,
                dest_path=dest_path,
                extension=extension,
                entropy=entropy,
            )
            db.add(row)
            db.commit()
            db.refresh(row)
            return int(row.id)
        finally:
            db.close()

    def save_process_snapshots(self, snapshots: List[Dict[str, Any]]) -> int:
        if not snapshots:
            return 0
        db: Session = self._session_factory()
        try:
            rows = [ProcessSnapshotModel(**item) for item in snapshots]
            db.add_all(rows)
            db.commit()
            return len(rows)
        finally:
            db.close()

    def count_events(self) -> int:
        db: Session = self._session_factory()
        try:
            return int(db.query(FileEventModel).count())
        finally:
            db.close()

    def count_processes(self) -> int:
        db: Session = self._session_factory()
        try:
            return int(db.query(ProcessSnapshotModel).count())
        finally:
            db.close()
""",
    "app/detectors/process_monitor.py": """from typing import Any, Dict, List
import psutil

from app.core.logger import get_channel_logger

sys_log = get_channel_logger("system")
err_log = get_channel_logger("errors")


class ProcessMonitor:
    def __init__(self, max_processes: int = 100) -> None:
        self.max_processes = max_processes

    def collect_snapshots(self) -> List[Dict[str, Any]]:
        snapshots: List[Dict[str, Any]] = []
        attrs = ["pid", "name", "exe", "ppid", "cpu_percent", "memory_info", "io_counters"]

        for proc in psutil.process_iter(attrs=attrs, ad_value=None):
            try:
                info = proc.info
                pid = info.get("pid")
                if pid is None:
                    continue

                name = info.get("name") or "<unknown>"
                exe_path = info.get("exe") or None
                ppid = info.get("ppid")

                parent_name = None
                if ppid:
                    try:
                        parent_name = psutil.Process(ppid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        parent_name = None

                cpu_val = float(info.get("cpu_percent") or 0.0)
                mem_info = info.get("memory_info")
                mem_rss = int(getattr(mem_info, "rss", 0) or 0)

                io_counters = info.get("io_counters")
                write_bytes = int(getattr(io_counters, "write_bytes", 0) or 0)

                snapshots.append(
                    {
                        "pid": int(pid),
                        "name": str(name),
                        "exe_path": str(exe_path) if exe_path else None,
                        "parent_pid": int(ppid) if ppid is not None else None,
                        "parent_name": str(parent_name) if parent_name else None,
                        "cpu_percent": cpu_val,
                        "memory_rss": mem_rss,
                        "write_bytes": write_bytes,
                    }
                )

                if len(snapshots) >= self.max_processes:
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception as exc:
                err_log.error(f"Process snapshot error: {exc}")
                continue

        return snapshots
""",
    "test_phase3.py": """from app.core.config import load_config
from app.core.logger import setup_loggers
from app.database.models import get_engine_and_session
from app.database.repository import RDRSRepository
from app.detectors.process_monitor import ProcessMonitor

cfg = load_config("config.yaml")
setup_loggers(cfg.paths.logs_dir)

_, SessionLocal = get_engine_and_session(cfg.paths.db_path)
repo = RDRSRepository(SessionLocal)

event_id = repo.save_file_event(
    event_type="modified",
    file_path="data/sandbox/test_doc.txt",
    extension=".txt",
    entropy=4.12,
)

proc_mon = ProcessMonitor(max_processes=50)
snaps = proc_mon.collect_snapshots()
saved_procs = repo.save_process_snapshots(snaps)

print(f"Inserted sample event ID: {event_id}")
print(f"Saved process snapshots: {saved_procs}")
print(f"Total events in DB: {repo.count_events()}")
print(f"Total processes in DB: {repo.count_processes()}")
""",
}

for rel_path, content in FILES.items():
    target = Path(rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")

print("Phase 3 files saved successfully!")