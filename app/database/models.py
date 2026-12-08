from pathlib import Path
from datetime import datetime, timezone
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
