from typing import Any, Dict, List, Optional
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
