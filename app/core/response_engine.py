from datetime import datetime, timezone
from pathlib import Path
import shutil
from typing import List, Optional

from app.core.config import Settings
from app.core.logger import get_channel_logger
from app.database.models import AlertModel, IncidentModel, ThreatScoreModel

audit_log = get_channel_logger("audit")
alerts_log = get_channel_logger("alerts")
err_log = get_channel_logger("errors")


class ResponseEngine:
    def __init__(self, settings: Settings, session_factory=None) -> None:
        self.settings = settings
        self._session_factory = session_factory
        self.quarantine_dir = Path(settings.paths.quarantine_dir)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)

    def quarantine_file(self, src_file: str | Path) -> Optional[str]:
        src = Path(src_file)
        if not src.exists() or not src.is_file():
            return None

        try:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            dest = self.quarantine_dir / f"{stamp}_{src.name}.quarantined"
            shutil.move(str(src), str(dest))
            audit_log.info(f"QUARANTINED file={src} -> {dest}")
            return str(dest)
        except Exception as exc:
            err_log.error(f"Failed to quarantine {src}: {exc}")
            return None

    def respond_to_threat(
        self,
        score: int,
        level: str,
        reasons: List[str],
        suspect_files: Optional[List[str]] = None,
        suspect_process: Optional[str] = None,
    ) -> dict:
        quarantined_paths: List[str] = []
        target_files = suspect_files or []

        if level in ("Warning", "Critical"):
            alerts_log.warning(
                f"RESPONSE_TRIGGERED level={level} score={score} sim_mode={self.settings.app.simulation_mode} reasons={reasons}"
            )

        if level == "Critical":
            for fpath in target_files:
                q_path = self.quarantine_file(fpath)
                if q_path:
                    quarantined_paths.append(q_path)

        incident_id: Optional[int] = None
        if self._session_factory is not None:
            db = self._session_factory()
            try:
                score_row = ThreatScoreModel(
                    score=score,
                    level=level,
                    reasons=" | ".join(reasons),
                )
                db.add(score_row)

                if level in ("Warning", "Critical"):
                    alert_row = AlertModel(
                        severity=level,
                        title=f"{level} Ransomware Threat Detected (Score: {score})",
                        details="; ".join(reasons),
                    )
                    db.add(alert_row)

                if level == "Critical":
                    inc_row = IncidentModel(
                        threat_score=score,
                        status="Contained (Simulation)" if self.settings.app.simulation_mode else "Contained",
                        suspect_process=suspect_process or "SimulatedSuspiciousProcess.exe",
                        affected_files=", ".join(target_files),
                        quarantine_path=", ".join(quarantined_paths) if quarantined_paths else None,
                    )
                    db.add(inc_row)
                    db.commit()
                    db.refresh(inc_row)
                    incident_id = int(inc_row.id)
                else:
                    db.commit()
            except Exception as exc:
                db.rollback()
                err_log.error(f"Failed saving response records to DB: {exc}")
            finally:
                db.close()

        return {
            "level": level,
            "score": score,
            "quarantined_count": len(quarantined_paths),
            "quarantined_paths": quarantined_paths,
            "incident_id": incident_id,
        }
