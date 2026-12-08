 from pathlib import Path

FILES = {
    "app/core/response_engine.py": """from datetime import datetime, timezone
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
""",
    "test_phase5.py": """from pathlib import Path

from app.core.config import load_config
from app.core.logger import setup_loggers
from app.core.response_engine import ResponseEngine
from app.database.models import get_engine_and_session

cfg = load_config("config.yaml")
setup_loggers(cfg.paths.logs_dir)
_, SessionLocal = get_engine_and_session(cfg.paths.db_path)

sample_dir = Path("./data/sandbox")
sample_dir.mkdir(parents=True, exist_ok=True)
suspect_file = sample_dir / "suspicious_note.txt"
suspect_file.write_text("simulated suspicious file content", encoding="utf-8")

engine = ResponseEngine(cfg, session_factory=SessionLocal)
outcome = engine.respond_to_threat(
    score=95,
    level="Critical",
    reasons=["Rapid file modifications", "High file entropy detected"],
    suspect_files=[str(suspect_file)],
    suspect_process="encoder_sim.exe",
)

print("Response outcome:", outcome)
print("Exists in sandbox after quarantine?:", suspect_file.exists())
""",
}

for rel_path, content in FILES.items():
    target = Path(rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")

print("Phase 5 files saved successfully!")