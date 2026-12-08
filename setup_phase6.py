from pathlib import Path

FILES = {
    "app/reports/summary_report.py": """from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from app.core.logger import get_channel_logger
from app.database.models import AlertModel, FileEventModel, IncidentModel, ProcessSnapshotModel, ThreatScoreModel

sys_log = get_channel_logger("system")


class SummaryReporter:
    def __init__(self, session_factory, reports_dir: str = "./reports") -> None:
        self._session_factory = session_factory
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def generate_markdown_report(self, extra_info: Dict[str, Any] | None = None) -> Path:
        db = self._session_factory()
        try:
            events_count = db.query(FileEventModel).count()
            procs_count = db.query(ProcessSnapshotModel).count()
            scores = db.query(ThreatScoreModel).order_by(ThreatScoreModel.id.desc()).limit(5).all()
            alerts = db.query(AlertModel).order_by(AlertModel.id.desc()).limit(5).all()
            incidents = db.query(IncidentModel).order_by(IncidentModel.id.desc()).limit(5).all()
        finally:
            db.close()

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        report_path = self.reports_dir / f"rdrs_report_{stamp}.md"

        lines = [
            "# RDRS Detection & Response Summary Report",
            f"- Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
            f"- Total File Events Logged: {events_count}",
            f"- Total Process Snapshots Logged: {procs_count}",
            f"- Total Recent Threat Scores: {len(scores)}",
            f"- Total Recent Alerts: {len(alerts)}",
            f"- Total Recent Incidents: {len(incidents)}",
            "",
            "## Latest Threat Scores",
        ]

        if scores:
            for s in scores:
                lines.append(f"- Score: **{s.score}** | Level: **{s.level}** | Reasons: {s.reasons or 'None'}")
        else:
            lines.append("- No threat scores recorded yet.")

        lines.append("")
        lines.append("## Latest Incidents")
        if incidents:
            for inc in incidents:
                lines.append(
                    f"- Incident #{inc.id}: Score={inc.threat_score} | Status={inc.status} | "
                    f"Suspect={inc.suspect_process or 'N/A'} | Quarantine={inc.quarantine_path or 'None'}"
                )
        else:
            lines.append("- No incidents recorded yet.")

        if extra_info:
            lines.append("")
            lines.append("## Simulation / Run Context")
            for k, v in extra_info.items():
                lines.append(f"- {k}: {v}")

        report_path.write_text("\\n".join(lines), encoding="utf-8")
        sys_log.info(f"Summary report generated at: {report_path}")
        return report_path
""",
    "simulate_attack.py": """import os
from pathlib import Path

from app.core.config import load_config
from app.core.entropy import calculate_file_entropy
from app.core.logger import setup_loggers
from app.core.response_engine import ResponseEngine
from app.database.models import get_engine_and_session
from app.database.repository import RDRSRepository
from app.detectors.detection_engine import RulesDetectionEngine
from app.detectors.file_monitor import FileEventRecord
from app.detectors.process_monitor import ProcessMonitor
from app.reports.summary_report import SummaryReporter


def run_safe_simulation() -> None:
    cfg = load_config("config.yaml")
    setup_loggers(cfg.paths.logs_dir)

    _, SessionLocal = get_engine_and_session(cfg.paths.db_path)
    repo = RDRSRepository(SessionLocal)
    engine = RulesDetectionEngine(cfg)
    responder = ResponseEngine(cfg, session_factory=SessionLocal)
    proc_mon = ProcessMonitor(max_processes=30)

    sandbox = Path("./data/sandbox")
    sandbox.mkdir(parents=True, exist_ok=True)

    suspect_files = []
    for idx in range(22):
        fpath = sandbox / f"sim_file_{idx}.txt"
        fpath.write_bytes(os.urandom(1024))
        ent = calculate_file_entropy(fpath)

        repo.save_file_event(
            event_type="modified",
            file_path=str(fpath),
            extension=".txt",
            entropy=ent,
        )
        rec = FileEventRecord(
            event_type="modified",
            file_path=str(fpath),
            timestamp="2026-11-26T00:00:00+00:00",
            extension=".txt",
        )
        engine.record_file_event(rec, entropy=ent)

        locked_path = sandbox / f"sim_file_{idx}.locked"
        fpath.replace(locked_path)
        mv_rec = FileEventRecord(
            event_type="moved",
            file_path=str(fpath),
            dest_path=str(locked_path),
            timestamp="2026-11-26T00:00:00+00:00",
            extension=".locked",
        )
        engine.record_file_event(mv_rec, entropy=ent)
        suspect_files.append(str(locked_path))

    snaps = proc_mon.collect_snapshots()
    repo.save_process_snapshots(snaps)
    engine.record_process_cpu(91.0)

    result = engine.evaluate()
    response = responder.respond_to_threat(
        score=result.score,
        level=result.level,
        reasons=result.reasons,
        suspect_files=suspect_files[:5],
        suspect_process="sim_ransomware_worker.exe",
    )

    reporter = SummaryReporter(SessionLocal, reports_dir="./reports")
    report_file = reporter.generate_markdown_report(
        extra_info={
            "simulation_mode": cfg.app.simulation_mode,
            "quarantined_count": response["quarantined_count"],
            "incident_id": response["incident_id"],
        }
    )

    print(f"Threat Score: {result.score} ({result.level})")
    print(f"Quarantined Files: {response['quarantined_count']} | Incident ID: {response['incident_id']}")
    print(f"Report Saved: {report_file}")


if __name__ == "__main__":
    run_safe_simulation()
""",
}

for rel_path, content in FILES.items():
    target = Path(rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")

print("Phase 6 files saved successfully!")
