import os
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
