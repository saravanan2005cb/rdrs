from app.core.config import load_config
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
