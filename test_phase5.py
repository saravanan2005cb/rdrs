from pathlib import Path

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
