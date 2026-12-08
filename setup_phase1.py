from pathlib import Path

FILES = {
    "config.yaml": """app:
  name: "Ransomware Detection and Response System (RDRS)"
  simulation_mode: true

watch:
  directories:
    - "./data/sandbox"
  sample_bytes: 65536
  window_seconds: 60

thresholds:
  files_modified_per_min: 20
  renames_per_min: 15
  extension_changes_per_min: 15
  high_entropy_min: 7.2
  suspicious_cpu_percent: 75.0

scoring:
  weights:
    rapid_encryption: 40
    mass_rename: 30
    high_entropy: 25
    cpu_spike: 15
    unknown_program: 10
  levels:
    normal_max: 40
    warning_max: 70

paths:
  db_path: "./data/rdrs.db"
  quarantine_dir: "./data/quarantine"
  reports_dir: "./data/reports"
  logs_dir: "./logs"
""",
    "app/__init__.py": "",
    "app/core/__init__.py": "",
    "app/detectors/__init__.py": "",
    "app/database/__init__.py": "",
    "app/api/__init__.py": "",
    "app/dashboard/__init__.py": "",
    "app/reports/__init__.py": "",
    "app/core/config.py": """from pathlib import Path
from typing import List
import yaml
from pydantic import BaseModel, Field


class AppConfig(BaseModel):
    name: str = "RDRS"
    simulation_mode: bool = True


class WatchConfig(BaseModel):
    directories: List[str] = Field(default_factory=lambda: ["./data/sandbox"])
    sample_bytes: int = Field(default=65536, gt=0)
    window_seconds: int = Field(default=60, gt=0)


class ThresholdConfig(BaseModel):
    files_modified_per_min: int = 20
    renames_per_min: int = 15
    extension_changes_per_min: int = 15
    high_entropy_min: float = Field(default=7.2, ge=0.0, le=8.0)
    suspicious_cpu_percent: float = Field(default=75.0, ge=0.0)


class ScoringWeights(BaseModel):
    rapid_encryption: int = 40
    mass_rename: int = 30
    high_entropy: int = 25
    cpu_spike: int = 15
    unknown_program: int = 10


class ScoringLevels(BaseModel):
    normal_max: int = 40
    warning_max: int = 70


class ScoringConfig(BaseModel):
    weights: ScoringWeights = Field(default_factory=ScoringWeights)
    levels: ScoringLevels = Field(default_factory=ScoringLevels)


class PathsConfig(BaseModel):
    db_path: str = "./data/rdrs.db"
    quarantine_dir: str = "./data/quarantine"
    reports_dir: str = "./data/reports"
    logs_dir: str = "./logs"


class Settings(BaseModel):
    app: AppConfig = Field(default_factory=AppConfig)
    watch: WatchConfig = Field(default_factory=WatchConfig)
    thresholds: ThresholdConfig = Field(default_factory=ThresholdConfig)
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)


def load_config(config_path: str = "config.yaml") -> Settings:
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Configuration file not found: {path}")

    with path.open("r", encoding="utf-8") as f:
        raw_data = yaml.safe_load(f) or {}

    return Settings(**raw_data)
""",
    "app/core/logger.py": """from pathlib import Path
from loguru import logger


def setup_loggers(logs_dir: str = "./logs") -> None:
    log_path = Path(logs_dir)
    log_path.mkdir(parents=True, exist_ok=True)

    logger.remove()

    common_kwargs = {
        "rotation": "5 MB",
        "retention": "7 days",
        "compression": "zip",
        "enqueue": True,
        "backtrace": False,
        "diagnose": False,
    }

    for channel, level in [
        ("system", "INFO"),
        ("events", "INFO"),
        ("alerts", "WARNING"),
        ("errors", "ERROR"),
        ("audit", "INFO"),
    ]:
        logger.add(
            log_path / f"{channel}.log",
            level=level,
            filter=lambda record, ch=channel: record["extra"].get("channel") == ch,
            **common_kwargs,
        )


def get_channel_logger(channel: str):
    return logger.bind(channel=channel)
""",
    "app/core/entropy.py": """import math
from pathlib import Path


def calculate_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0

    length = len(data)
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1

    entropy = 0.0
    for count in counts:
        if count > 0:
            probability = count / length
            entropy -= probability * math.log2(probability)

    return round(entropy, 4)


def calculate_file_entropy(file_path: str | Path, max_bytes: int = 65536) -> float:
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        return 0.0

    if max_bytes <= 0:
        raise ValueError("max_bytes must be greater than 0")

    with path.open("rb") as f:
        chunk = f.read(max_bytes)

    return calculate_shannon_entropy(chunk)
""",
    "test_phase1.py": """import os
from pathlib import Path
from app.core.config import load_config
from app.core.logger import setup_loggers, get_channel_logger
from app.core.entropy import calculate_file_entropy

cfg = load_config("config.yaml")
setup_loggers(cfg.paths.logs_dir)
sys_log = get_channel_logger("system")

test_dir = Path("./data/phase1_test")
test_dir.mkdir(parents=True, exist_ok=True)

text_file = test_dir / "normal.txt"
text_file.write_text("This is a normal plain text log message for testing entropy.", encoding="utf-8")

random_file = test_dir / "random.bin"
random_file.write_bytes(os.urandom(20000))

text_entropy = calculate_file_entropy(text_file, max_bytes=cfg.watch.sample_bytes)
random_entropy = calculate_file_entropy(random_file, max_bytes=cfg.watch.sample_bytes)

sys_log.info(f"Phase 1 check | text_entropy={text_entropy}, random_entropy={random_entropy}")
print("Normal file entropy:", text_entropy)
print("Random file entropy:", random_entropy)
""",
}

for folder in ["tests", "data", "logs"]:
    Path(folder).mkdir(parents=True, exist_ok=True)

for rel_path, content in FILES.items():
    target = Path(rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")

print("All folders and Phase 1 files saved successfully!")