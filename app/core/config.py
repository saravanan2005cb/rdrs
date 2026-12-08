from pathlib import Path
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
