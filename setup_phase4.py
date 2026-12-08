from pathlib import Path

FILES = {
    "app/detectors/detection_engine.py": """from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Deque, Dict, List, Optional

from app.core.config import Settings
from app.core.logger import get_channel_logger
from app.detectors.file_monitor import FileEventRecord

sys_log = get_channel_logger("system")
alerts_log = get_channel_logger("alerts")


@dataclass
class DetectionResult:
    score: int
    level: str
    reasons: List[str] = field(default_factory=list)
    window_events: int = 0
    renames_in_window: int = 0
    extension_changes_in_window: int = 0
    max_entropy_in_window: float = 0.0
    max_cpu_in_window: float = 0.0


class RulesDetectionEngine:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.window_seconds = settings.watch.window_seconds
        self._events: Deque[tuple[datetime, FileEventRecord]] = deque()
        self._cpu_samples: Deque[tuple[datetime, float]] = deque()

    def _prune_old(self, now: datetime) -> None:
        cutoff = now - timedelta(seconds=self.window_seconds)
        while self._events and self._events[0][0] < cutoff:
            self._events.popleft()
        while self._cpu_samples and self._cpu_samples[0][0] < cutoff:
            self._cpu_samples.popleft()

    def record_file_event(self, record: FileEventRecord, entropy: Optional[float] = None) -> None:
        now = datetime.now(timezone.utc)
        if entropy is not None and record.entropy is None:
            try:
                setattr(record, "entropy", entropy)
            except Exception:
                pass
        self._events.append((now, record))
        self._prune_old(now)

    def record_process_cpu(self, cpu_percent: float) -> None:
        now = datetime.now(timezone.utc)
        self._cpu_samples.append((now, float(cpu_percent)))
        self._prune_old(now)

    def evaluate(self) -> DetectionResult:
        now = datetime.now(timezone.utc)
        self._prune_old(now)

        th = self.settings.thresholds
        weights = self.settings.scoring.weights
        levels = self.settings.scoring.levels

        modified_count = 0
        renames_count = 0
        ext_changes_count = 0
        max_entropy = 0.0

        for _, ev in self._events:
            if ev.event_type == "modified":
                modified_count += 1
            elif ev.event_type == "moved":
                renames_count += 1
                if ev.file_path and ev.dest_path:
                    src_ext = Path(ev.file_path).suffix.lower()
                    dst_ext = Path(ev.dest_path).suffix.lower()
                    if src_ext != dst_ext:
                        ext_changes_count += 1

            ev_ent = getattr(ev, "entropy", None)
            if ev_ent is not None and float(ev_ent) > max_entropy:
                max_entropy = float(ev_ent)

        max_cpu = max((cpu for _, cpu in self._cpu_samples), default=0.0)

        score = 0
        reasons: List[str] = []

        if modified_count >= th.files_modified_per_min:
            score += weights.rapid_encryption
            reasons.append(f"Rapid file modifications ({modified_count}/{th.files_modified_per_min})")

        if renames_count >= th.renames_per_min or ext_changes_count >= th.extension_changes_per_min:
            score += weights.mass_rename
            reasons.append(
                f"Mass rename/extension changes (renames={renames_count}, ext_changes={ext_changes_count})"
            )

        if max_entropy >= th.high_entropy_min:
            score += weights.high_entropy
            reasons.append(f"High file entropy detected ({max_entropy:.2f} >= {th.high_entropy_min})")

        if max_cpu >= th.suspicious_cpu_percent:
            score += weights.cpu_spike
            reasons.append(f"Suspicious CPU spike ({max_cpu:.1f}% >= {th.suspicious_cpu_percent}%)")

        score = min(score, 100)

        if score <= levels.normal_max:
            level = "Normal"
        elif score <= levels.warning_max:
            level = "Warning"
        else:
            level = "Critical"

        result = DetectionResult(
            score=score,
            level=level,
            reasons=reasons,
            window_events=len(self._events),
            renames_in_window=renames_count,
            extension_changes_in_window=ext_changes_count,
            max_entropy_in_window=max_entropy,
            max_cpu_in_window=max_cpu,
        )

        if level in ("Warning", "Critical"):
            alerts_log.warning(f"Threat level={level} score={score} reasons={reasons}")

        return result
""",
    "test_phase4.py": """from app.core.config import load_config
from app.detectors.detection_engine import RulesDetectionEngine
from app.detectors.file_monitor import FileEventRecord

cfg = load_config("config.yaml")
engine = RulesDetectionEngine(cfg)

# Simulate normal activity
normal_res = engine.evaluate()
print("Normal check:", normal_res.score, normal_res.level, normal_res.reasons)

# Simulate suspicious activity (high entropy + rapid modifications + extension renames)
for i in range(25):
    rec = FileEventRecord(
        event_type="modified",
        file_path=f"data/sandbox/doc_{i}.txt",
        timestamp="2026-11-26T00:00:00+00:00",
        extension=".txt",
    )
    engine.record_file_event(rec, entropy=7.85)

for i in range(16):
    mv = FileEventRecord(
        event_type="moved",
        file_path=f"data/sandbox/doc_{i}.txt",
        dest_path=f"data/sandbox/doc_{i}.locked",
        timestamp="2026-11-26T00:00:00+00:00",
        extension=".locked",
    )
    engine.record_file_event(mv, entropy=7.85)

engine.record_process_cpu(88.5)
threat_res = engine.evaluate()
print("Threat check:", threat_res.score, threat_res.level)
for r in threat_res.reasons:
    print("  -", r)
""",
}

for rel_path, content in FILES.items():
    target = Path(rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")

print("Phase 4 files saved successfully!")