from app.core.config import load_config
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
