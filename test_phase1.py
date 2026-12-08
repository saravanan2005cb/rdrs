import os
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
