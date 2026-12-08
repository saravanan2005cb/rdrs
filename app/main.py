import argparse
import time

from app.core.config import load_config
from app.core.logger import get_channel_logger, setup_loggers
from app.detectors.file_monitor import RealTimeFileMonitor


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="RDRS - Ransomware Detection and Response System")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--watch", nargs="+", default=None, help="Override watch directories")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    settings = load_config(args.config)
    setup_loggers(settings.paths.logs_dir)
    sys_log = get_channel_logger("system")

    watch_dirs = args.watch if args.watch else settings.watch.directories
    monitor = RealTimeFileMonitor(watch_directories=watch_dirs)
    monitor.start()

    print(f"Watching {watch_dirs}... Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sys_log.info("Shutdown signal received (Ctrl+C).")
    finally:
        monitor.stop()


if __name__ == "__main__":
    main()
