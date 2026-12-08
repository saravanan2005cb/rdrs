from pathlib import Path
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
