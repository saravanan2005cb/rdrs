from typing import Any, Dict, List
import psutil

from app.core.logger import get_channel_logger

sys_log = get_channel_logger("system")
err_log = get_channel_logger("errors")


class ProcessMonitor:
    def __init__(self, max_processes: int = 100) -> None:
        self.max_processes = max_processes

    def collect_snapshots(self) -> List[Dict[str, Any]]:
        snapshots: List[Dict[str, Any]] = []
        attrs = ["pid", "name", "exe", "ppid", "cpu_percent", "memory_info", "io_counters"]

        for proc in psutil.process_iter(attrs=attrs, ad_value=None):
            try:
                info = proc.info
                pid = info.get("pid")
                if pid is None:
                    continue

                name = info.get("name") or "<unknown>"
                exe_path = info.get("exe") or None
                ppid = info.get("ppid")

                parent_name = None
                if ppid:
                    try:
                        parent_name = psutil.Process(ppid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        parent_name = None

                cpu_val = float(info.get("cpu_percent") or 0.0)
                mem_info = info.get("memory_info")
                mem_rss = int(getattr(mem_info, "rss", 0) or 0)

                io_counters = info.get("io_counters")
                write_bytes = int(getattr(io_counters, "write_bytes", 0) or 0)

                snapshots.append(
                    {
                        "pid": int(pid),
                        "name": str(name),
                        "exe_path": str(exe_path) if exe_path else None,
                        "parent_pid": int(ppid) if ppid is not None else None,
                        "parent_name": str(parent_name) if parent_name else None,
                        "cpu_percent": cpu_val,
                        "memory_rss": mem_rss,
                        "write_bytes": write_bytes,
                    }
                )

                if len(snapshots) >= self.max_processes:
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception as exc:
                err_log.error(f"Process snapshot error: {exc}")
                continue

        return snapshots
