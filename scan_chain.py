import argparse
from datetime import datetime, timezone
import json
import signal
import time
import psutil

STOP_REQUESTED = False


def handle_stop(signum: int, frame: object) -> None:
    global STOP_REQUESTED
    STOP_REQUESTED = True


def scan_processes(target_flag: str = "--sim-child") -> list[dict]:
    findings = []
    procs = {}

    for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline"]):
        try:
            info = proc.info
            procs[info["pid"]] = info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    for pid, info in procs.items():
        cmdline = info.get("cmdline") or []
        cmd_str = " ".join(cmdline)
        ppid = info.get("ppid")
        parent_info = procs.get(ppid, {})
        parent_name = parent_info.get("name", "<unknown/exited>")

        matched_flag = target_flag in cmdline
        matched_pair = (
            parent_name.startswith("python")
            and (info.get("name") or "").startswith("python")
            and matched_flag
        )

        if matched_flag or matched_pair:
            findings.append(
                {
                    "pid": pid,
                    "name": info.get("name"),
                    "ppid": ppid,
                    "parent_name": parent_name,
                    "cmdline": cmd_str,
                }
            )

    return findings


def append_json_alert(log_path: str, alert: dict) -> None:
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(alert) + "\n")


def monitor_loop(
    interval: float,
    log_path: str,
    target_flag: str,
    once: bool = False,
) -> None:
    seen_events: set[tuple[int, int, str]] = set()

    while not STOP_REQUESTED:
        timestamp = datetime.now(timezone.utc).isoformat()
        hits = scan_processes(target_flag=target_flag)

        for hit in hits:
            event_key = (hit["pid"], hit["ppid"], hit["cmdline"])
            if event_key in seen_events:
                continue
            seen_events.add(event_key)

            alert = {
                "timestamp": timestamp,
                "rule": "sim_parent_child_chain",
                **hit,
            }
            append_json_alert(log_path, alert)
            print(
                f"[{timestamp}] ALERT Child PID={hit['pid']} ({hit['name']}) "
                f"<- Parent PID={hit['ppid']} ({hit['parent_name']}) | logged to {log_path}"
            )

        if once or STOP_REQUESTED:
            break

        time.sleep(interval)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Poll processes for parent-child chains.")
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Polling interval in seconds (default: 1.0)",
    )
    parser.add_argument(
        "--log-file",
        default="chain_alerts.jsonl",
        help="Output JSON Lines log path (default: chain_alerts.jsonl)",
    )
    parser.add_argument(
        "--flag",
        default="--sim-child",
        help="Command-line marker to match (default: --sim-child)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single scan pass instead of continuous polling",
    )
    return parser.parse_args()


def main() -> None:
    signal.signal(signal.SIGINT, handle_stop)
    signal.signal(signal.SIGTERM, handle_stop)

    args = parse_args()
    print(
        f"Monitoring every {args.interval}s -> writing alerts to {args.log_file} "
        f"(Ctrl+C to stop)"
    )
    monitor_loop(
        interval=max(0.1, args.interval),
        log_path=args.log_file,
        target_flag=args.flag,
        once=args.once,
    )
    print("Scanner stopped cleanly.")


if __name__ == "__main__":
    main()