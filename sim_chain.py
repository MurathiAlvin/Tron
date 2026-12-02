import os
import subprocess
import sys
import time


def child_worker() -> None:
    print(f"[CHILD]  PID={os.getpid()} PPID={os.getppid()} status=running_sim")
    time.sleep(6)
    print(f"[CHILD]  PID={os.getpid()} status=exiting")


def main() -> None:
    if "--sim-child" in sys.argv:
        child_worker()
        return

    print(f"[PARENT] PID={os.getpid()} PPID={os.getppid()} spawning test child...")
    proc = subprocess.Popen([sys.executable, __file__, "--sim-child"])
    try:
        proc.wait(timeout=15)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)
    print("[PARENT] Done.")


if __name__ == "__main__":
    main()