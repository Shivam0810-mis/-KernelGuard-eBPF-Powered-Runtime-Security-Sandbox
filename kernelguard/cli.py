
import argparse
import logging
import sys
from pathlib import Path

from kernelguard.config import load_config, ConfigError
from kernelguard.controller import KernelGuardController


def create_parser():
    parser = argparse.ArgumentParser(
        description="KernelGuard Runtime Security Sandbox"
    )

    subparsers = parser.add_subparsers(dest="command")

    run_parser = subparsers.add_parser(
        "run",
        help="Run KernelGuard against a Python script"
    )

    run_parser.add_argument("script", type=Path)

    run_parser.add_argument(
        "--config",
        default="policies/default.json"
    )

    run_parser.add_argument(
        "--pid",
        type=int
    )

    run_parser.add_argument(
        "--block-network",
        action="store_true",
        help="Request network enforcement (if supported)"
    )

    return parser


def main():
    parser = create_parser()
    args = parser.parse_args()

    if args.command != "run":
        parser.print_help()
        return 0

    # Report requested network mode.
    if args.block_network:
        print("[KernelGuard] Network enforcement requested.")
        print(
            "[KernelGuard] WARNING: Network enforcement "
            "is not implemented/verified."
        )
        print("[KernelGuard] Running in monitor-only mode.")
    else:
        print("[KernelGuard] Running in network monitor-only mode.")

    script = args.script

    if not script.exists() or not script.is_file():
        parser.error(f"Script does not exist: {script}")

    if script.suffix.lower() != ".py":
        parser.error("Target script must be a Python file")

    controller = None

    try:
        config = load_config(args.config)

        configured_pid = config["target"].get("pid")
        target_pid = (
            args.pid if args.pid is not None else configured_pid
        )

        if target_pid is not None and target_pid <= 0:
            raise ValueError("Target PID must be positive")

        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s"
        )

        controller = KernelGuardController(target_pid=target_pid)
        controller.configure_policy(config)

        if target_pid is None:
            target_pid = controller.launch_target(str(script))
            print(f"[KernelGuard] Launched target PID: {target_pid}")
        else:
            controller.start()

        controller.start_monitoring()

        print(f"[KernelGuard] Monitoring target PID: {target_pid}")

        try:
            while controller.is_target_running():
                controller.poll_events(timeout=100)

        except KeyboardInterrupt:
            print("\n[KernelGuard] Monitoring interrupted")

        return 0

    except (ConfigError, ValueError, RuntimeError, OSError) as exc:
        print(f"[KernelGuard] Error: {exc}", file=sys.stderr)
        return 1

    finally:
        if controller is not None:
            controller.stop()


if __name__ == "__main__":
    sys.exit(main())
