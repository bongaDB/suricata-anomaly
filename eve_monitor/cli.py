"""Command-line entry point: wire reader -> parser -> rules -> alerting."""
from __future__ import annotations

import argparse
import sys

from .alerting import AlertDispatcher
from .config import ConfigError, load_config
from .events import parse_line
from .reader import follow, read_existing
from .rules import RuleEngine


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="eve-monitor",
        description="Stream Suricata EVE JSON, detect anomalies, and alert.",
    )
    p.add_argument("-c", "--config", required=True, help="path to YAML config")
    p.add_argument("-f", "--file", required=True, help="path to eve.json")
    p.add_argument(
        "--once",
        action="store_true",
        help="process existing lines and exit (no tail -f)",
    )
    p.add_argument(
        "--from-start",
        action="store_true",
        help="when following, replay existing lines first",
    )
    return p


def run(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)

    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    engine = RuleEngine(cfg)
    dispatcher = AlertDispatcher(cfg)

    lines = read_existing(args.file) if args.once else follow(args.file, from_start=args.from_start)

    try:
        for line in lines:
            ev = parse_line(line)
            if ev is None:
                continue
            for alert in engine.evaluate(ev):
                dispatcher.dispatch(alert)
    except KeyboardInterrupt:
        print("\nstopping.", file=sys.stderr)
    finally:
        dispatcher.close()
    return 0


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
