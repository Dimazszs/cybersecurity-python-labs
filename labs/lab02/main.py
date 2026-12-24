"""Головний файл запуску ЛР №2 (команди demo та analyze)."""

import argparse

from labs.lab02.task1 import run_demo
from labs.lab02.task2 import run_analyze


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ЛР №2: ООП та EDR-агрегатор (варіант 14)"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("demo", help="Запустити демонстрацію ООП (Завдання 1)")

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Запустити аналіз EDR-сповіщень (Завдання 2)",
    )
    analyze_parser.add_argument(
        "--edr-log",
        default="labs/lab02/data/data_v14/edr_alerts.json",
        help="Шлях до вхідного JSON-файлу EDR",
    )
    analyze_parser.add_argument(
        "--min-severity",
        choices=["Low", "Medium", "High", "Critical"],
        default="High",
        help="Мінімальний рівень критичності для фільтрації",
    )
    analyze_parser.add_argument(
        "--out-csv",
        default="labs/lab02/data/edr_summary.csv",
        help="Шлях для збереження підсумкового CSV",
    )
    analyze_parser.add_argument(
        "--log-file",
        default="labs/lab02/data/edr_audit.log",
        help="Шлях до файлу журналу логування",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "demo":
        run_demo()
    elif args.command == "analyze":
        run_analyze(
            edr_log=args.edr_log,
            min_severity=args.min_severity,
            out_csv=args.out_csv,
            log_file=args.log_file,
        )


if __name__ == "__main__":
    main()
