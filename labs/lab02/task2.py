"""Завдання 2 (Варіант 14): Агрегатор інцидентів та сповіщень EDR / Антивіруса."""

import csv
import json
import logging
from collections import defaultdict
from pathlib import Path

SEVERITY_ORDER = {
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}


def setup_logger(log_file: str | None) -> logging.Logger:
    """Налаштовує логування у консоль та, за потреби, у файл."""
    logger = logging.getLogger("edr_aggregator")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    fmt = logging.Formatter("[%(levelname)s] %(message)s")

    console = logging.StreamHandler()
    console.setFormatter(fmt)
    logger.addHandler(console)

    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
        file_handler.setFormatter(fmt)
        logger.addHandler(file_handler)

    return logger


def run_analyze(
    edr_log: str,
    min_severity: str,
    out_csv: str,
    log_file: str | None = None,
) -> None:
    """Зчитує EDR JSON-лог, аналізує загрози та експортує підсумок у CSV."""
    logger = setup_logger(log_file)
    log_path = Path(edr_log)

    if not log_path.exists():
        logger.error("Файл логів не знайдено: %s", log_path)
        return

    logger.info("Aggregating EDR alerts from %s...", log_path)
    try:
        with log_path.open(encoding="utf-8") as file:
            events = json.load(file)
    except (json.JSONDecodeError, OSError) as err:
        logger.error("Помилка читання JSON: %s", err)
        return

    if not isinstance(events, list):
        logger.error("Некоректна структура JSON: очікувався список подій.")
        return

    min_level = SEVERITY_ORDER.get(min_severity, 1)
    logger.info("Processed %d antivirus incident events.", len(events))

    severity_counts: dict[str, int] = defaultdict(int)
    host_counts: dict[str, int] = defaultdict(int)
    matrix: dict[tuple[str, str], int] = defaultdict(int)
    unresolved: list[dict] = []

    for event in events:
        sev = event.get("Severity", "Low")
        host = event.get("Hostname", "UNKNOWN")
        threat = event.get("ThreatName", "Unknown")
        action = event.get("ActionTaken", "Unknown")

        severity_counts[sev] += 1

        if SEVERITY_ORDER.get(sev, 0) < min_level:
            continue

        host_counts[host] += 1
        matrix[(host, threat)] += 1

        if action not in ("Quarantined", "Deleted"):
            unresolved.append(event)
            logger.error(
                "Unresolved [%s] Host: %s | Threat: %s | Action: %s",
                sev.upper(),
                host,
                threat,
                action,
            )

    print("\n=== Severity Distribution ===")
    for sev_name in ("Critical", "High", "Medium", "Low"):
        print(f"{sev_name:<8}: {severity_counts[sev_name]}")

    print("\n=== Unresolved Security Threats (Action Not Quarantined/Deleted) ===")
    if not unresolved:
        print("Неліквідованих загроз із заданим рівнем не знайдено.")
    for item in unresolved:
        sev = item.get("Severity", "Low").upper()
        host = item.get("Hostname", "UNKNOWN")
        threat = item.get("ThreatName", "Unknown")
        action = item.get("ActionTaken", "Unknown")
        print(f"[{sev}] Host: {host} | Threat: {threat} | Action: {action}")

    print("\n=== Top Affected Hosts ===")
    sorted_hosts = sorted(host_counts.items(), key=lambda x: x[1], reverse=True)
    for idx, (host, count) in enumerate(sorted_hosts, start=1):
        print(f"{idx}. {host} ({count} threats)")

    out_path = Path(out_csv)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["Hostname", "ThreatName", "Count"])
        for (host, threat), count in sorted(matrix.items()):
            writer.writerow([host, threat, count])

    print()
    logger.info("Aggregated incident matrix saved to %s", out_path)
