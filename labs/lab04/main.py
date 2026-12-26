"""Точка входу CLI для лабораторної роботи №4."""

import argparse
import json
import re
import sys
from pathlib import Path

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


def load_response(path: str | Path) -> dict:
    """Прочитати локальний UTF-8 JSON-файл із відповіддю NVD."""
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as err:
        raise ValueError(f"Не вдалося прочитати файл: {file_path}") from err
    try:
        return json.loads(text)
    except json.JSONDecodeError as err:
        raise ValueError(f"Некоректний JSON у файлі: {file_path}") from err


def main(argv: list[str] | None = None) -> int:
    """Запустити CLI та повернути код завершення (0, 1 або 2)."""
    if (
        isinstance(VARIANT_NUMBER, bool)
        or not isinstance(VARIANT_NUMBER, int)
        or not (1 <= VARIANT_NUMBER <= 15)
    ):
        print(
            "Помилка: некоректний VARIANT_NUMBER у shared/student.py.", file=sys.stderr
        )
        return 2

    parser = argparse.ArgumentParser(description="Аналізатор записів NVD CVE API 2.0")
    parser.add_argument(
        "--cve", required=True, help="Ідентифікатор CVE (CVE-YYYY-NNNN)"
    )
    parser.add_argument("--input", dest="input_path", help="Шлях до локального JSON")
    args = parser.parse_args(argv)

    if not CVE_PATTERN.fullmatch(args.cve):
        print(f"Помилка: некоректний формат CVE: {args.cve}", file=sys.stderr)
        return 2

    try:
        if args.input_path:
            payload = load_response(args.input_path)
        else:
            payload = api_client.fetch_response(args.cve)
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except (api_client.ApiClientError, ValueError) as err:
        print(f"Помилка: {err}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
