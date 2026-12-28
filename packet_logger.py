"""CSV export for captured packet metadata."""

import csv
from pathlib import Path


class CsvPacketLogger:
    FIELDS = [
        "timestamp", "protocol", "source", "destination",
        "source_port", "destination_port", "length", "details"
    ]

    def __init__(self, output_path):
        self.path = Path(output_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.file = self.path.open("w", newline="", encoding="utf-8")
        self.writer = csv.DictWriter(self.file, fieldnames=self.FIELDS)
        self.writer.writeheader()

    def write(self, packet_info):
        self.writer.writerow(packet_info)
        self.file.flush()

    def close(self):
        if not self.file.closed:
            self.file.close()
