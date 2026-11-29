"""LogHub dataset adapters (https://github.com/logpai/loghub).

Datasets are NOT bundled: LogHub data is distributed for research/academic use. Download it yourself
(see docs/DATA_PIPELINE.md) and import with ``nexus import loghub --dataset HDFS --file HDFS.log``.
"""

from __future__ import annotations

import csv
import re
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path

from nexus.domain.telemetry import CanonicalEvent, DatasetProvenance, EventType, QuarantinedRecord, Severity
from nexus.ingestion.base import IngestionSource, IngestResult, extract_error_code

LOGHUB_URL = "https://github.com/logpai/loghub"
LOGHUB_LICENSE = "LogHub: free for research/academic use — see the LogHub README; not redistributed by Nexus"

_HDFS = re.compile(r"^(\d{6}) (\d{6}) (\d+) (\w+) ([\w.$]+): (.*)$")
_BGL = re.compile(r"^(\S+) (\d+) (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) (.*)$")
_SPARK = re.compile(r"^(\d{2}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) (\w+) ([\w.$]+): (.*)$")
_ZK = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}) - (\w+)\s+\[(.+?)\] - (.*)$")
_BLOCK = re.compile(r"(blk_-?\d+)")

Parser = Callable[[str], CanonicalEvent | None]


def _hdfs(line: str) -> CanonicalEvent | None:
    m = _HDFS.match(line)
    if not m:
        return None
    date, time, pid, level, component, content = m.groups()
    ts = datetime.strptime(date + time, "%y%m%d%H%M%S").replace(tzinfo=UTC)
    block = _BLOCK.search(content)
    return CanonicalEvent(
        timestamp=ts,
        source="loghub:HDFS",
        service=component.split("$")[0],
        severity=Severity.parse(level),
        message=content,
        request_id=block.group(1) if block else None,
        attributes={"pid": pid, "component": component},
    )


def _bgl(line: str) -> CanonicalEvent | None:
    m = _BGL.match(line)
    if not m:
        return None
    label, epoch, _date, node, _time, _node2, rtype, component, level, content = m.groups()
    try:
        ts = datetime.fromtimestamp(int(epoch), UTC)
    except ValueError:
        return None
    sev = Severity.parse(level)
    return CanonicalEvent(
        timestamp=ts,
        source="loghub:BGL",
        host=node,
        service=component,
        severity=sev,
        message=content,
        anomaly_label=label != "-",
        error_code=extract_error_code(content) if sev and sev >= Severity.ERROR else None,
        attributes={"type": rtype, "alert_category": label if label != "-" else None},
    )


def _spark(line: str) -> CanonicalEvent | None:
    m = _SPARK.match(line)
    if not m:
        return None
    ts_raw, level, component, content = m.groups()
    ts = datetime.strptime(ts_raw, "%y/%m/%d %H:%M:%S").replace(tzinfo=UTC)
    return CanonicalEvent(
        timestamp=ts,
        source="loghub:Spark",
        service=component.rsplit(".", 1)[-1],
        severity=Severity.parse(level),
        message=content,
        attributes={"component": component},
    )


def _zookeeper(line: str) -> CanonicalEvent | None:
    m = _ZK.match(line)
    if not m:
        return None
    ts_raw, level, thread, content = m.groups()
    ts = datetime.strptime(ts_raw, "%Y-%m-%d %H:%M:%S,%f").replace(tzinfo=UTC)
    component = thread.rsplit(":", 1)[-1].split("@")[0]
    return CanonicalEvent(
        timestamp=ts,
        source="loghub:Zookeeper",
        service=component,
        severity=Severity.parse(level),
        message=content,
        attributes={"thread": thread},
    )


PARSERS: dict[str, Parser] = {"HDFS": _hdfs, "BGL": _bgl, "Spark": _spark, "Zookeeper": _zookeeper}


def load_hdfs_labels(path: str | Path) -> dict[str, bool]:
    """HDFS ``anomaly_label.csv`` (BlockId,Label) -> {block_id: is_anomaly}."""
    with open(path, newline="") as fh:
        return {row["BlockId"]: row["Label"].strip().lower() == "anomaly" for row in csv.DictReader(fh)}


class LogHubSource(IngestionSource):
    name = "loghub"
    description = "LogHub datasets: HDFS, BGL, Spark, Zookeeper"

    def parse_lines(self, lines: Iterable[str], **options: object) -> IngestResult:
        dataset = str(options.get("dataset", "HDFS"))
        if dataset not in PARSERS:
            raise ValueError(f"unsupported LogHub dataset {dataset!r}; choose from {sorted(PARSERS)}")
        parser = PARSERS[dataset]
        labels = options.get("labels") or {}
        assert isinstance(labels, dict)
        file_name = str(options.get("file_name") or f"{dataset}.log")
        limit = int(options.get("limit") or 0)  # type: ignore[call-overload]
        result = IngestResult()
        for lineno, raw in enumerate(lines, start=1):
            if limit and len(result.events) >= limit:
                break
            line = raw.rstrip("\n")
            if not line:
                continue
            event = parser(line)
            if event is None:
                result.quarantined.append(
                    QuarantinedRecord(
                        source=f"loghub:{dataset}",
                        reason="line does not match format",
                        raw=line[:2000],
                        line=lineno,
                    )
                )
                continue
            if event.request_id and event.request_id in labels:
                event.anomaly_label = bool(labels[event.request_id])
            event.event_type = EventType.SYSTEM
            event.provenance = DatasetProvenance(
                dataset=f"LogHub/{dataset}",
                license=LOGHUB_LICENSE,
                url=LOGHUB_URL,
                file=file_name,
                line=lineno,
            )
            event.raw_ref = f"loghub:{dataset}:{file_name}:{lineno}"
            event.event_id = event.fingerprint()
            result.events.append(event)
        return result
