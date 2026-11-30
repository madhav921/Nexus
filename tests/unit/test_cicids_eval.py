from __future__ import annotations

import json
from pathlib import Path

from nexus.cli import main
from nexus.evaluation.cicids import evaluate_files
from nexus.ingestion.network import CICIDS2017Source

HEADER = (
    "Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Flow Duration,"
    " Total Fwd Packets, Total Backward Packets, RST Flag Count, Label"
)


def _csv(tmp_path: Path) -> Path:
    rows = [HEADER]
    # port scan: one external source probing 120 ports, no replies or resets
    for i in range(120):
        bwd, rst = (0, 0) if i % 2 else (1, 1)
        rows.append(
            f"s{i},172.16.0.1,4000{i % 10},192.168.10.50,{i + 1},6,07/07/2017 14:01:{i % 60:02d},50,1,{bwd},{rst},PortScan"
        )
    # DoS flood on a single port with replies: no detector covers it, must show up as missed
    for i in range(40):
        rows.append(
            f"d{i},172.16.0.1,5{i:04d},192.168.10.50,80,6,07/07/2017 14:02:{i:02d},900,20,18,0,DoS Hulk"
        )
    # benign web traffic from many clients
    for i in range(60):
        rows.append(
            f"b{i},192.168.10.{i % 20 + 2},6{i:04d},192.168.10.3,443,6,07/07/2017 14:03:{i:02d},700,8,7,0,BENIGN"
        )
    rows.append("bad,row,with,too,few,columns")
    p = tmp_path / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
    p.write_text("\n".join(rows) + "\n")
    return p


def test_cic_conn_state_is_approximated_from_counters():
    r = CICIDS2017Source().parse_lines(
        [
            HEADER,
            "a,1.1.1.1,1,2.2.2.2,2,6,07/07/2017 14:00,1,1,0,0,PortScan",
            "b,1.1.1.1,1,2.2.2.2,3,6,07/07/2017 14:00,1,1,1,1,PortScan",
            "c,1.1.1.1,1,2.2.2.2,4,6,07/07/2017 14:00,1,5,5,0,BENIGN",
        ]
    )
    assert [e.attributes["conn_state"] for e in r.events] == ["S0", "REJ", "SF"]
    assert all(e.attributes["conn_state_derived"] for e in r.events)


def test_flow_level_metrics_on_labelled_flows(tmp_path: Path):
    report = evaluate_files([_csv(tmp_path)], window_minutes=5)
    o = report["overall"]
    assert o["flows"] == 220 and o["quarantined"] == 1
    assert o["per_label"]["PortScan"]["flag_rate"] == 1.0
    assert o["per_label"]["BENIGN"]["flagged"] == 0 and o["false_positive_rate"] == 0.0
    # the scan detector flags every flow from the scanning source in the window, including the DoS flows
    # (same source); that is reported as-is rather than tuned away
    assert o["confusion"]["tp"] == 160 and o["confusion"]["fp"] == 0
    assert o["precision"] == 1.0 and o["recall"] == 1.0
    assert o["finding_kinds"] == {"port_scan": 1}


def test_dos_only_traffic_is_reported_as_missed(tmp_path: Path):
    p = tmp_path / "dos.csv"
    rows = [HEADER] + [
        f"d{i},172.16.0.9,5{i:04d},192.168.10.50,80,6,05/07/2017 10:00:{i:02d},900,20,18,0,DoS Hulk"
        for i in range(30)
    ]
    p.write_text("\n".join(rows) + "\n")
    o = evaluate_files([p])["overall"]
    assert o["recall"] == 0.0 and o["per_label"]["DoS Hulk"]["flagged"] == 0 and o["precision"] is None


def test_cli_eval_cicids_writes_reports(tmp_path: Path, capsys):
    out = tmp_path / "out"
    assert main(["eval-cicids", str(_csv(tmp_path)), "--out", str(out), "--window-minutes", "10"]) == 0
    assert "| PortScan | 120 | 120 | 1.0 |" in capsys.readouterr().out
    data = json.loads((out / "cicids2017.json").read_text())
    assert data["window_minutes"] == 10 and data["dataset"] == "CIC-IDS2017"
    assert main(["eval-cicids", str(tmp_path / "missing.csv")]) == 2
