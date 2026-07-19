from __future__ import annotations

import gzip
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

import numpy as np
import pandas as pd


SUPPORTED_CAPTURE_EXTENSIONS = {".pcap", ".pcapng"}


class TrafficPipelineError(Exception):
    """Raised when capture processing cannot continue."""


def detect_file_type(path: str | Path) -> str:
    path = Path(path)
    name = path.name.lower()

    if name.endswith(".pcapng"):
        return "pcapng"
    if name.endswith(".pcap"):
        return "pcap"
    if name.endswith(".tar.gz"):
        return "tar.gz"
    if name.endswith(".tgz"):
        return "tgz"
    if name.endswith(".gz"):
        return "gz"

    raise TrafficPipelineError(f"Unsupported file format: {path}")


def get_tshark_cmd() -> str:
    configured = os.environ.get("TSHARK_PATH")
    if configured:
        return configured

    detected = shutil.which("tshark")
    if detected:
        return detected

    windows_default = Path(r"C:\Program Files\Wireshark\tshark.exe")
    if windows_default.exists():
        return str(windows_default)

    raise TrafficPipelineError(
        "TShark was not found. Install Wireshark/TShark or set TSHARK_PATH."
    )


def extract_capture_files(input_path: str | Path, work_dir: str | Path) -> List[Path]:
    input_path = Path(input_path)
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    file_type = detect_file_type(input_path)

    if file_type in {"pcap", "pcapng"}:
        return [input_path]

    extracted_files: List[Path] = []

    if file_type in {"tar.gz", "tgz"}:
        with tarfile.open(input_path, "r:gz") as tar:
            tar.extractall(work_dir)

        for path in work_dir.rglob("*"):
            if path.is_file() and path.suffix.lower() in SUPPORTED_CAPTURE_EXTENSIONS:
                extracted_files.append(path)

        if not extracted_files:
            raise TrafficPipelineError(f"No .pcap/.pcapng files found in {input_path}.")

        return sorted(extracted_files)

    if file_type == "gz":
        output_path = work_dir / input_path.stem

        with gzip.open(input_path, "rb") as source, open(output_path, "wb") as target:
            shutil.copyfileobj(source, target)

        if output_path.suffix.lower() not in SUPPORTED_CAPTURE_EXTENSIONS:
            raise TrafficPipelineError(
                f"{input_path} was unpacked to {output_path}, but it is not a capture file."
            )

        return [output_path]

    raise TrafficPipelineError(f"Could not process file: {input_path}")


def pcap_to_packets_df(capture_path: str | Path) -> pd.DataFrame:
    capture_path = Path(capture_path)

    fields = [
        "frame.number",
        "frame.time_epoch",
        "frame.len",
        "_ws.col.Protocol",
        "frame.protocols",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "ip.proto",
        "ipv6.nxt",
        "ip.ttl",
        "ipv6.hlim",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
        "tcp.len",
        "udp.length",
        "tcp.flags",
    ]

    cmd = [get_tshark_cmd(), "-r", str(capture_path), "-T", "fields"]
    for field in fields:
        cmd.extend(["-e", field])

    cmd.extend(["-E", "header=y", "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=f"])

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=True,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.CalledProcessError as exc:
        raise TrafficPipelineError(
            f"TShark failed while reading {capture_path}\n{exc.stderr}"
        ) from exc

    if not result.stdout.strip():
        raise TrafficPipelineError(f"TShark returned no rows for {capture_path}")

    df = pd.read_csv(io.StringIO(result.stdout))

    rename_map = {
        "frame.number": "packet_number",
        "frame.time_epoch": "timestamp",
        "frame.len": "frame_len",
        "_ws.col.Protocol": "ws_protocol",
        "frame.protocols": "frame_protocols",
        "ip.src": "ip_src",
        "ip.dst": "ip_dst",
        "ipv6.src": "ipv6_src",
        "ipv6.dst": "ipv6_dst",
        "ip.proto": "ip_proto",
        "ipv6.nxt": "ipv6_next_header",
        "ip.ttl": "ip_ttl",
        "ipv6.hlim": "ipv6_hlim",
        "tcp.srcport": "tcp_srcport",
        "tcp.dstport": "tcp_dstport",
        "udp.srcport": "udp_srcport",
        "udp.dstport": "udp_dstport",
        "tcp.len": "tcp_len",
        "udp.length": "udp_length",
        "tcp.flags": "tcp_flags",
    }
    df = df.rename(columns=rename_map)

    return normalize_packets_df(df, source_file=str(capture_path))


def normalize_packets_df(df: pd.DataFrame, source_file: Optional[str] = None) -> pd.DataFrame:
    df = df.copy()

    if source_file is not None:
        df["source_file"] = source_file

    df["src_ip"] = df.get("ip_src")
    df["dst_ip"] = df.get("ip_dst")

    if "ipv6_src" in df.columns:
        df["src_ip"] = df["src_ip"].fillna(df["ipv6_src"])
    if "ipv6_dst" in df.columns:
        df["dst_ip"] = df["dst_ip"].fillna(df["ipv6_dst"])

    df["transport"] = pd.NA
    tcp_mask = df.get("tcp_srcport").notna() | df.get("tcp_dstport").notna()
    udp_mask = df.get("udp_srcport").notna() | df.get("udp_dstport").notna()

    df.loc[tcp_mask, "transport"] = "TCP"
    df.loc[udp_mask, "transport"] = "UDP"

    df["src_port"] = df.get("tcp_srcport")
    df["dst_port"] = df.get("tcp_dstport")

    if "udp_srcport" in df.columns:
        df["src_port"] = df["src_port"].fillna(df["udp_srcport"])
    if "udp_dstport" in df.columns:
        df["dst_port"] = df["dst_port"].fillna(df["udp_dstport"])

    numeric_columns = [
        "packet_number",
        "timestamp",
        "frame_len",
        "ip_proto",
        "ipv6_next_header",
        "ip_ttl",
        "ipv6_hlim",
        "tcp_srcport",
        "tcp_dstport",
        "udp_srcport",
        "udp_dstport",
        "src_port",
        "dst_port",
        "tcp_len",
        "udp_length",
    ]

    for col in numeric_columns:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")

    df["has_ip"] = df["src_ip"].notna() & df["dst_ip"].notna()
    df["has_l4"] = df["transport"].notna() & df["src_port"].notna() & df["dst_port"].notna()

    return df.sort_values(["timestamp", "packet_number"], na_position="last").reset_index(drop=True)


def make_bidirectional_flow_key(
    src_ip: str,
    dst_ip: str,
    src_port: int | float,
    dst_port: int | float,
    transport: str,
) -> Tuple[str, str, int, int, str]:
    left = (str(src_ip), int(src_port))
    right = (str(dst_ip), int(dst_port))

    if left <= right:
        return (left[0], right[0], left[1], right[1], str(transport))
    return (right[0], left[0], right[1], left[1], str(transport))


def assign_flow_ids(
    packets_df: pd.DataFrame,
    tcp_timeout_sec: float = 300.0,
    udp_timeout_sec: float = 30.0,
) -> pd.DataFrame:
    df = packets_df.copy()

    df["flow_key"] = pd.NA
    df["flow_id"] = pd.NA
    df["direction"] = pd.NA

    valid_mask = df["has_ip"] & df["has_l4"]
    df_valid = df.loc[valid_mask].copy()

    flow_keys = []
    directions = []

    for row in df_valid.itertuples(index=False):
        key = make_bidirectional_flow_key(
            src_ip=row.src_ip,
            dst_ip=row.dst_ip,
            src_port=row.src_port,
            dst_port=row.dst_port,
            transport=row.transport,
        )
        flow_keys.append(key)

        canonical_left = (key[0], key[2])
        packet_left = (str(row.src_ip), int(row.src_port))
        directions.append("fwd" if packet_left == canonical_left else "rev")

    df.loc[df_valid.index, "flow_key"] = pd.Series(flow_keys, index=df_valid.index, dtype="object")
    df.loc[df_valid.index, "direction"] = pd.Series(directions, index=df_valid.index, dtype="object")

    next_flow_number = 0
    for flow_key, group_idx in df.loc[valid_mask].groupby("flow_key", sort=False).groups.items():
        group = df.loc[group_idx].sort_values(["timestamp", "packet_number"])
        prev_ts: Optional[float] = None

        for idx, row in group.iterrows():
            current_ts = row["timestamp"]
            timeout = tcp_timeout_sec if row["transport"] == "TCP" else udp_timeout_sec

            if prev_ts is None or pd.isna(prev_ts) or pd.isna(current_ts) or current_ts - prev_ts > timeout:
                next_flow_number += 1

            df.at[idx, "flow_id"] = f"flow_{next_flow_number}"
            prev_ts = current_ts

    df.loc[df["flow_id"].isna(), "flow_id"] = "no_flow"
    return df


def aggregate_flow_features(flows_df: pd.DataFrame) -> pd.DataFrame:
    df = flows_df.copy()
    df = df[df["flow_id"] != "no_flow"].copy()

    if df.empty:
        return pd.DataFrame()

    df = df.sort_values(["flow_id", "timestamp", "packet_number"]).reset_index(drop=True)
    df["iat"] = df.groupby("flow_id")["timestamp"].diff()
    df["iat_dir"] = df.groupby(["flow_id", "direction"])["timestamp"].diff()

    for col in ["frame_len", "tcp_len", "udp_length"]:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")

    if "tcp_flags" in df.columns:
        def parse_tcp_flags(value):
            if pd.isna(value):
                return np.nan
            if isinstance(value, (int, float, np.integer, np.floating)):
                return int(value)
            text = str(value).strip()
            if not text:
                return np.nan
            try:
                if text.lower().startswith("0x"):
                    return int(text, 16)
                return int(float(text))
            except Exception:
                return np.nan

        df["tcp_flags_num"] = df["tcp_flags"].apply(parse_tcp_flags)
    else:
        df["tcp_flags_num"] = np.nan

    tcp_flags = {"fin": 0x01, "syn": 0x02, "rst": 0x04, "psh": 0x08, "ack": 0x10, "urg": 0x20}

    def safe_mean(series: pd.Series):
        series = series.dropna()
        return series.mean() if not series.empty else np.nan

    def safe_std(series: pd.Series):
        series = series.dropna()
        return series.std() if not series.empty else np.nan

    def safe_min(series: pd.Series):
        series = series.dropna()
        return series.min() if not series.empty else np.nan

    def safe_max(series: pd.Series):
        series = series.dropna()
        return series.max() if not series.empty else np.nan

    def safe_median(series: pd.Series):
        series = series.dropna()
        return series.median() if not series.empty else np.nan

    def safe_quantile(series: pd.Series, q: float):
        series = series.dropna()
        return series.quantile(q) if not series.empty else np.nan

    def safe_sum(series: pd.Series):
        series = series.dropna()
        return series.sum() if not series.empty else 0.0

    def safe_ratio(a, b):
        if b is None or pd.isna(b) or b == 0:
            return np.nan
        return a / b

    def coeff_var(std_val, mean_val):
        if mean_val is None or pd.isna(mean_val) or mean_val == 0 or pd.isna(std_val):
            return np.nan
        return std_val / mean_val

    rows = []

    for flow_id, group in df.groupby("flow_id", sort=False):
        group = group.sort_values(["timestamp", "packet_number"]).reset_index(drop=True)
        row0 = group.iloc[0]

        timestamps = group["timestamp"].dropna()
        start_time = timestamps.min() if not timestamps.empty else np.nan
        end_time = timestamps.max() if not timestamps.empty else np.nan
        duration = end_time - start_time if pd.notna(start_time) and pd.notna(end_time) else np.nan

        packet_count = len(group)
        total_bytes = safe_sum(group["frame_len"])
        iat = group["iat"].dropna()
        packet_lengths = group["frame_len"].dropna()

        fwd_group = group[group["direction"] == "fwd"].copy()
        rev_group = group[group["direction"] == "rev"].copy()

        fwd_packets = len(fwd_group)
        rev_packets = len(rev_group)
        fwd_bytes = safe_sum(fwd_group["frame_len"])
        rev_bytes = safe_sum(rev_group["frame_len"])

        packet_len_mean = safe_mean(packet_lengths)
        packet_len_std = safe_std(packet_lengths)
        iat_mean = safe_mean(iat)
        iat_std = safe_std(iat)

        directions = group["direction"].fillna("unknown").tolist()
        direction_switch_count = sum(
            1 for idx in range(1, len(directions)) if directions[idx] != directions[idx - 1]
        )

        tcp_group = group[group["transport"] == "TCP"].copy()
        tcp_count = len(tcp_group)
        if tcp_count > 0:
            flags = tcp_group["tcp_flags_num"].dropna()
            flag_ratios = {
                f"tcp_{name}_ratio": safe_ratio(((flags.astype("Int64") & mask) > 0).sum(), tcp_count)
                if not flags.empty else np.nan
                for name, mask in tcp_flags.items()
            }
            tcp_payload = tcp_group["tcp_len"].dropna()
            tcp_payload_len_mean = safe_mean(tcp_payload)
            tcp_payload_len_std = safe_std(tcp_payload)
            tcp_zero_payload_ratio = safe_ratio((tcp_payload == 0).sum(), len(tcp_payload)) if len(tcp_payload) else np.nan
        else:
            flag_ratios = {f"tcp_{name}_ratio": np.nan for name in tcp_flags}
            tcp_payload_len_mean = np.nan
            tcp_payload_len_std = np.nan
            tcp_zero_payload_ratio = np.nan

        udp_group = group[group["transport"] == "UDP"].copy()
        udp_lengths = udp_group["udp_length"].dropna()
        if len(udp_lengths) > 0:
            udp_most_common_len_freq = udp_lengths.value_counts(normalize=True).iloc[0]
            udp_small_ratio = safe_ratio((udp_lengths <= 64).sum(), len(udp_lengths))
        else:
            udp_most_common_len_freq = np.nan
            udp_small_ratio = np.nan

        rows.append({
            "flow_id": flow_id,
            "source_file": row0.get("source_file"),
            "src_ip_canonical": row0["flow_key"][0] if isinstance(row0["flow_key"], tuple) else pd.NA,
            "dst_ip_canonical": row0["flow_key"][1] if isinstance(row0["flow_key"], tuple) else pd.NA,
            "src_port_canonical": row0["flow_key"][2] if isinstance(row0["flow_key"], tuple) else pd.NA,
            "dst_port_canonical": row0["flow_key"][3] if isinstance(row0["flow_key"], tuple) else pd.NA,
            "transport": row0["transport"],
            "transport_is_tcp": int(row0["transport"] == "TCP"),
            "transport_is_udp": int(row0["transport"] == "UDP"),
            "ws_protocol_first": row0.get("ws_protocol"),
            "frame_protocols_first": row0.get("frame_protocols"),
            "packet_count": packet_count,
            "total_bytes": total_bytes,
            "duration_sec": duration,
            "bytes_per_sec": safe_ratio(total_bytes, duration) if pd.notna(duration) and duration > 0 else np.nan,
            "packets_per_sec": safe_ratio(packet_count, duration) if pd.notna(duration) and duration > 0 else np.nan,
            "avg_bytes_per_packet": safe_ratio(total_bytes, packet_count),
            "packet_len_mean": packet_len_mean,
            "packet_len_std": packet_len_std,
            "packet_len_min": safe_min(packet_lengths),
            "packet_len_max": safe_max(packet_lengths),
            "packet_len_median": safe_median(packet_lengths),
            "packet_len_q10": safe_quantile(packet_lengths, 0.10),
            "packet_len_q25": safe_quantile(packet_lengths, 0.25),
            "packet_len_q75": safe_quantile(packet_lengths, 0.75),
            "packet_len_q90": safe_quantile(packet_lengths, 0.90),
            "packet_len_iqr": safe_quantile(packet_lengths, 0.75) - safe_quantile(packet_lengths, 0.25)
            if pd.notna(safe_quantile(packet_lengths, 0.75)) and pd.notna(safe_quantile(packet_lengths, 0.25)) else np.nan,
            "packet_len_cv": coeff_var(packet_len_std, packet_len_mean),
            "small_pkt_ratio": safe_ratio((packet_lengths < 128).sum(), packet_count),
            "medium_pkt_ratio": safe_ratio(((packet_lengths >= 128) & (packet_lengths <= 512)).sum(), packet_count),
            "large_pkt_ratio": safe_ratio((packet_lengths > 512).sum(), packet_count),
            "mtu_like_ratio": safe_ratio((packet_lengths >= 1300).sum(), packet_count),
            "iat_mean": iat_mean,
            "iat_std": iat_std,
            "iat_min": safe_min(iat),
            "iat_max": safe_max(iat),
            "iat_median": safe_median(iat),
            "iat_q25": safe_quantile(iat, 0.25),
            "iat_q75": safe_quantile(iat, 0.75),
            "iat_q90": safe_quantile(iat, 0.90),
            "iat_iqr": safe_quantile(iat, 0.75) - safe_quantile(iat, 0.25)
            if pd.notna(safe_quantile(iat, 0.75)) and pd.notna(safe_quantile(iat, 0.25)) else np.nan,
            "iat_cv": coeff_var(iat_std, iat_mean),
            "burst_pkt_ratio": safe_ratio((iat < 0.01).sum(), len(iat)) if len(iat) > 0 else np.nan,
            "short_gap_ratio": safe_ratio((iat < 0.1).sum(), len(iat)) if len(iat) > 0 else np.nan,
            "long_gap_ratio": safe_ratio((iat > 1.0).sum(), len(iat)) if len(iat) > 0 else np.nan,
            "max_idle_gap": safe_max(iat),
            "fwd_packets": fwd_packets,
            "rev_packets": rev_packets,
            "fwd_bytes": fwd_bytes,
            "rev_bytes": rev_bytes,
            "fwd_rev_packet_ratio": safe_ratio(fwd_packets, rev_packets),
            "fwd_rev_byte_ratio": safe_ratio(fwd_bytes, rev_bytes),
            "dominant_direction_ratio": max(fwd_bytes, rev_bytes) / total_bytes
            if pd.notna(total_bytes) and total_bytes > 0 else np.nan,
            "direction_switch_count": direction_switch_count,
            "direction_switch_rate": safe_ratio(direction_switch_count, max(packet_count - 1, 1)),
            "fwd_len_mean": safe_mean(fwd_group["frame_len"].dropna()),
            "fwd_len_std": safe_std(fwd_group["frame_len"].dropna()),
            "rev_len_mean": safe_mean(rev_group["frame_len"].dropna()),
            "rev_len_std": safe_std(rev_group["frame_len"].dropna()),
            "fwd_iat_mean": safe_mean(fwd_group["iat_dir"].dropna()),
            "fwd_iat_std": safe_std(fwd_group["iat_dir"].dropna()),
            "rev_iat_mean": safe_mean(rev_group["iat_dir"].dropna()),
            "rev_iat_std": safe_std(rev_group["iat_dir"].dropna()),
            "fwd_bytes_per_sec": safe_ratio(fwd_bytes, duration) if pd.notna(duration) and duration > 0 else np.nan,
            "rev_bytes_per_sec": safe_ratio(rev_bytes, duration) if pd.notna(duration) and duration > 0 else np.nan,
            "fwd_packets_per_sec": safe_ratio(fwd_packets, duration) if pd.notna(duration) and duration > 0 else np.nan,
            "rev_packets_per_sec": safe_ratio(rev_packets, duration) if pd.notna(duration) and duration > 0 else np.nan,
            **flag_ratios,
            "tcp_payload_len_mean": tcp_payload_len_mean,
            "tcp_payload_len_std": tcp_payload_len_std,
            "tcp_zero_payload_ratio": tcp_zero_payload_ratio,
            "udp_len_mean": safe_mean(udp_lengths),
            "udp_len_std": safe_std(udp_lengths),
            "udp_len_min": safe_min(udp_lengths),
            "udp_len_max": safe_max(udp_lengths),
            "udp_small_ratio": udp_small_ratio,
            "udp_most_common_len_freq": udp_most_common_len_freq,
        })

    return pd.DataFrame(rows)


def load_and_build_flows(
    input_path: str | Path,
    tcp_timeout_sec: float = 300.0,
    udp_timeout_sec: float = 30.0,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    input_path = Path(input_path)

    with tempfile.TemporaryDirectory(prefix="traffic_pipeline_") as tmp_dir:
        capture_files = extract_capture_files(input_path, tmp_dir)
        packet_dfs = [pcap_to_packets_df(capture_file) for capture_file in capture_files]

        if not packet_dfs:
            raise TrafficPipelineError("No packet dataframes were produced from the input capture.")

        packets_df = pd.concat(packet_dfs, ignore_index=True)
        packets_df = packets_df.sort_values(["timestamp", "packet_number"], na_position="last").reset_index(drop=True)
        flows_df = assign_flow_ids(packets_df, tcp_timeout_sec=tcp_timeout_sec, udp_timeout_sec=udp_timeout_sec)
        flow_features_df = aggregate_flow_features(flows_df)

        return packets_df, flows_df, flow_features_df
