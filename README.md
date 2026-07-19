# Flow-Based Network Protocol Classification

This repository contains a privacy-preserving machine learning pipeline for classifying network protocols from PCAP traffic captures. The project focuses on flow-level statistical features and does not inspect packet payloads.

The code is based on the protocol-classification part of my graduation thesis. The original traffic captures are not included because they may contain confidential network information; only source code, reproducible processing steps, and aggregated experiment results are published.

## Problem

Encrypted traffic and dynamic port usage make payload-based and port-based classification less reliable. This project explores whether network protocols can be identified from metadata and flow behavior alone: packet sizes, timing, direction changes, transport-layer properties, and burst/gap patterns.

The target classes in the reported experiment are:

- DNS
- HTTP
- TLS
- QUIC

## What The Pipeline Does

1. Reads `.pcap`, `.pcapng`, `.gz`, `.tgz`, and `.tar.gz` capture files through TShark.
2. Normalizes packet-level metadata into a pandas dataframe.
3. Builds bidirectional TCP/UDP flows using canonical 5-tuple keys and flow timeouts.
4. Extracts statistical flow features without payload inspection.
5. Trains and compares Logistic Regression, Random Forest, and optionally CatBoost.
6. Uses stratified group splitting by source capture file to reduce leakage between train and test sets.
7. Saves model artifacts and evaluation metadata.

## Repository Structure

```text
.
├── README.md
├── data/
│   └── .gitkeep
├── docs/
│   └── experiment_summary.md
├── results/
│   ├── classification_report.csv
│   ├── confusion_matrix.csv
│   ├── cv_results.csv
│   └── holdout_metrics.json
├── src/
│   └── protocol_traffic_classifier/
│       ├── __init__.py
│       ├── pcap_to_pandas.py
│       └── train_protocol_model.py
├── trained_models/
│   └── .gitkeep
├── pyproject.toml
└── requirements.txt
```

## Installation

Install TShark first. On macOS it is included with Wireshark; on Linux it is usually available as `tshark`.

Then install Python dependencies:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

If TShark is not on `PATH`, set:

```bash
export TSHARK_PATH="/path/to/tshark"
```

## Usage

Place local capture files under `data/raw/`. File names can be used as labels, for example:

```text
data/raw/dns_01.pcapng
data/raw/http_01.pcapng
data/raw/tls_01.pcapng
data/raw/quic_01.pcapng
```

Train the classifier:

```bash
python -m protocol_traffic_classifier.train_protocol_model \
  --data-dir data/raw \
  --output-dir trained_models \
  --label-mode filename
```

Available label modes:

- `filename`: infer the label from the first meaningful token in the file name.
- `ws_protocol`: use Wireshark protocol labels extracted by TShark.
- `hybrid`: use file names first, then fall back to Wireshark labels.

## Reported Results

The reported experiment used 4,239 flow objects across four classes. The best model by cross-validation Macro F1 was Logistic Regression.

Holdout metrics:

| Metric | Value |
|---|---:|
| Accuracy | 0.9287 |
| Macro F1 | 0.9345 |
| Weighted F1 | 0.9287 |

Per-class results:

| Class | Precision | Recall | F1-score | Support |
|---|---:|---:|---:|---:|
| DNS | 0.98 | 0.97 | 0.97 | 446 |
| HTTP | 0.92 | 0.89 | 0.90 | 580 |
| QUIC | 0.95 | 0.96 | 0.96 | 294 |
| TLS | 0.89 | 0.92 | 0.91 | 573 |

The main errors were between HTTP and TLS, which is expected because both classes represent web traffic and can have similar flow-level statistics.

## Privacy Notes

The repository intentionally excludes:

- Raw PCAP/PCAPNG captures
- Intermediate packet-level dataframes
- Trained model files produced from private captures
- Any data containing IP addresses, ports, timestamps, or host identifiers

Only aggregated metrics are included.

## Limitations

The reported metrics were obtained on a controlled dataset and should not be interpreted as guaranteed performance on arbitrary networks. Generalization may depend on capture environment, traffic mix, labeling quality, and protocol implementations.

