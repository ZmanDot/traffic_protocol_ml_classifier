# Experiment Summary

## Dataset

The protocol-classification experiment used flow-level objects extracted from network captures. Four protocol classes were included.

| Class | Number of flows |
|---|---:|
| DNS | 740 |
| HTTP | 1000 |
| QUIC | 1130 |
| TLS | 1369 |
| Total | 4239 |

The train/test split was stratified and grouped by source PCAP file to avoid placing flows from the same capture in both partitions.

| Class | Train flows | Test flows |
|---|---:|---:|
| DNS | 294 | 446 |
| HTTP | 420 | 580 |
| QUIC | 836 | 294 |
| TLS | 796 | 573 |
| Total | 2346 | 1893 |

## Feature Groups

The feature set describes network flows without payload inspection. It includes:

- Packet counts, byte counts, duration, and transfer rates
- Packet length statistics and quantiles
- Inter-arrival time statistics
- Burst and idle-gap ratios
- Forward/reverse direction statistics
- TCP flag ratios and payload-length metadata
- UDP length statistics
- Transport one-hot features

## Cross-Validation Results

| Model | Accuracy | Macro F1 | Accuracy std | Macro F1 std |
|---|---:|---:|---:|---:|
| Logistic Regression | 0.8478 | 0.7397 | 0.0766 | 0.0413 |
| CatBoost | 0.7996 | 0.7092 | 0.1203 | 0.0615 |
| Random Forest | 0.7930 | 0.7003 | 0.1298 | 0.0640 |

Logistic Regression had the strongest cross-validation Macro F1 and was selected for holdout evaluation.

## Holdout Results

| Metric | Value |
|---|---:|
| Accuracy | 0.9287 |
| Macro F1 | 0.9345 |
| Weighted F1 | 0.9287 |

| Class | Precision | Recall | F1-score | Support |
|---|---:|---:|---:|---:|
| DNS | 0.98 | 0.97 | 0.97 | 446 |
| HTTP | 0.92 | 0.89 | 0.90 | 580 |
| QUIC | 0.95 | 0.96 | 0.96 | 294 |
| TLS | 0.89 | 0.92 | 0.91 | 573 |

## Confusion Matrix

Rows are true classes, columns are predicted classes.

| True / Predicted | DNS | HTTP | QUIC | TLS |
|---|---:|---:|---:|---:|
| DNS | 432 | 0 | 14 | 0 |
| HTTP | 0 | 518 | 0 | 62 |
| QUIC | 11 | 0 | 283 | 0 |
| TLS | 0 | 47 | 1 | 525 |

The most frequent confusion was between HTTP and TLS. A smaller number of errors occurred between DNS and QUIC, likely because both protocols use UDP and some short QUIC flows can resemble DNS exchanges statistically.

