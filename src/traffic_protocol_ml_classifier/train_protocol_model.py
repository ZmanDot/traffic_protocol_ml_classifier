from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import StratifiedGroupKFold, cross_validate
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler

from .pcap_to_pandas import TrafficPipelineError, load_and_build_flows


RANDOM_STATE = 42
SUPPORTED_EXTENSIONS = (".pcap", ".pcapng", ".gz", ".tgz", ".tar.gz")


def list_capture_files(data_dir: Path) -> List[Path]:
    return sorted(
        path
        for path in data_dir.rglob("*")
        if path.is_file() and path.name.lower().endswith(SUPPORTED_EXTENSIONS)
    )


def infer_label_from_filename(path: Path) -> Optional[str]:
    stem = path.name.lower()
    for ext in [".tar.gz", ".pcapng", ".pcap", ".tgz", ".gz"]:
        if stem.endswith(ext):
            stem = stem[: -len(ext)]
            break

    stem = re.sub(r"[^a-z0-9]+", "_", stem).strip("_")
    parts = [part for part in stem.split("_") if part]
    return parts[0] if parts else None


def normalize_ws_label(value: object) -> Optional[str]:
    if pd.isna(value):
        return None

    text = str(value).strip().lower()
    if not text or text == "none":
        return None

    replacements = {
        "wireguard": "wireguard",
        "quic": "quic",
        "dns": "dns",
        "tls": "tls",
        "ssl": "tls",
        "http2": "http2",
        "http/2": "http2",
        "http": "http",
        "ssh": "ssh",
        "openvpn": "openvpn",
        "bittorrent": "bittorrent",
    }
    return replacements.get(text, text)


def choose_flow_label(
    flow_features_df: pd.DataFrame,
    file_path: Path,
    label_mode: str = "filename",
) -> pd.DataFrame:
    df = flow_features_df.copy()

    if label_mode == "filename":
        df["label"] = infer_label_from_filename(file_path)
    elif label_mode == "ws_protocol":
        df["label"] = df["ws_protocol_first"].apply(normalize_ws_label)
    elif label_mode == "hybrid":
        file_label = infer_label_from_filename(file_path)
        df["label"] = file_label
        if file_label is None:
            df["label"] = df["ws_protocol_first"].apply(normalize_ws_label)
    else:
        raise ValueError(f"Unknown label_mode: {label_mode}")

    return df


def build_dataset(
    data_dir: Path,
    label_mode: str = "filename",
    min_packets_per_flow: int = 3,
) -> pd.DataFrame:
    files = list_capture_files(data_dir)
    if not files:
        raise FileNotFoundError(f"No capture files were found in {data_dir}")

    rows = []
    for file_path in files:
        print(f"[INFO] Processing {file_path}")
        try:
            _, _, flow_features_df = load_and_build_flows(file_path)
        except TrafficPipelineError as exc:
            print(f"[WARN] Skipped {file_path}: {exc}")
            continue
        except Exception as exc:
            print(f"[WARN] Unexpected error in {file_path}: {exc}")
            continue

        if flow_features_df.empty:
            print(f"[WARN] No flows in {file_path}")
            continue

        flow_features_df = choose_flow_label(flow_features_df, file_path=file_path, label_mode=label_mode)
        flow_features_df["capture_file"] = str(file_path)

        if "packet_count" in flow_features_df.columns:
            flow_features_df = flow_features_df[flow_features_df["packet_count"] >= min_packets_per_flow].copy()

        flow_features_df = flow_features_df[flow_features_df["label"].notna()].copy()
        if flow_features_df.empty:
            print(f"[WARN] No labeled flows after filtering in {file_path}")
            continue

        rows.append(flow_features_df)

    if not rows:
        raise RuntimeError("No labeled flow rows could be built from the provided captures.")

    return pd.concat(rows, ignore_index=True)


def get_feature_columns(df: pd.DataFrame) -> List[str]:
    exclude_cols = {
        "flow_id",
        "source_file",
        "capture_file",
        "label",
        "transport",
        "src_ip_canonical",
        "dst_ip_canonical",
        "src_port_canonical",
        "dst_port_canonical",
        "ws_protocol_first",
        "frame_protocols_first",
    }

    numeric_features = []
    dropped_all_nan = []

    for col in df.columns:
        if col in exclude_cols or not pd.api.types.is_numeric_dtype(df[col]):
            continue
        if df[col].notna().sum() == 0:
            dropped_all_nan.append(col)
            continue
        numeric_features.append(col)

    if dropped_all_nan:
        print(f"[INFO] Dropped all-NaN features: {dropped_all_nan}")

    return sorted(numeric_features)


def build_models() -> Dict[str, object]:
    models: Dict[str, object] = {
        "logreg": LogisticRegression(max_iter=2000, class_weight="balanced", random_state=RANDOM_STATE),
        "random_forest": RandomForestClassifier(
            n_estimators=300,
            max_depth=12,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        ),
    }

    try:
        from catboost import CatBoostClassifier

        models["catboost"] = CatBoostClassifier(
            iterations=500,
            depth=6,
            learning_rate=0.05,
            loss_function="MultiClass",
            eval_metric="TotalF1",
            random_seed=RANDOM_STATE,
            verbose=False,
        )
    except Exception:
        print("[INFO] CatBoost is not installed; skipping it.")

    return models


def build_pipeline(model, numeric_features: List[str]) -> Pipeline:
    preprocessor = ColumnTransformer(
        transformers=[
            (
                "num",
                Pipeline(
                    steps=[
                        ("imputer", SimpleImputer(strategy="median")),
                        ("scaler", StandardScaler()),
                    ]
                ),
                numeric_features,
            )
        ],
        remainder="drop",
    )

    return Pipeline(steps=[("preprocessor", preprocessor), ("model", model)])


def evaluate_models_cv(
    X: pd.DataFrame,
    y: np.ndarray,
    groups: pd.Series,
    models: Dict[str, object],
    numeric_features: List[str],
) -> pd.DataFrame:
    n_groups = int(groups.nunique())
    n_classes = int(len(np.unique(y)))

    empty_rows = [
        {
            "model": name,
            "cv_accuracy_mean": np.nan,
            "cv_f1_macro_mean": np.nan,
            "cv_f1_weighted_mean": np.nan,
            "cv_accuracy_std": np.nan,
            "cv_f1_macro_std": np.nan,
        }
        for name in models
    ]

    if n_groups < 2:
        print(f"[WARN] Not enough groups for cross-validation: {n_groups}")
        return pd.DataFrame(empty_rows)

    if n_classes < 2:
        raise RuntimeError("Cross-validation requires at least two classes.")

    tmp = pd.DataFrame({"y": y, "group": groups.astype(str)})
    min_groups_per_class = int(tmp.drop_duplicates(subset=["group"]).groupby("y")["group"].nunique().min())
    if min_groups_per_class < 2:
        print("[WARN] At least one class has fewer than two capture groups; skipping group CV.")
        return pd.DataFrame(empty_rows)

    n_splits = min(3, min_groups_per_class, n_groups)
    cv = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=RANDOM_STATE)

    results = []
    for name, model in models.items():
        pipeline = build_pipeline(model, numeric_features)
        try:
            scores = cross_validate(
                pipeline,
                X,
                y,
                groups=groups,
                cv=cv,
                scoring={"accuracy": "accuracy", "f1_macro": "f1_macro", "f1_weighted": "f1_weighted"},
                n_jobs=1,
                error_score="raise",
            )
            results.append(
                {
                    "model": name,
                    "cv_accuracy_mean": float(np.mean(scores["test_accuracy"])),
                    "cv_f1_macro_mean": float(np.mean(scores["test_f1_macro"])),
                    "cv_f1_weighted_mean": float(np.mean(scores["test_f1_weighted"])),
                    "cv_accuracy_std": float(np.std(scores["test_accuracy"])),
                    "cv_f1_macro_std": float(np.std(scores["test_f1_macro"])),
                }
            )
        except Exception as exc:
            print(f"[WARN] CV failed for {name}: {exc}")
            results.append(next(row for row in empty_rows if row["model"] == name))

    return pd.DataFrame(results).sort_values(by="cv_f1_macro_mean", ascending=False, na_position="last")


def train_best_model(
    dataset: pd.DataFrame,
    models: Dict[str, object],
    feature_columns: List[str],
) -> Tuple[Pipeline, LabelEncoder, pd.DataFrame, dict]:
    X = dataset[feature_columns].copy()
    y_raw = dataset["label"].astype(str).values
    groups = dataset["capture_file"].astype(str)

    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y_raw)

    if len(np.unique(y)) < 2:
        raise RuntimeError("The prepared dataset contains only one class.")
    if groups.nunique() < 2:
        raise RuntimeError("At least two distinct capture files are required for splitting.")

    sgkf = StratifiedGroupKFold(n_splits=2, shuffle=True, random_state=RANDOM_STATE)
    split_found = False
    for train_idx, test_idx in sgkf.split(X, y, groups):
        if len(np.unique(y[train_idx])) >= 2 and len(np.unique(y[test_idx])) >= 2:
            split_found = True
            break

    if not split_found:
        raise RuntimeError("Could not find a valid stratified group split.")

    X_train = X.iloc[train_idx]
    X_test = X.iloc[test_idx]
    y_train = y[train_idx]
    y_test = y[test_idx]

    print("\n=== TRAIN LABEL COUNTS ===")
    print(pd.Series(label_encoder.inverse_transform(y_train)).value_counts())
    print("\n=== TEST LABEL COUNTS ===")
    print(pd.Series(label_encoder.inverse_transform(y_test)).value_counts())

    cv_table = evaluate_models_cv(
        X=X_train,
        y=y_train,
        groups=groups.iloc[train_idx],
        models=models,
        numeric_features=feature_columns,
    )

    valid_cv = cv_table[cv_table["cv_f1_macro_mean"].notna()].copy()
    best_model_name = valid_cv.iloc[0]["model"] if not valid_cv.empty else "random_forest"

    print("\n=== CV RESULTS ===")
    print(cv_table)
    print(f"\n[INFO] Best model by CV macro F1: {best_model_name}")

    pipeline = build_pipeline(models[best_model_name], feature_columns)
    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)

    metrics = {
        "best_model": best_model_name,
        "holdout_accuracy": float(accuracy_score(y_test, y_pred)),
        "holdout_f1_macro": float(f1_score(y_test, y_pred, average="macro")),
        "holdout_f1_weighted": float(f1_score(y_test, y_pred, average="weighted")),
        "classification_report": classification_report(
            y_test,
            y_pred,
            target_names=label_encoder.classes_,
            output_dict=True,
        ),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "classes": label_encoder.classes_.tolist(),
    }

    print("\n=== HOLDOUT METRICS ===")
    print(f"Accuracy    : {metrics['holdout_accuracy']:.4f}")
    print(f"F1 macro    : {metrics['holdout_f1_macro']:.4f}")
    print(f"F1 weighted : {metrics['holdout_f1_weighted']:.4f}")

    return pipeline, label_encoder, cv_table, metrics


def save_artifacts(
    model_pipeline: Pipeline,
    label_encoder: LabelEncoder,
    feature_columns: List[str],
    cv_table: pd.DataFrame,
    metrics: dict,
    output_dir: Path,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    joblib.dump(model_pipeline, output_dir / "protocol_model.joblib")
    joblib.dump(label_encoder, output_dir / "label_encoder.joblib")
    joblib.dump(feature_columns, output_dir / "feature_columns.joblib")
    cv_table.to_csv(output_dir / "cv_results.csv", index=False)

    metadata = {
        "feature_columns": feature_columns,
        "classes": label_encoder.classes_.tolist(),
        "metrics": metrics,
    }
    with open(output_dir / "metadata.json", "w", encoding="utf-8") as file:
        json.dump(metadata, file, ensure_ascii=False, indent=2)

    print(f"\n[INFO] Saved artifacts to {output_dir}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train a flow-based network protocol classifier.")
    parser.add_argument("--data-dir", type=Path, default=Path("data/raw"), help="Directory with local capture files.")
    parser.add_argument("--output-dir", type=Path, default=Path("trained_models"), help="Directory for model artifacts.")
    parser.add_argument(
        "--label-mode",
        choices=["filename", "ws_protocol", "hybrid"],
        default="filename",
        help="How to assign protocol labels to flows.",
    )
    parser.add_argument("--min-packets-per-flow", type=int, default=3)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    dataset = build_dataset(
        args.data_dir,
        label_mode=args.label_mode,
        min_packets_per_flow=args.min_packets_per_flow,
    )

    print("\n=== LABEL DISTRIBUTION ===")
    print(dataset["label"].value_counts())

    feature_columns = get_feature_columns(dataset)
    print(f"\n[INFO] Number of features: {len(feature_columns)}")

    models = build_models()
    model_pipeline, label_encoder, cv_table, metrics = train_best_model(
        dataset=dataset,
        models=models,
        feature_columns=feature_columns,
    )

    save_artifacts(
        model_pipeline=model_pipeline,
        label_encoder=label_encoder,
        feature_columns=feature_columns,
        cv_table=cv_table,
        metrics=metrics,
        output_dir=args.output_dir,
    )


if __name__ == "__main__":
    main()
