"""Stage A: LightGBM tabular classifier training & ONNX export (~5 ms inference)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import lightgbm as lgb
import numpy as np
import onnx
import onnxruntime as ort
from onnxmltools import convert_lightgbm
from onnxmltools.convert.common.data_types import FloatTensorType
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from src.dataset import SampleRecord
from src.features import FEATURE_NAMES, NUM_FEATURES


def train_and_export_tabular(
    records: list[SampleRecord],
    output_dir: Path,
    stage_a_low: float = 0.25,
    stage_a_high: float = 0.80,
    seed: int = 42,
) -> dict[str, Any]:
    """Train LightGBM on 38 features, export to tabular_model.onnx, and verify ONNX parity."""
    output_dir.mkdir(parents=True, exist_ok=True)

    X = np.array([r.features for r in records], dtype=np.float32)
    y = np.array([r.label for r in records], dtype=np.int64)

    X_train, X_val, y_train, y_val = train_test_split(
        X, y, test_size=0.2, random_state=seed, stratify=y
    )

    clf = lgb.LGBMClassifier(
        n_estimators=160,
        learning_rate=0.05,
        num_leaves=23,
        max_depth=5,
        subsample_for_bin=5000,
        colsample_bytree=0.70,
        subsample=0.80,
        min_child_samples=20,
        reg_alpha=0.4,
        reg_lambda=1.0,
        random_state=seed,
        n_jobs=1,
        verbose=-1,
    )
    clf.fit(X_train, y_train)

    val_probs = clf.predict_proba(X_val)[:, 1]
    val_preds = (val_probs >= 0.5).astype(np.int64)

    metrics = {
        "accuracy": float(accuracy_score(y_val, val_preds)),
        "precision": float(precision_score(y_val, val_preds, zero_division=0)),
        "recall": float(recall_score(y_val, val_preds, zero_division=0)),
        "f1": float(f1_score(y_val, val_preds, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_val, val_probs)),
        "val_samples": int(len(y_val)),
    }

    initial_types = [("float_input", FloatTensorType([None, NUM_FEATURES]))]
    onnx_model = convert_lightgbm(
        clf.booster_,
        initial_types=initial_types,
        target_opset=15,
        zipmap=False,
    )

    # Ensure clean tensor output for browser ORT consumption
    onnx.checker.check_model(onnx_model)
    onnx_path = output_dir / "tabular_model.onnx"
    onnx.save_model(onnx_model, str(onnx_path))

    # Verify ONNX Runtime parity and single-sample latency
    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    input_name = sess.get_inputs()[0].name
    outputs = sess.run(None, {input_name: X_val})
    ort_probs = np.asarray(outputs[1], dtype=np.float32)[:, 1]
    max_abs_diff = float(np.max(np.abs(ort_probs - val_probs.astype(np.float32))))
    if max_abs_diff > 1e-4:
        raise RuntimeError(f"ONNX tabular parity check failed: max_abs_diff={max_abs_diff}")

    sample_row = X_val[:1]
    t0 = time.perf_counter()
    for _ in range(100):
        sess.run(None, {input_name: sample_row})
    avg_latency_ms = ((time.perf_counter() - t0) / 100.0) * 1000.0

    importances = {
        name: int(imp)
        for name, imp in zip(FEATURE_NAMES, clf.feature_importances_.tolist(), strict=True)
    }

    metadata = {
        "model_file": "tabular_model.onnx",
        "num_features": NUM_FEATURES,
        "feature_names": list(FEATURE_NAMES),
        "stage_a_low_threshold": stage_a_low,
        "stage_a_high_threshold": stage_a_high,
        "metrics": metrics,
        "onnx_max_abs_diff": max_abs_diff,
        "avg_latency_ms_cpu": round(avg_latency_ms, 3),
        "feature_importances": importances,
    }
    meta_path = output_dir / "tabular_metadata.json"
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    return metadata
