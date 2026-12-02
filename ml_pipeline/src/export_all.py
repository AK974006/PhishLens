"""End-to-end training & ONNX export CLI for Stage A (LightGBM) and Stage B (INT8 Transformer)."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from src.dataset import build_training_corpus
from src.train_semantic import train_and_export_semantic
from src.train_tabular import train_and_export_tabular

logger = logging.getLogger(__name__)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="Train and export Stage A + Stage B ONNX models")
    parser.add_argument(
        "--crawled-jsonl",
        type=str,
        default="data/crawled.jsonl",
        help="Optional crawled JSONL file produced by crawler.py",
    )
    parser.add_argument(
        "--synthetic-count",
        type=int,
        default=2400,
        help="Number of synthetic samples to mix with crawled data",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default="../extension/public/models",
        help="Destination directory for exported ONNX models",
    )
    parser.add_argument(
        "--pretrained-semantic",
        type=str,
        default="",
        help="Optional HuggingFace model ID (e.g. microsoft/MiniLM-L12-H384-uncased)",
    )
    parser.add_argument("--epochs", type=int, default=6, help="Training epochs for Stage B transformer")
    args = parser.parse_args()

    out_dir = Path(args.output_dir).resolve()
    crawled_path = Path(args.crawled_jsonl) if args.crawled_jsonl else None

    logger.info("Building training corpus (crawled=%s, synthetic=%d)...", crawled_path, args.synthetic_count)
    records = build_training_corpus(
        crawled_jsonl=crawled_path,
        synthetic_count=args.synthetic_count,
    )
    logger.info("Total training/eval samples: %d", len(records))

    logger.info("Training Stage A (LightGBM 38-feature tabular classifier)...")
    tabular_meta = train_and_export_tabular(records, out_dir)
    logger.info("Stage A exported: %s", json.dumps(tabular_meta["metrics"]))

    logger.info("Training Stage B (INT8-quantized Transformer semantic classifier)...")
    semantic_meta = train_and_export_semantic(
        records,
        out_dir / "semantic",
        pretrained_model=args.pretrained_semantic,
        epochs=args.epochs,
    )
    logger.info("Stage B exported: %s", json.dumps(semantic_meta))


if __name__ == "__main__":
    main()
