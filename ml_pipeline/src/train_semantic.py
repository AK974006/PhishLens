"""Stage B: Compact INT8-quantized Transformer classifier training & ONNX export (~45 ms).

Exports a MiniLM/BERT-architecture sequence classifier quantized to INT8 in the exact
directory layout expected by `@huggingface/transformers` (`config.json`,
`tokenizer.json`, `tokenizer_config.json`, `onnx/model_quantized.onnx`) so it runs
100% locally inside the MV3 Offscreen Document with zero remote fetches.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
import torch
from onnxruntime.quantization import QuantType, quantize_dynamic
from sklearn.metrics import accuracy_score, f1_score, roc_auc_score
from sklearn.model_selection import train_test_split
from tokenizers import Tokenizer
from tokenizers.models import WordPiece
from tokenizers.normalizers import BertNormalizer
from tokenizers.pre_tokenizers import BertPreTokenizer
from tokenizers.processors import TemplateProcessing
from tokenizers.trainers import WordPieceTrainer
from torch.utils.data import DataLoader, TensorDataset
from transformers import BertConfig, BertForSequenceClassification, BertTokenizerFast

from src.dataset import SampleRecord

SPECIAL_TOKENS = ["[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]"]


def _build_wordpiece_tokenizer(texts: list[str], output_dir: Path, vocab_size: int = 2048) -> BertTokenizerFast:
    """Train a compact WordPiece tokenizer directly on security/web page text."""
    tokenizer = Tokenizer(WordPiece(unk_token="[UNK]"))
    tokenizer.normalizer = BertNormalizer(
        clean_text=True,
        handle_chinese_chars=True,
        strip_accents=True,
        lowercase=True,
    )
    tokenizer.pre_tokenizer = BertPreTokenizer()
    trainer = WordPieceTrainer(
        vocab_size=vocab_size,
        min_frequency=2,
        special_tokens=SPECIAL_TOKENS,
    )
    tokenizer.train_from_iterator(texts, trainer=trainer)
    tokenizer.post_processor = TemplateProcessing(
        single="[CLS] $A [SEP]",
        pair="[CLS] $A [SEP] $B:1 [SEP]:1",
        special_tokens=[
            ("[CLS]", tokenizer.token_to_id("[CLS]")),
            ("[SEP]", tokenizer.token_to_id("[SEP]")),
        ],
    )

    vocab_path = output_dir / "vocab.txt"
    vocab = tokenizer.get_vocab()
    ordered_tokens = [tok for tok, _ in sorted(vocab.items(), key=lambda kv: kv[1])]
    vocab_path.write_text("\n".join(ordered_tokens) + "\n", encoding="utf-8")

    hf_tokenizer = BertTokenizerFast(
        tokenizer_object=tokenizer,
        unk_token="[UNK]",
        sep_token="[SEP]",
        pad_token="[PAD]",
        cls_token="[CLS]",
        mask_token="[MASK]",
        do_lower_case=True,
        model_max_length=128,
    )
    hf_tokenizer.save_pretrained(str(output_dir))
    return hf_tokenizer


def _format_semantic_input(record: SampleRecord) -> str:
    """Combine visible page text with concise URL host context for Stage B."""
    return f"url: {record.url} | content: {record.visible_text}"


def train_and_export_semantic(
    records: list[SampleRecord],
    output_dir: Path,
    pretrained_model: str = "",
    epochs: int = 7,
    max_length: int = 128,
    seed: int = 42,
) -> dict[str, Any]:
    """Train/fine-tune compact transformer, export ONNX, and apply INT8 quantization."""
    torch.manual_seed(seed)
    np.random.seed(seed)

    output_dir.mkdir(parents=True, exist_ok=True)
    onnx_dir = output_dir / "onnx"
    onnx_dir.mkdir(parents=True, exist_ok=True)

    texts = [_format_semantic_input(r) for r in records]
    labels = [r.label for r in records]

    X_train_txt, X_val_txt, y_train, y_val = train_test_split(
        texts, labels, test_size=0.2, random_state=seed, stratify=labels
    )

    if pretrained_model:
        tokenizer = BertTokenizerFast.from_pretrained(pretrained_model)
        model = BertForSequenceClassification.from_pretrained(
            pretrained_model,
            num_labels=2,
            id2label={0: "BENIGN", 1: "PHISHING"},
            label2id={"BENIGN": 0, "PHISHING": 1},
        )
    else:
        tokenizer = _build_wordpiece_tokenizer(X_train_txt, output_dir, vocab_size=2048)
        config = BertConfig(
            vocab_size=len(tokenizer),
            hidden_size=128,
            num_hidden_layers=2,
            num_attention_heads=4,
            intermediate_size=256,
            max_position_embeddings=128,
            type_vocab_size=2,
            hidden_dropout_prob=0.1,
            attention_probs_dropout_prob=0.1,
            num_labels=2,
            id2label={0: "BENIGN", 1: "PHISHING"},
            label2id={"BENIGN": 0, "PHISHING": 1},
        )
        model = BertForSequenceClassification(config)

    train_enc = tokenizer(
        X_train_txt,
        truncation=True,
        padding="max_length",
        max_length=max_length,
        return_tensors="pt",
    )
    val_enc = tokenizer(
        X_val_txt,
        truncation=True,
        padding="max_length",
        max_length=max_length,
        return_tensors="pt",
    )

    train_ds = TensorDataset(
        train_enc["input_ids"],
        train_enc["attention_mask"],
        train_enc["token_type_ids"],
        torch.tensor(y_train, dtype=torch.long),
    )
    train_loader = DataLoader(train_ds, batch_size=32, shuffle=True)

    device = torch.device("cpu")
    model.to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=6e-4 if not pretrained_model else 3e-5, weight_decay=0.01)

    model.train()
    for _ in range(epochs):
        for input_ids, attention_mask, token_type_ids, lbl in train_loader:
            optimizer.zero_grad()
            out = model(
                input_ids=input_ids,
                attention_mask=attention_mask,
                token_type_ids=token_type_ids,
                labels=lbl,
            )
            out.loss.backward()
            optimizer.step()

    model.eval()
    with torch.no_grad():
        val_logits = model(
            input_ids=val_enc["input_ids"],
            attention_mask=val_enc["attention_mask"],
            token_type_ids=val_enc["token_type_ids"],
        ).logits
        val_probs_pt = torch.softmax(val_logits, dim=-1)[:, 1].numpy()

    # Save HF config & tokenizer alongside quantized ONNX
    model.config.save_pretrained(str(output_dir))
    tokenizer.save_pretrained(str(output_dir))

    fp32_onnx_path = onnx_dir / "model.onnx"
    q8_onnx_path = onnx_dir / "model_quantized.onnx"

    dummy_ids = val_enc["input_ids"][:1]
    dummy_mask = val_enc["attention_mask"][:1]
    dummy_types = val_enc["token_type_ids"][:1]

    torch.onnx.export(
        model,
        (dummy_ids, dummy_mask, dummy_types),
        str(fp32_onnx_path),
        input_names=["input_ids", "attention_mask", "token_type_ids"],
        output_names=["logits"],
        dynamic_axes={
            "input_ids": {0: "batch", 1: "sequence"},
            "attention_mask": {0: "batch", 1: "sequence"},
            "token_type_ids": {0: "batch", 1: "sequence"},
            "logits": {0: "batch"},
        },
        opset_version=17,
        do_constant_folding=True,
        dynamo=False,
    )

    quantize_dynamic(
        model_input=str(fp32_onnx_path),
        model_output=str(q8_onnx_path),
        weight_type=QuantType.QInt8,
    )
    # Remove intermediate FP32 ONNX so extension ships only the compact INT8 model
    if fp32_onnx_path.exists():
        fp32_onnx_path.unlink()

    # Verify quantized ONNX accuracy & benchmark latency
    sess = ort.InferenceSession(str(q8_onnx_path), providers=["CPUExecutionProvider"])
    ort_logits = sess.run(
        ["logits"],
        {
            "input_ids": val_enc["input_ids"].numpy().astype(np.int64),
            "attention_mask": val_enc["attention_mask"].numpy().astype(np.int64),
            "token_type_ids": val_enc["token_type_ids"].numpy().astype(np.int64),
        },
    )[0]
    exp_logits = np.exp(ort_logits - np.max(ort_logits, axis=-1, keepdims=True))
    val_probs_q8 = (exp_logits / np.sum(exp_logits, axis=-1, keepdims=True))[:, 1]
    val_preds_q8 = (val_probs_q8 >= 0.5).astype(np.int64)

    single_feed = {
        "input_ids": dummy_ids.numpy().astype(np.int64),
        "attention_mask": dummy_mask.numpy().astype(np.int64),
        "token_type_ids": dummy_types.numpy().astype(np.int64),
    }
    t0 = time.perf_counter()
    for _ in range(50):
        sess.run(["logits"], single_feed)
    avg_latency_ms = ((time.perf_counter() - t0) / 50.0) * 1000.0

    size_kb = round(q8_onnx_path.stat().st_size / 1024.0, 2)
    metrics = {
        "accuracy_q8": float(accuracy_score(y_val, val_preds_q8)),
        "f1_q8": float(f1_score(y_val, val_preds_q8, zero_division=0)),
        "roc_auc_q8": float(roc_auc_score(y_val, val_probs_q8)),
        "pt_vs_q8_mean_abs_prob_diff": float(np.mean(np.abs(val_probs_pt - val_probs_q8))),
        "model_size_kb": size_kb,
        "avg_latency_ms_cpu": round(avg_latency_ms, 3),
        "max_length": max_length,
    }

    (output_dir / "semantic_metadata.json").write_text(
        json.dumps(metrics, indent=2), encoding="utf-8"
    )
    return metrics
