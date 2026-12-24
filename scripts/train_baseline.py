"""Train the supervised ML baseline for Mantra-X.

Reads the raw CSV corpora in data/raw, builds a balanced cleaned dataset in
data/phishing_emails.csv, compares two TF-IDF classifiers (Logistic Regression
vs Multinomial Naive Bayes) and saves the better one to models/baseline.pkl
together with models/metrics.json.

Usage:  .venv/Scripts/python.exe scripts/train_baseline.py
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, confusion_matrix, f1_score, precision_score,
    recall_score, roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "data" / "raw"
DATA_DIR = BASE_DIR / "data"
MODEL_DIR = BASE_DIR / "models"

SOURCES = ["Enron.csv", "SpamAssasin.csv", "Ling.csv", "Nazario.csv", "Nigerian_Fraud.csv"]
MAX_CHARS = 6000
MIN_CHARS = 20
SEED = 42


def load_dataset() -> tuple[pd.DataFrame, list[dict]]:
    frames: list[pd.DataFrame] = []
    source_stats: list[dict] = []
    for name in SOURCES:
        path = RAW_DIR / name
        df = pd.read_csv(path, low_memory=False)
        source_stats.append({
            "source": name,
            "rows": int(len(df)),
            "phishing": int((df["label"] == 1).sum()),
            "legitimate": int((df["label"] == 0).sum()),
        })
        part = pd.DataFrame({
            "text": (df["subject"].fillna("").astype(str) + "\n" + df["body"].fillna("").astype(str)).str.strip(),
            "label": df["label"].astype(int),
            "source": name,
        })
        frames.append(part)
    data = pd.concat(frames, ignore_index=True)

    data = data[data["label"].isin([0, 1])]
    data = data[data["text"].str.len() >= MIN_CHARS]
    data["text"] = data["text"].str.slice(0, MAX_CHARS)
    before = len(data)
    data = data.drop_duplicates(subset=["text"]).reset_index(drop=True)
    print(f"Rows after cleaning: {len(data)} (dropped {before - len(data)} duplicates)")
    return data, source_stats


def build_pipeline(kind: str) -> Pipeline:
    vectorizer = TfidfVectorizer(
        sublinear_tf=True,
        ngram_range=(1, 2),
        min_df=2,
        max_features=60_000,
        stop_words="english",
        strip_accents="unicode",
    )
    if kind == "lr":
        clf = LogisticRegression(max_iter=2000, C=5.0, class_weight="balanced", solver="lbfgs")
    elif kind == "nb":
        clf = MultinomialNB(alpha=0.1)
    else:
        raise ValueError(kind)
    return Pipeline([("tfidf", vectorizer), ("clf", clf)])


def evaluate(pipe: Pipeline, x_test, y_test) -> dict:
    t0 = time.perf_counter()
    pred = pipe.predict(x_test)
    proba = pipe.predict_proba(x_test)[:, 1]
    elapsed = time.perf_counter() - t0
    tn, fp, fn, tp = confusion_matrix(y_test, pred, labels=[0, 1]).ravel()
    return {
        "accuracy": round(float(accuracy_score(y_test, pred)), 4),
        "precision": round(float(precision_score(y_test, pred)), 4),
        "recall": round(float(recall_score(y_test, pred)), 4),
        "f1": round(float(f1_score(y_test, pred)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, proba)), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "predict_seconds": round(elapsed, 2),
    }


def top_features(pipe: Pipeline, limit: int = 20) -> dict[str, list[str]]:
    if not isinstance(pipe.named_steps["clf"], LogisticRegression):
        return {}
    names = pipe.named_steps["tfidf"].get_feature_names_out()
    coefs = pipe.named_steps["clf"].coef_[0]
    order = coefs.argsort()
    return {
        "phishing": [str(names[i]) for i in order[::-1][:limit]],
        "legitimate": [str(names[i]) for i in order[:limit]],
    }


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    data, source_stats = load_dataset()
    data.to_csv(DATA_DIR / "phishing_emails.csv", index=False)
    print("Class balance:", data["label"].value_counts().to_dict())

    x_train, x_test, y_train, y_test = train_test_split(
        data["text"], data["label"], test_size=0.2, random_state=SEED, stratify=data["label"]
    )
    print(f"Train: {len(x_train)} | Test: {len(x_test)}")

    results: dict[str, dict] = {}
    fitted: dict[str, Pipeline] = {}
    names = {"lr": "TF-IDF + Logistic Regression", "nb": "TF-IDF + Multinomial Naive Bayes"}

    for kind in ("lr", "nb"):
        t0 = time.perf_counter()
        pipe = build_pipeline(kind)
        pipe.fit(x_train, y_train)
        train_seconds = time.perf_counter() - t0
        metrics = evaluate(pipe, x_test, y_test)
        metrics["train_seconds"] = round(train_seconds, 2)
        results[kind] = {"name": names[kind], **metrics}
        fitted[kind] = pipe
        print(f"\n[{names[kind]}]")
        for key in ("accuracy", "precision", "recall", "f1", "roc_auc", "train_seconds"):
            print(f"  {key:>14}: {metrics[key]}")
        print(f"  confusion     : {metrics['confusion_matrix']}")

    best_kind = max(results, key=lambda k: (results[k]["f1"], results[k]["accuracy"]))
    best_pipe = fitted[best_kind]
    trained_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    bundle = {
        "pipeline": best_pipe,
        "name": results[best_kind]["name"],
        "kind": best_kind,
        "threshold": 0.5,
        "trained_at": trained_at,
        "train_size": int(len(x_train)),
        "test_size": int(len(x_test)),
    }
    joblib.dump(bundle, MODEL_DIR / "baseline.pkl", compress=3)

    metrics_doc = {
        "trained_at": trained_at,
        "dataset": {
            "total_rows": int(len(data)),
            "phishing": int((data["label"] == 1).sum()),
            "legitimate": int((data["label"] == 0).sum()),
            "train_size": int(len(x_train)),
            "test_size": int(len(x_test)),
            "split": "80/20 stratified, random_state=42",
            "max_chars": MAX_CHARS,
            "sources": source_stats,
        },
        "models": results,
        "best_model": results[best_kind]["name"],
        "best_kind": best_kind,
        "top_features": top_features(best_pipe),
    }
    (MODEL_DIR / "metrics.json").write_text(json.dumps(metrics_doc, indent=2), encoding="utf-8")

    print(f"\nBest model: {results[best_kind]['name']} (F1={results[best_kind]['f1']})")
    print(f"Saved: {MODEL_DIR / 'baseline.pkl'}")
    print(f"Saved: {MODEL_DIR / 'metrics.json'}")


if __name__ == "__main__":
    main()
