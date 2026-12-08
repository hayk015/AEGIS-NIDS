"""
Data Preprocessing Pipeline for AEGIS-NIDS.
Supports BigFlow-NIDS (2026), CICIDS2017, CSE-CIC-IDS2018, and generic Parquet/CSV datasets.
Loads dataset files, cleans labels, selects numeric features, scales, and splits data.
"""
import glob
import os
import sys
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder


class DataPreprocessor:
    """End-to-end data preprocessing for NIDS datasets (BigFlow-NIDS, CICIDS2017, etc.)."""

    LABEL_CANDIDATES = ("Label", "label", "Attack", "attack", "attack_cat", "Attack_type", "class", "Class")
    BENIGN_TOKENS = {"BENIGN", "NORMAL", "0", "0.0", "LEGITIMATE"}
    METADATA_COLS = {
        "Flow ID", "Src IP", "Dst IP", "Source IP", "Destination IP",
        "Timestamp", "IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_SRC_PORT", "L4_DST_PORT",
        "src_ip", "dst_ip", "timestamp", "stime", "ltime",
    }

    def __init__(self, data_dir, output_dir, models_dir, max_rows=None):
        self.data_dir = data_dir
        self.output_dir = output_dir
        self.models_dir = models_dir
        self.max_rows = max_rows
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()
        self.feature_columns = None
        self.correlation_threshold = 0.95

        os.makedirs(self.output_dir, exist_ok=True)
        os.makedirs(self.models_dir, exist_ok=True)

    def _discover_files(self):
        """Find all .parquet or .csv dataset files in data_dir or raw/."""
        search_dirs = [self.data_dir]
        for sub in ("raw", "bigflow", "BigFlow-NIDS", "dataset", "Dataset"):
            cand = os.path.join(self.data_dir, sub)
            if os.path.isdir(cand):
                search_dirs.append(cand)

        found = []
        for d in search_dirs:
            for ext in ("*.parquet", "*.csv"):
                for path in sorted(glob.glob(os.path.join(d, ext))):
                    # Skip processed artifacts directory
                    if os.path.normpath(self.output_dir) in os.path.normpath(path):
                        continue
                    found.append(path)
        # Deduplicate while preserving order
        return list(dict.fromkeys(found))

    def load_data(self):
        """Load all discovered Parquet/CSV dataset files (supports partitioned BigFlow-NIDS & CICIDS)."""
        print("\n[1/6] Discovering and loading dataset files...")
        files = self._discover_files()
        if not files:
            raise FileNotFoundError(f"No .parquet or .csv data files found in {self.data_dir}!")

        dfs = []
        total_rows = 0
        per_file_cap = max(1000, self.max_rows // len(files)) if self.max_rows else None

        for path in files:
            fname = os.path.basename(path)
            if path.lower().endswith(".parquet"):
                df = pd.read_parquet(path)
            else:
                df = pd.read_csv(path, low_memory=False)
            df.columns = [str(c).strip() for c in df.columns]

            if per_file_cap and len(df) > per_file_cap:
                df = df.sample(n=per_file_cap, random_state=42)

            print(f"  Loaded {fname:42s} ({len(df):>9,} rows)")
            dfs.append(df)
            total_rows += len(df)
            if self.max_rows and total_rows >= self.max_rows:
                break

        combined = pd.concat(dfs, ignore_index=True)
        if self.max_rows and len(combined) > self.max_rows:
            combined = combined.sample(n=self.max_rows, random_state=42).reset_index(drop=True)
        print(f"  Total Combined: {len(combined):,} rows x {combined.shape[1]} columns")
        return combined

    def clean_labels(self, df):
        """Auto-detect label column, standardise label strings, and create binary + multi-class targets."""
        print("\n[2/6] Cleaning labels and encoding targets...")
        label_col = next((c for c in self.LABEL_CANDIDATES if c in df.columns), None)
        if label_col is None:
            raise KeyError(f"Could not find a label column. Available columns: {list(df.columns)[:15]}...")

        if label_col != "Label":
            df = df.rename(columns={label_col: "Label"})

        labels = df["Label"].astype(str).str.strip()
        labels = labels.str.replace("\ufffd", "-", regex=False)
        labels = labels.str.replace("  ", " ", regex=False)
        df["Label"] = labels

        # Multi-class encoding
        df["Label_multi"] = self.label_encoder.fit_transform(df["Label"])

        # Binary: 0 = Benign (NORMAL), 1 = ATTACK
        df["Label_binary"] = (~df["Label"].str.upper().isin(self.BENIGN_TOKENS)).astype(np.int8)

        print("  Binary class distribution:")
        for val, cnt in df["Label_binary"].value_counts().sort_index().items():
            tag = "NORMAL" if val == 0 else "ATTACK"
            pct = (cnt / len(df)) * 100
            print(f"    Class {val} ({tag:6s}): {cnt:>10,} ({pct:5.2f}%)")

        print("\n  Multi-class category distribution:")
        for lbl, cnt in df["Label"].value_counts().items():
            pct = (cnt / len(df)) * 100
            print(f"    {lbl:30s}: {cnt:>10,} ({pct:5.2f}%)")
        return df

    def remove_zero_variance(self, df, feature_cols):
        """Drop columns with zero variance."""
        print("\n[3/6] Identifying & removing zero-variance features...")
        variances = df[feature_cols].var()
        zero_var = variances[variances == 0].index.tolist()
        kept = [c for c in feature_cols if c not in zero_var]
        print(f"  Dropped {len(zero_var)} constant columns: {zero_var}")
        return kept

    def remove_highly_correlated(self, df, feature_cols):
        """Drop one of each pair with correlation above threshold."""
        print(f"\n[4/6] Identifying & removing highly-correlated features (>{self.correlation_threshold})...")
        sample = df[feature_cols].sample(n=min(100_000, len(df)), random_state=42)
        corr = sample.corr().abs()
        upper = corr.where(np.triu(np.ones(corr.shape, dtype=bool), k=1))
        to_drop = [c for c in upper.columns if any(upper[c] > self.correlation_threshold)]
        kept = [c for c in feature_cols if c not in to_drop]
        print(f"  Dropped {len(to_drop)} redundant features: {to_drop}")
        return kept

    def run_pipeline(self):
        """Execute the full preprocessing pipeline."""
        t0 = time.time()

        # 1. Load data
        df = self.load_data()

        # 2. Clean labels
        df = self.clean_labels(df)

        # Determine numeric feature columns (exclude labels & string metadata)
        excluded = {"Label", "Label_binary", "Label_multi", "Attack", "attack_cat"} | self.METADATA_COLS
        num_cols = df.select_dtypes(include=[np.number]).columns.tolist()
        feature_cols = [c for c in num_cols if c not in excluded]
        print(f"\n  Initial numeric feature count: {len(feature_cols)}")

        # Safety clean NaN / Inf
        df[feature_cols] = df[feature_cols].replace([np.inf, -np.inf], np.nan)
        nan_count = df[feature_cols].isnull().sum().sum()
        if nan_count > 0:
            df[feature_cols] = df[feature_cols].fillna(0)
            print(f"  Handled {nan_count} NaN/Inf values with 0 imputation.")

        # 3. Remove zero-variance
        feature_cols = self.remove_zero_variance(df, feature_cols)

        # 4. Remove highly correlated
        feature_cols = self.remove_highly_correlated(df, feature_cols)
        self.feature_columns = feature_cols
        print(f"\n  Final optimal features selected ({len(self.feature_columns)}):")
        for i, col in enumerate(self.feature_columns, 1):
            print(f"    {i:2d}. {col}")

        # 5. Stratified Split (80/20)
        print("\n[5/6] Splitting train / test (80/20 Stratified Split)...")
        X = df[self.feature_columns].values.astype(np.float32)
        y = df["Label_binary"].values

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, stratify=y, random_state=42
        )
        print(f"  Training samples: {X_train.shape[0]:,}   Test samples: {X_test.shape[0]:,}")

        # 6. Scaling
        print("\n[6/6] Normalizing features with StandardScaler...")
        X_train = self.scaler.fit_transform(X_train).astype(np.float32)
        X_test = self.scaler.transform(X_test).astype(np.float32)

        # Save artifacts
        print("\nSaving preprocessed data and model artifacts...")
        joblib.dump(X_train, os.path.join(self.output_dir, "X_train.pkl"), compress=3)
        joblib.dump(X_test,  os.path.join(self.output_dir, "X_test.pkl"), compress=3)
        joblib.dump(y_train, os.path.join(self.output_dir, "y_train.pkl"), compress=3)
        joblib.dump(y_test,  os.path.join(self.output_dir, "y_test.pkl"), compress=3)
        print(f"  [+] Processed datasets saved to {self.output_dir}")

        joblib.dump(self.scaler,          os.path.join(self.models_dir, "scaler.pkl"))
        joblib.dump(self.feature_columns, os.path.join(self.models_dir, "feature_columns.pkl"))
        joblib.dump(self.label_encoder,   os.path.join(self.models_dir, "label_encoder.pkl"))

        label_map = {
            "binary": {0: "NORMAL", 1: "ATTACK"},
            "multi":  dict(zip(self.label_encoder.transform(self.label_encoder.classes_),
                               self.label_encoder.classes_.tolist())),
        }
        joblib.dump(label_map, os.path.join(self.models_dir, "label_map.pkl"))
        print(f"  [+] Scaler, feature names, and label encoders saved to {self.models_dir}")

        elapsed = time.time() - t0
        print(f"\n{'='*70}")
        print(f"  PREPROCESSING PIPELINE SUCCESSFULLY COMPLETED IN {elapsed:.1f}s")
        print(f"  Features: {len(self.feature_columns)} | Train Samples: {X_train.shape[0]:,} | Test Samples: {X_test.shape[0]:,}")
        print(f"{'='*70}\n")

        return X_train, X_test, y_train, y_test


def main():
    cur = os.path.dirname(os.path.abspath(__file__))
    while cur and cur != os.path.dirname(cur):
        if os.path.exists(os.path.join(cur, "models")) or os.path.exists(os.path.join(cur, "requirements.txt")):
            break
        cur = os.path.dirname(cur)
    base_dir   = cur
    dataset_dir = os.path.join(base_dir, "dataset")
    if not os.path.exists(dataset_dir):
        dataset_dir = os.path.join(base_dir, "Dataset")
    output_dir = os.path.join(dataset_dir, "processed")
    models_dir = os.path.join(base_dir, "models")

    preprocessor = DataPreprocessor(dataset_dir, output_dir, models_dir)
    preprocessor.run_pipeline()


if __name__ == "__main__":
    main()
