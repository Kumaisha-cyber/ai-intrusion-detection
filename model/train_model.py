import pandas as pd

# ===========================
# Column Names
# ===========================

columns = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
    "label",
    "difficulty"
]

# ===========================
# Load Dataset
# ===========================

df = pd.read_csv(
    "dataset/KDDTrain+.txt",
    names=columns
)

print("Dataset Loaded Successfully!\n")
print(df.head())

# ===========================
# Dataset Shape
# ===========================

print("\n" + "="*60)
print("Dataset Shape")
print("="*60)
print(df.shape)

# ===========================
# Dataset Information
# ===========================

print("\n" + "="*60)
print("Dataset Information")
print("="*60)
print(df.info())

# ===========================
# Missing Values
# ===========================

print("\n" + "="*60)
print("Missing Values")
print("="*60)
print(df.isnull().sum())

# ===========================
# Attack Types
# ===========================

print("\n" + "="*60)
print("Attack Types")
print("="*60)
print(df["label"].value_counts())

# ===========================
# Binary Classification
# ===========================

df["label"] = df["label"].apply(
    lambda x: 0 if x == "normal" else 1
)

print("\n" + "="*60)
print("Binary Labels")
print("="*60)
print(df["label"].value_counts())

# ===========================
# Remove Difficulty Column
# ===========================

df = df.drop("difficulty", axis=1)

# ===========================
# One-Hot Encoding
# ===========================

df = pd.get_dummies(df)

print("\n" + "="*60)
print("Dataset After Encoding")
print("="*60)
print(df.shape)

print("\nFirst 5 Rows After Encoding")
print(df.head())

# ===========================
# Split Features & Labels
# ===========================

from sklearn.model_selection import train_test_split

X = df.drop("label", axis=1)
y = df["label"]

print("\n" + "="*60)
print("Features Shape")
print("="*60)
print(X.shape)

print("\n" + "="*60)
print("Labels Shape")
print("="*60)
print(y.shape)

# ===========================
# Train Test Split
# ===========================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("\n" + "="*60)
print("Train Test Split")
print("="*60)
print("X_train :", X_train.shape)
print("X_test  :", X_test.shape)
print("y_train :", y_train.shape)
print("y_test  :", y_test.shape)

# ===========================
# Feature Scaling
# ===========================

from sklearn.preprocessing import StandardScaler

scaler = StandardScaler()

X_train = scaler.fit_transform(X_train)
X_test = scaler.transform(X_test)

print("\nFeature Scaling Completed!")

# ===========================
# Train Random Forest Model
# ===========================

from sklearn.ensemble import RandomForestClassifier

print("\nTraining Random Forest Model...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)

print("Model Training Completed Successfully!")

# ===========================
# Prediction
# ===========================

y_pred = model.predict(X_test)

# ===========================
# Model Evaluation
# ===========================

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

accuracy = accuracy_score(y_test, y_pred)

print("\n" + "="*60)
print("MODEL ACCURACY")
print("="*60)
print(f"Accuracy : {accuracy*100:.2f}%")

print("\n" + "="*60)
print("CLASSIFICATION REPORT")
print("="*60)
print(classification_report(y_test, y_pred))

print("\n" + "="*60)
print("CONFUSION MATRIX")
print("="*60)
print(confusion_matrix(y_test, y_pred))

# ===========================
# Save Model
# ===========================

import joblib
import os

os.makedirs("model", exist_ok=True)

joblib.dump(model, "model/ids_model.pkl")
joblib.dump(scaler, "model/scaler.pkl")
joblib.dump(X.columns.tolist(), "model/feature_columns.pkl")

print("\n" + "="*60)
print("FILES SAVED")
print("="*60)
print("✔ model/ids_model.pkl")
print("✔ model/scaler.pkl")
print("✔ model/feature_columns.pkl")

print("\nAI Intrusion Detection Model Ready!")