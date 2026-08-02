import pandas as pd
import joblib

# ==========================================================
# LOAD TRAINED MODEL
# ==========================================================

model = joblib.load("model/ids_model.pkl")
scaler = joblib.load("model/scaler.pkl")
feature_columns = joblib.load("model/feature_columns.pkl")


# ==========================================================
# PREDICTION FUNCTION
# ==========================================================

def predict_intrusion(input_data):
    """
    input_data should be a dictionary.

    Example:
    {
        "duration": 0,
        "src_bytes": 491,
        "dst_bytes": 0,
        ...
    }
    """

    # Convert dictionary to DataFrame
    df = pd.DataFrame([input_data])

    # ------------------------------------------------------
    # One-Hot Encode categorical columns
    # ------------------------------------------------------

    categorical_columns = ["protocol_type", "service", "flag"]

    df = pd.get_dummies(
        df,
        columns=[
            col
            for col in categorical_columns
            if col in df.columns
        ]
    )

    # ------------------------------------------------------
    # Add Missing Columns
    # ------------------------------------------------------

    for column in feature_columns:

        if column not in df.columns:
            df[column] = 0

    # ------------------------------------------------------
    # Remove Extra Columns
    # ------------------------------------------------------

    df = df[feature_columns]

    # ------------------------------------------------------
    # Scale Features
    # ------------------------------------------------------

    scaled_data = scaler.transform(df)

    # ------------------------------------------------------
    # Prediction
    # ------------------------------------------------------

    prediction = model.predict(scaled_data)[0]

    probability = model.predict_proba(scaled_data)[0]

    confidence = float(max(probability) * 100)

    # ------------------------------------------------------
    # Result
    # ------------------------------------------------------

    if prediction == 0:
        result = "Normal"
    else:
        result = "Attack"

    return {
        "prediction": result,
        "confidence": round(confidence, 2)
    }


# ==========================================================
# TEST
# ==========================================================

if __name__ == "__main__":

    sample = {
        "duration": 0,
        "protocol_type": "tcp",
        "service": "http",
        "flag": "SF",
        "src_bytes": 181,
        "dst_bytes": 5450,
        "land": 0,
        "wrong_fragment": 0,
        "urgent": 0,
        "hot": 0,
        "num_failed_logins": 0,
        "logged_in": 1,
        "num_compromised": 0,
        "root_shell": 0,
        "su_attempted": 0,
        "num_root": 0,
        "num_file_creations": 0,
        "num_shells": 0,
        "num_access_files": 0,
        "num_outbound_cmds": 0,
        "is_host_login": 0,
        "is_guest_login": 0,
        "count": 8,
        "srv_count": 8,
        "serror_rate": 0,
        "srv_serror_rate": 0,
        "rerror_rate": 0,
        "srv_rerror_rate": 0,
        "same_srv_rate": 1,
        "diff_srv_rate": 0,
        "srv_diff_host_rate": 0,
        "dst_host_count": 9,
        "dst_host_srv_count": 9,
        "dst_host_same_srv_rate": 1,
        "dst_host_diff_srv_rate": 0,
        "dst_host_same_src_port_rate": 0.11,
        "dst_host_srv_diff_host_rate": 0,
        "dst_host_serror_rate": 0,
        "dst_host_srv_serror_rate": 0,
        "dst_host_rerror_rate": 0,
        "dst_host_srv_rerror_rate": 0
    }

    result = predict_intrusion(sample)

    print("\nPrediction Result")
    print("-------------------------")
    print(result)