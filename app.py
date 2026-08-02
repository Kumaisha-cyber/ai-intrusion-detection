from flask import Flask, render_template, request
from utils.predictor import predict_intrusion

app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/predict", methods=["POST"])
def predict():

    try:

        data = {

            "duration": float(request.form["duration"]),
            "protocol_type": request.form["protocol_type"],
            "service": request.form["service"],
            "flag": request.form["flag"],
            "src_bytes": float(request.form["src_bytes"]),
            "dst_bytes": float(request.form["dst_bytes"]),
            "land": int(request.form["land"]),
            "wrong_fragment": int(request.form["wrong_fragment"]),
            "urgent": int(request.form["urgent"]),
            "hot": int(request.form["hot"]),
            "num_failed_logins": int(request.form["num_failed_logins"]),
            "logged_in": int(request.form["logged_in"]),
            "num_compromised": int(request.form["num_compromised"]),
            "root_shell": int(request.form["root_shell"]),
            "su_attempted": int(request.form["su_attempted"]),
            "num_root": int(request.form["num_root"]),
            "num_file_creations": int(request.form["num_file_creations"]),
            "num_shells": int(request.form["num_shells"]),
            "num_access_files": int(request.form["num_access_files"]),
            "num_outbound_cmds": int(request.form["num_outbound_cmds"]),
            "is_host_login": int(request.form["is_host_login"]),
            "is_guest_login": int(request.form["is_guest_login"]),
            "count": int(request.form["count"]),
            "srv_count": int(request.form["srv_count"]),
            "serror_rate": float(request.form["serror_rate"]),
            "srv_serror_rate": float(request.form["srv_serror_rate"]),
            "rerror_rate": float(request.form["rerror_rate"]),
            "srv_rerror_rate": float(request.form["srv_rerror_rate"]),
            "same_srv_rate": float(request.form["same_srv_rate"]),
            "diff_srv_rate": float(request.form["diff_srv_rate"]),
            "srv_diff_host_rate": float(request.form["srv_diff_host_rate"]),
            "dst_host_count": int(request.form["dst_host_count"]),
            "dst_host_srv_count": int(request.form["dst_host_srv_count"]),
            "dst_host_same_srv_rate": float(request.form["dst_host_same_srv_rate"]),
            "dst_host_diff_srv_rate": float(request.form["dst_host_diff_srv_rate"]),
            "dst_host_same_src_port_rate": float(request.form["dst_host_same_src_port_rate"]),
            "dst_host_srv_diff_host_rate": float(request.form["dst_host_srv_diff_host_rate"]),
            "dst_host_serror_rate": float(request.form["dst_host_serror_rate"]),
            "dst_host_srv_serror_rate": float(request.form["dst_host_srv_serror_rate"]),
            "dst_host_rerror_rate": float(request.form["dst_host_rerror_rate"]),
            "dst_host_srv_rerror_rate": float(request.form["dst_host_srv_rerror_rate"])

        }

        result = predict_intrusion(data)

        return render_template(
            "index.html",
            prediction=result["prediction"],
            confidence=result["confidence"]
        )

    except Exception as e:
        return f"Error: {e}"


if __name__ == "__main__":
    app.run(debug=True)