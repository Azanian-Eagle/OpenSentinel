"""
OpenSentinel Calibrated ONNX Model Trainer (v2 - Runtime px/ms Scale)

Fixes the historical synthetic-vs-runtime unit mismatch by matching the exact
kinematic scale emitted by `server/src/main.rs` (pixels per millisecond for cursor
speed, pixel perpendicular deviation, and millisecond keystroke intervals).
Outputs calibrated human probabilities (`outputs[1]`) with `zipmap=False`.
"""

import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import train_test_split
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType


def generate_calibrated_data(num_samples: int = 30000, seed: int = 42):
    """
    Features:
      0: avg_deviation (px perpendicular distance from chord)
      1: avg_speed (px/ms)
      2: speed_variance ((px/ms)^2)
      3: keystroke_interval (ms)
      4: keystroke_variance (ms^2)
    Labels: 0 = Bot, 1 = Human
    """
    rng = np.random.default_rng(seed)
    X = []
    y = []

    for _ in range(num_samples):
        is_human = rng.random() > 0.5
        if is_human:
            cohort = rng.choice(["desktop", "trackpad", "keyboard_primary"], p=[0.6, 0.25, 0.15])
            if cohort == "desktop":
                avg_deviation = rng.uniform(1.5, 42.0)
                avg_speed = rng.uniform(0.15, 2.8)
                speed_variance = rng.uniform(0.02, 2.2)
                keystroke_interval = rng.uniform(80.0, 360.0)
                keystroke_variance = rng.uniform(250.0, 14000.0)
            elif cohort == "trackpad":
                avg_deviation = rng.uniform(0.9, 24.0)
                avg_speed = rng.uniform(0.08, 1.6)
                speed_variance = rng.uniform(0.008, 0.9)
                keystroke_interval = rng.uniform(95.0, 420.0)
                keystroke_variance = rng.uniform(400.0, 18000.0)
            else:  # keyboard-primary / assistive navigation
                avg_deviation = rng.uniform(0.0, 2.0)
                avg_speed = rng.uniform(0.0, 0.5)
                speed_variance = rng.uniform(0.0, 0.1)
                keystroke_interval = rng.uniform(90.0, 500.0)
                keystroke_variance = rng.uniform(300.0, 20000.0)
            y.append(1)
        else:
            bot_type = rng.choice(["linear", "teleport", "constant_bezier", "macro_replay"])
            if bot_type == "linear":
                avg_deviation = rng.uniform(0.0, 0.25)
                avg_speed = rng.uniform(0.5, 8.0)
                speed_variance = rng.uniform(0.0, 0.0005)
                keystroke_interval = rng.uniform(25.0, 90.0)
                keystroke_variance = rng.uniform(0.0, 4.0)
            elif bot_type == "teleport":
                avg_deviation = rng.uniform(0.0, 1.0)
                avg_speed = rng.uniform(7.5, 50.0)
                speed_variance = rng.uniform(0.0, 0.05)
                keystroke_interval = rng.uniform(1.0, 25.0)
                keystroke_variance = rng.uniform(0.0, 1.5)
            elif bot_type == "constant_bezier":
                # Curved path but synthetic constant velocity & mechanical typing
                avg_deviation = rng.uniform(2.0, 15.0)
                avg_speed = rng.uniform(0.8, 3.0)
                speed_variance = rng.uniform(0.0, 0.00015)
                keystroke_interval = rng.uniform(40.0, 120.0)
                keystroke_variance = rng.uniform(0.0, 3.0)
            else:  # macro_replay
                avg_deviation = rng.uniform(0.05, 0.4)
                avg_speed = rng.uniform(0.6, 2.0)
                speed_variance = 0.0
                keystroke_interval = 150.0
                keystroke_variance = rng.uniform(0.0, 1.0)
            y.append(0)

        X.append([avg_deviation, avg_speed, speed_variance, keystroke_interval, keystroke_variance])

    return np.array(X, dtype=np.float32), np.array(y, dtype=np.int64)


if __name__ == "__main__":
    print("Generating calibrated telemetry training set (px/ms runtime scale)...")
    X, y = generate_calibrated_data(30000)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("Training calibrated Random Forest classifier...")
    base_rf = RandomForestClassifier(
        n_estimators=120,
        max_depth=12,
        min_samples_leaf=4,
        random_state=42,
        n_jobs=-1,
    )
    clf = CalibratedClassifierCV(base_rf, method="isotonic", cv=3)
    clf.fit(X_train, y_train)

    probs = clf.predict_proba(X_test)[:, 1]
    preds = (probs >= 0.70).astype(int)
    auc = roc_auc_score(y_test, probs)
    cm = confusion_matrix(y_test, preds)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / max(1, (fp + tn))
    tpr = tp / max(1, (tp + fn))

    print(f"ROC-AUC: {auc:.4f} | Human TPR @ 0.70: {tpr:.4f} | Bot FPR @ 0.70: {fpr:.4f}")
    print(classification_report(y_test, preds, target_names=["Bot", "Human"]))

    print("Exporting calibrated model to server/model.onnx (zipmap=False)...")
    initial_type = [("float_input", FloatTensorType([None, 5]))]
    options = {id(clf): {"zipmap": False}}
    onx = convert_sklearn(clf, initial_types=initial_type, options=options)

    with open("server/model.onnx", "wb") as f:
        f.write(onx.SerializeToString())

    print("Exported server/model.onnx successfully.")
