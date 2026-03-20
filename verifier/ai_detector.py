import math
from typing import Dict, List

import cv2
import numpy as np


def _cosine_similarity(a: np.ndarray, b: np.ndarray) -> float:
    denom = float(np.linalg.norm(a) * np.linalg.norm(b))
    if denom == 0:
        return 0.0
    return float(np.dot(a, b) / denom)


def _frame_histogram(frame: np.ndarray) -> np.ndarray:
    hist_parts: List[np.ndarray] = []
    for idx in range(3):
        hist = cv2.calcHist([frame], [idx], None, [16], [0, 256])
        hist = cv2.normalize(hist, hist).flatten()
        hist_parts.append(hist)
    return np.concatenate(hist_parts)


def analyze_video_ai_risk(video_path: str) -> Dict[str, object]:
    cap = cv2.VideoCapture(video_path)
    if not cap.isOpened():
        raise ValueError("Unable to open video for AI/deepfake analysis.")

    total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
    step = max(total_frames // 40, 1)

    face_detector = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")

    similarities: List[float] = []
    seam_scores: List[float] = []
    smoothness_scores: List[float] = []

    prev_hist = None
    frame_index = 0
    sampled = 0

    while True:
        ok, frame = cap.read()
        if not ok:
            break

        if frame_index % step != 0:
            frame_index += 1
            continue

        sampled += 1
        gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
        hist = _frame_histogram(frame)

        if prev_hist is not None:
            similarities.append(_cosine_similarity(prev_hist, hist))
        prev_hist = hist

        faces = face_detector.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5, minSize=(48, 48))
        for (x, y, w, h) in faces[:2]:
            roi = gray[y:y + h, x:x + w]
            if roi.size == 0:
                continue

            lap_var = float(cv2.Laplacian(roi, cv2.CV_64F).var())
            smoothness_scores.append(1.0 if lap_var < 40 else max(0.0, min(1.0, (55.0 - lap_var) / 55.0)))

            pad = max(6, int(min(w, h) * 0.08))
            x0 = max(0, x - pad)
            y0 = max(0, y - pad)
            x1 = min(gray.shape[1], x + w + pad)
            y1 = min(gray.shape[0], y + h + pad)
            expanded = gray[y0:y1, x0:x1]
            if expanded.size == 0:
                continue

            edge_roi = cv2.Canny(roi, 80, 160).mean()
            edge_expanded = cv2.Canny(expanded, 80, 160).mean()
            seam_scores.append(min(1.0, abs(edge_roi - edge_expanded) / 60.0))

        if sampled >= 40:
            break

        frame_index += 1

    cap.release()

    if sampled == 0:
        return {
            "risk_score": 0.0,
            "status": "UNAVAILABLE",
            "reason": "No frames could be analyzed for AI/deepfake detection.",
        }

    avg_similarity = float(np.mean(similarities)) if similarities else 1.0
    flicker_risk = max(0.0, min(1.0, (0.94 - avg_similarity) * 5.0))
    seam_risk = float(np.mean(seam_scores)) if seam_scores else 0.0
    smoothness_risk = float(np.mean(smoothness_scores)) if smoothness_scores else 0.0

    # Weighted heuristic score to flag suspicious synthesis/manipulation artifacts.
    risk_score = max(0.0, min(1.0, (0.45 * flicker_risk) + (0.35 * seam_risk) + (0.20 * smoothness_risk)))

    if risk_score >= 0.6:
        status = "AI_MODIFIED_SUSPECTED"
        reason = "High synthetic artifact signal detected in temporal/face consistency."
    elif risk_score >= 0.38:
        status = "AI_RISK_MEDIUM"
        reason = "Moderate synthetic artifact signal detected. Manual review recommended."
    else:
        status = "AI_RISK_LOW"
        reason = "No strong AI/deepfake artifact signal detected."

    return {
        "risk_score": round(risk_score, 4),
        "status": status,
        "reason": reason,
    }
