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


def analyze_video_ai_risk(video_path: str, include_frame_details: bool = False) -> Dict[str, object]:
    cap = cv2.VideoCapture(video_path)
    if not cap.isOpened():
        raise ValueError("Unable to open video for AI/deepfake analysis.")

    total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
    step = max(total_frames // 40, 1)

    face_detector = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")

    similarities: List[float] = []
    seam_scores: List[float] = []
    smoothness_scores: List[float] = []
    frame_scores: List[tuple[int, float]] = []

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
        frame_similarity_risk = 0.0

        if prev_hist is not None:
            similarity = _cosine_similarity(prev_hist, hist)
            similarities.append(similarity)
            frame_similarity_risk = max(0.0, min(1.0, (0.94 - similarity) * 5.0))
        prev_hist = hist

        faces = face_detector.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5, minSize=(48, 48))
        frame_seam_values: List[float] = []
        frame_smoothness_values: List[float] = []

        for (x, y, w, h) in faces[:2]:
            roi = gray[y:y + h, x:x + w]
            if roi.size == 0:
                continue

            lap_var = float(cv2.Laplacian(roi, cv2.CV_64F).var())
            smoothness_value = 1.0 if lap_var < 40 else max(0.0, min(1.0, (55.0 - lap_var) / 55.0))
            smoothness_scores.append(smoothness_value)
            frame_smoothness_values.append(smoothness_value)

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
            seam_value = min(1.0, abs(edge_roi - edge_expanded) / 60.0)
            seam_scores.append(seam_value)
            frame_seam_values.append(seam_value)

        frame_seam_risk = float(np.mean(frame_seam_values)) if frame_seam_values else 0.0
        frame_smoothness_risk = float(np.mean(frame_smoothness_values)) if frame_smoothness_values else 0.0
        frame_risk = max(
            0.0,
            min(
                1.0,
                (0.45 * frame_similarity_risk) + (0.35 * frame_seam_risk) + (0.20 * frame_smoothness_risk),
            ),
        )
        frame_scores.append((frame_index, frame_risk))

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

    response: Dict[str, object] = {
        "risk_score": round(risk_score, 4),
        "status": status,
        "reason": reason,
    }

    if include_frame_details:
        dynamic_threshold = max(0.45, min(0.8, risk_score * 0.9 + 0.15))
        suspicious_frame_indices = [idx for idx, score in frame_scores if score >= dynamic_threshold]

        if not suspicious_frame_indices and frame_scores and risk_score >= 0.38:
            top_frames = sorted(frame_scores, key=lambda pair: pair[1], reverse=True)[:3]
            suspicious_frame_indices = [idx for idx, score in top_frames if score > 0.0]

        response["suspicious_frame_indices"] = suspicious_frame_indices

    return response


def _normalize_map(mat: np.ndarray) -> np.ndarray:
    mat = mat.astype(np.float32)
    min_v = float(np.min(mat))
    max_v = float(np.max(mat))
    if max_v - min_v < 1e-6:
        return np.zeros_like(mat, dtype=np.float32)
    return (mat - min_v) / (max_v - min_v)


def analyze_image_ai_risk(image_path: str, include_region_details: bool = False) -> Dict[str, object]:
    image = cv2.imread(image_path, cv2.IMREAD_COLOR)
    if image is None:
        raise ValueError("Unable to open image for AI tamper analysis.")

    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    gray_f = gray.astype(np.float32)

    # Pixel-level anomaly signals used to flag suspicious edited regions.
    blur = cv2.GaussianBlur(gray_f, (5, 5), 0)
    noise_map = np.abs(gray_f - blur)
    lap = np.abs(cv2.Laplacian(gray_f, cv2.CV_32F, ksize=3))
    edges = cv2.Canny(gray, 80, 160).astype(np.float32)

    noise_n = _normalize_map(noise_map)
    lap_n = _normalize_map(lap)
    edge_n = _normalize_map(edges)

    score_map = (0.45 * lap_n) + (0.35 * noise_n) + (0.20 * edge_n)
    score_map = np.clip(score_map, 0.0, 1.0)

    # Global anomaly risk from strongest anomaly regions.
    flattened = score_map.reshape(-1)
    high_cut = np.percentile(flattened, 95)
    high_values = flattened[flattened >= high_cut]
    anomaly_risk = float(np.mean(high_values)) if high_values.size else float(np.mean(flattened))
    anomaly_risk = max(0.0, min(1.0, anomaly_risk))

    # Synthetic-image cues: low/over-uniform sensor residuals, flat regions, sparse structure.
    residual = gray_f - cv2.GaussianBlur(gray_f, (0, 0), 1.2)
    residual_std = float(np.std(residual)) / 255.0

    local_mean = cv2.blur(gray_f, (15, 15))
    local_sq_mean = cv2.blur(gray_f * gray_f, (15, 15))
    local_var = np.maximum(local_sq_mean - (local_mean * local_mean), 0.0)
    var_mean = float(np.mean(local_var))
    var_std = float(np.std(local_var))
    texture_uniformity = 1.0 - min(1.0, var_std / (var_mean + 1e-3))

    edge_density = float(np.mean((edges > 0).astype(np.float32)))
    flat_region_ratio = float(np.mean((local_var < 12.0).astype(np.float32)))

    noise_deficit = max(0.0, min(1.0, (0.05 - residual_std) / 0.05))
    edge_deficit = max(0.0, min(1.0, (0.07 - edge_density) / 0.07))
    synthetic_score = max(
        0.0,
        min(
            1.0,
            (0.40 * noise_deficit)
            + (0.25 * texture_uniformity)
            + (0.20 * flat_region_ratio)
            + (0.15 * edge_deficit),
        ),
    )

    # Combined forensic risk: catches both localized tamper and full-image synthetic generation.
    risk_score = max(anomaly_risk, (0.85 * synthetic_score) + (0.15 * anomaly_risk))
    risk_score = max(0.0, min(1.0, risk_score))

    if risk_score >= 0.62:
        status = "AI_MODIFIED_SUSPECTED"
        if synthetic_score >= anomaly_risk:
            reason = "Strong synthetic-image signal detected (noise/texture inconsistency with camera-like content)."
        else:
            reason = "Strong local anomaly patterns suggest potential image tampering."
    elif risk_score >= 0.38:
        status = "AI_RISK_MEDIUM"
        if synthetic_score >= 0.5:
            reason = "Moderate synthetic-image signal detected. Manual forensic review recommended."
        else:
            reason = "Moderate anomaly patterns found. Manual forensic review recommended."
    else:
        status = "AI_RISK_LOW"
        reason = "No strong tamper anomaly pattern detected in the image."

    response: Dict[str, object] = {
        "risk_score": round(risk_score, 4),
        "anomaly_score": round(anomaly_risk, 4),
        "synthetic_score": round(synthetic_score, 4),
        "status": status,
        "reason": reason,
    }

    if include_region_details:
        thresh = max(0.6, min(0.9, risk_score * 0.9 + 0.2))
        binary = (score_map >= thresh).astype(np.uint8) * 255
        kernel = np.ones((3, 3), np.uint8)
        binary = cv2.morphologyEx(binary, cv2.MORPH_CLOSE, kernel, iterations=2)

        contours, _ = cv2.findContours(binary, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        h, w = gray.shape[:2]
        min_area = max(64, int(0.002 * h * w))

        regions = []
        for contour in contours:
            x, y, rw, rh = cv2.boundingRect(contour)
            area = rw * rh
            if area < min_area:
                continue

            roi = score_map[y:y + rh, x:x + rw]
            if roi.size == 0:
                continue

            regions.append(
                {
                    "x": int(x),
                    "y": int(y),
                    "w": int(rw),
                    "h": int(rh),
                    "score": round(float(np.mean(roi)), 4),
                }
            )

        regions = sorted(regions, key=lambda r: r["score"], reverse=True)[:8]
        response["suspicious_regions"] = regions

    return response
