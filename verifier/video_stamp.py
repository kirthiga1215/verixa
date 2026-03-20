from pathlib import Path

import cv2


def _open_writer(output_file: Path, fps: float, width: int, height: int, codecs: list[str]):
    for codec in codecs:
        candidate = cv2.VideoWriter(
            str(output_file),
            cv2.VideoWriter_fourcc(*codec),
            fps,
            (width, height),
        )
        if candidate.isOpened():
            return candidate
        candidate.release()
    return None


def _sanitize_fps(raw_fps: float) -> float:
    # Some webcam/webm captures report 1000 FPS in metadata, which breaks browser playback timing.
    if raw_fps <= 0 or raw_fps > 120:
        return 30.0
    if raw_fps < 8:
        return 12.0
    return float(raw_fps)


def create_verified_video(source_path: str, output_path: str) -> Path:
    cap = cv2.VideoCapture(source_path)
    if not cap.isOpened():
        raise ValueError("Unable to open source video for verified copy generation.")

    fps = _sanitize_fps(float(cap.get(cv2.CAP_PROP_FPS) or 0.0))
    width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
    height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))

    if width <= 0 or height <= 0:
        cap.release()
        raise ValueError("Invalid video dimensions for verified copy generation.")

    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    output_used = None
    writer = None

    # Try WebM first for browser compatibility, then MP4V, then AVI fallback.
    webm_output = output_file.with_suffix(".webm")
    writer = _open_writer(webm_output, fps, width, height, ["VP80", "VP90"])
    if writer is not None:
        output_used = webm_output

    if writer is None:
        mp4_output = output_file.with_suffix(".mp4")
        writer = _open_writer(mp4_output, fps, width, height, ["mp4v", "MP4V"])
        if writer is not None:
            output_used = mp4_output

    if writer is None:
        avi_output = output_file.with_suffix(".avi")
        writer = _open_writer(avi_output, fps, width, height, ["XVID", "MJPG", "DIVX"])
        if writer is not None:
            output_used = avi_output

    if writer is None:
        cap.release()
        raise ValueError("Unable to create verified output video.")

    frames_written = 0
    while True:
        ok, frame = cap.read()
        if not ok:
            break

        # Draw a translucent status panel with a tamper-evident verification stamp.
        overlay = frame.copy()
        cv2.rectangle(overlay, (18, 18), (410, 88), (16, 24, 34), -1)
        frame = cv2.addWeighted(overlay, 0.55, frame, 0.45, 0)

        cv2.putText(frame, "VERIFIED BY VERIXA", (28, 52), cv2.FONT_HERSHEY_SIMPLEX, 0.82, (60, 255, 190), 2, cv2.LINE_AA)
        cv2.putText(frame, "TAMPER PROTECTED", (28, 76), cv2.FONT_HERSHEY_SIMPLEX, 0.55, (255, 245, 150), 1, cv2.LINE_AA)

        writer.write(frame)
        frames_written += 1

    cap.release()
    writer.release()

    if frames_written == 0 or not output_used.exists() or output_used.stat().st_size == 0:
        raise ValueError("Verified video generation produced an empty file.")

    return output_used
