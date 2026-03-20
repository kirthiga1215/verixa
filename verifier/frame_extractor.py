import cv2
import hashlib

def extract_frames(video_path):

    cap = cv2.VideoCapture(video_path)

    frame_hashes = []

    while True:
        ret, frame = cap.read()

        if not ret:
            break

        frame_bytes = frame.tobytes()

        hash_value = hashlib.sha256(frame_bytes).hexdigest()

        frame_hashes.append(hash_value)

    cap.release()

    return frame_hashes