from ecdsa import VerifyingKey, SECP256k1
from .frame_extractor import extract_frames
from .merkel import generate_merkle_root


def verify_video(video_path, stored_root, public_key, signature):

    # Step 1: Generate hashes again
    hashes = extract_frames(video_path)

    # Step 2: Generate new root
    new_root = generate_merkle_root(hashes)

    # Step 3: Compare root hash
    if new_root != stored_root:
        return "TAMPERED ❌"

    # Step 4: Verify signature
    vk = VerifyingKey.from_string(bytes.fromhex(public_key), curve=SECP256k1)

    try:
        vk.verify(bytes.fromhex(signature), new_root.encode())
        return "AUTHENTIC ✅"
    except:
        return "SIGNATURE INVALID ❌"


def verify_hash_signature(hash_value, public_key, signature):
    vk = VerifyingKey.from_string(bytes.fromhex(public_key), curve=SECP256k1)
    try:
        vk.verify(bytes.fromhex(signature), hash_value.encode())
        return "AUTHENTIC ✅"
    except Exception:
        return "SIGNATURE INVALID ❌"