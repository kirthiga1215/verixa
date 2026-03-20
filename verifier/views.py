import uuid
import hashlib
from pathlib import Path

from django.conf import settings
from django.db.models import Q
from django.http import JsonResponse
from django.shortcuts import render
from django.utils import timezone
from .models import SecureCredential, Video

from .frame_extractor import extract_frames
from .merkel import generate_merkle_root
from .ai_detector import analyze_video_ai_risk
from .security import decrypt_value, encrypt_value
from .signature import sign_data
from .video_stamp import create_verified_video
from .verification import verify_video


def _get_stored_signature(video_obj):
    if hasattr(video_obj, "secure_credential"):
        try:
            return decrypt_value(video_obj.secure_credential.encrypted_signature)
        except Exception:
            return None

    if video_obj.signature:
        return video_obj.signature

    return None


def _get_verified_video_url(video_obj):
    if not video_obj.verified_video:
        return None

    name = (video_obj.verified_video.name or "").replace("\\", "/")
    if not name:
        return None

    media_url = settings.MEDIA_URL.rstrip("/")
    return f"{media_url}/{name}"


def _file_sha256(path: str) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _format_local_timestamp(value):
    return timezone.localtime(value).strftime("%d %b %Y, %I:%M %p IST")


def _process_video(video_obj):
    video_path = video_obj.video.path

    # Step 1: Frame hashing
    hashes = extract_frames(video_path)
    if not hashes:
        raise ValueError("No frames could be extracted from this file. Please upload a valid video.")

    # Step 2: Merkle root
    root = generate_merkle_root(hashes)

    # Step 3: AI/deepfake detection.
    ai_result = analyze_video_ai_risk(video_path)

    # Step 4: Signature
    sign_result = sign_data(root)

    # Step 5: Encrypt and store signature/private key in secure storage.
    SecureCredential.objects.update_or_create(
        video=video_obj,
        defaults={
            "encrypted_signature": encrypt_value(sign_result["signature"]),
            "encrypted_private_key": encrypt_value(sign_result["private_key"]),
        },
    )

    # Step 6: Generate verified copy with immutable visual stamp.
    verified_name = f"verified_{uuid.uuid4().hex}.mp4"
    verified_rel_path = Path("verified_videos") / verified_name
    verified_abs_path = Path(settings.MEDIA_ROOT) / verified_rel_path
    generated_path = create_verified_video(video_path, str(verified_abs_path))
    generated_rel_path = generated_path.relative_to(Path(settings.MEDIA_ROOT))

    # Step 7: Save non-sensitive metadata in the video record.
    video_obj.merkle_root = root
    video_obj.signature = None
    video_obj.public_key = sign_result["public_key"]
    video_obj.ai_risk_score = ai_result["risk_score"]
    video_obj.ai_detection_status = ai_result["status"]
    video_obj.verified_video.name = str(generated_rel_path).replace("\\", "/")
    video_obj.save()

    # Step 8: Verify immediately
    verification_status = verify_video(
        video_path,
        video_obj.merkle_root,
        video_obj.public_key,
        sign_result["signature"],
    )

    return {
        "verification_id": str(video_obj.capture_id),
        "capture_id": str(video_obj.capture_id),
        "file_name": video_obj.video.name.split("/")[-1],
        "verification_status": verification_status,
        "is_authentic": verification_status.startswith("AUTHENTIC"),
        "ai_detection_status": ai_result["status"],
        "ai_risk_score": ai_result["risk_score"],
        "ai_reason": ai_result["reason"],
        "timestamp": _format_local_timestamp(video_obj.uploaded_at),
        "verified_video_url": _get_verified_video_url(video_obj),
    }


def _processing_steps():
    return [
        "Extracting Frames...",
        "Generating Hashes...",
        "Building Merkle Tree...",
        "Applying Digital Signature...",
        "Final Integrity Verification...",
    ]


def _recent_verifications(limit=20):
    recent = Video.objects.exclude(capture_id__isnull=True).order_by("-uploaded_at")[:limit]
    return [
        {
            "verification_id": str(v.capture_id),
            "name": v.video.name.split("/")[-1],
            "uploaded_at": v.uploaded_at,
        }
        for v in recent
    ]


def home_page(request):
    return render(request, "home.html")


def upload_video(request):
    context = {
        "active_page": "upload",
        "processing_steps": _processing_steps(),
    }

    if request.method == "POST":

        video = request.FILES.get('video')

        if not video:
            context["error"] = "Please choose a video file before uploading."

        if video:
            video_obj = None
            try:
                video_obj = Video.objects.create(video=video)
                result = _process_video(video_obj)
                context.update(result)
                context["success"] = "Your video is now secure."
            except Exception as exc:
                if video_obj is not None:
                    video_obj.delete()
                context["error"] = f"Processing failed: {exc}"

    return render(request, "upload_page.html", context)


def capture_page(request):
    context = {
        "active_page": "capture",
        "processing_steps": _processing_steps(),
    }
    return render(request, "capture_page.html", context)


def tamper_check_page(request):
    context = {
        "active_page": "tamper",
        "processing_steps": _processing_steps(),
        "recent_verifications": _recent_verifications(),
    }
    return render(request, "tamper_page.html", context)


def capture_video(request):
    if request.method != "POST":
        return JsonResponse({"error": "Only POST method is allowed."}, status=405)

    video = request.FILES.get("video")
    if not video:
        return JsonResponse({"error": "No captured video was received."}, status=400)

    video_obj = None
    try:
        video_obj = Video.objects.create(video=video)
        result = _process_video(video_obj)
        return JsonResponse(
            {
                "success": "Your video is now secure.",
                "verification_id": result["verification_id"],
                "capture_id": result["capture_id"],
                "file_name": result["file_name"],
                "verification_status": result["verification_status"],
                "is_authentic": result["is_authentic"],
                "ai_detection_status": result["ai_detection_status"],
                "ai_risk_score": result["ai_risk_score"],
                "ai_reason": result["ai_reason"],
                "timestamp": result["timestamp"],
                "verified_video_url": result["verified_video_url"],
            }
        )
    except Exception as exc:
        if video_obj is not None:
            video_obj.delete()
        return JsonResponse({"error": f"Live capture processing failed: {exc}"}, status=400)


def reverify_video(request):
    if request.method != "POST":
        return JsonResponse({"error": "Only POST method is allowed."}, status=405)

    verification_id = request.POST.get("verification_id", "").strip() or request.POST.get("capture_id", "").strip()
    candidate_video = request.FILES.get("video")

    if not verification_id:
        return JsonResponse({"error": "Verification ID is required for tamper check."}, status=400)
    if not candidate_video:
        return JsonResponse({"error": "Please upload a video to re-verify."}, status=400)

    original = Video.objects.filter(capture_id=verification_id).first()
    if not original:
        return JsonResponse({"error": "Verification ID not found in Verixa records."}, status=404)

    original_signature = _get_stored_signature(original)
    if not original_signature or not original.merkle_root or not original.public_key:
        return JsonResponse({"error": "Original proof data is incomplete for this verification ID."}, status=400)

    candidate = None
    try:
        candidate = Video.objects.create(video=candidate_video)
        candidate_hash = _file_sha256(candidate.video.path)
        original_hash = _file_sha256(original.video.path)
        verified_hash = None
        if original.verified_video:
            try:
                verified_hash = _file_sha256(original.verified_video.path)
            except Exception:
                verified_hash = None

        # Accept exact-file matches for both original source and Verixa verified exports.
        if candidate_hash == original_hash or (verified_hash and candidate_hash == verified_hash):
            ai_result = analyze_video_ai_risk(candidate.video.path)
            candidate.ai_risk_score = ai_result["risk_score"]
            candidate.ai_detection_status = ai_result["status"]
            candidate.save(update_fields=["ai_risk_score", "ai_detection_status"])

            return JsonResponse(
                {
                    "verification_id": str(original.capture_id),
                    "capture_id": str(original.capture_id),
                    "verification_status": "AUTHENTIC",
                    "integrity_status": "AUTHENTIC ✅",
                    "is_authentic": True,
                    "ai_detection_status": ai_result["status"],
                    "ai_risk_score": ai_result["risk_score"],
                    "ai_reason": ai_result["reason"],
                    "message": "Exact match found with original/verified Verixa proof file.",
                }
            )

        integrity_status = verify_video(
            candidate.video.path,
            original.merkle_root,
            original.public_key,
            original_signature,
        )

        ai_result = analyze_video_ai_risk(candidate.video.path)

        is_integrity_ok = integrity_status.startswith("AUTHENTIC")
        is_ai_suspected = ai_result["status"] == "AI_MODIFIED_SUSPECTED"

        if is_integrity_ok and not is_ai_suspected:
            final_status = "AUTHENTIC"
            message = "No modification detected and AI risk is low."
        elif not is_integrity_ok and is_ai_suspected:
            final_status = "TAMPERED + AI_SUSPECTED"
            message = "Tampering detected and AI/deepfake artifacts are suspected."
        elif not is_integrity_ok:
            final_status = "TAMPERED"
            message = "Tampering detected. Candidate does not match original proof."
        else:
            final_status = "AI_SUSPECTED"
            message = "Integrity matched original proof, but AI/deepfake artifacts are suspected."

        candidate.ai_risk_score = ai_result["risk_score"]
        candidate.ai_detection_status = ai_result["status"]
        candidate.save(update_fields=["ai_risk_score", "ai_detection_status"])

        return JsonResponse(
            {
                "verification_id": str(original.capture_id),
                "capture_id": str(original.capture_id),
                "verification_status": final_status,
                "integrity_status": integrity_status,
                "is_authentic": final_status == "AUTHENTIC",
                "ai_detection_status": ai_result["status"],
                "ai_risk_score": ai_result["risk_score"],
                "ai_reason": ai_result["reason"],
                "message": message,
            }
        )
    except Exception as exc:
        return JsonResponse({"error": f"Tamper check failed: {exc}"}, status=400)
    finally:
        # Candidate upload is temporary for comparison and should not pollute dashboard history.
        if candidate is not None:
            candidate.delete()


def dashboard(request):
    query = request.GET.get("q", "").strip()
    status_filter = request.GET.get("status", "all")

    videos_qs = Video.objects.all().order_by("-uploaded_at")

    if query:
        videos_qs = videos_qs.filter(Q(video__icontains=query))

    processed_videos = []
    for item in videos_qs:
        if not item.merkle_root or not item.public_key:
            continue

        status = item.ai_detection_status or "PENDING"

        signature_to_verify = _get_stored_signature(item)

        if item.merkle_root and signature_to_verify and item.public_key:
            try:
                status = verify_video(
                    item.video.path,
                    item.merkle_root,
                    item.public_key,
                    signature_to_verify,
                )
            except Exception:
                status = "ERROR"

        if status_filter == "authentic" and not status.startswith("AUTHENTIC"):
            continue
        if status_filter == "tampered" and not status.startswith("TAMPERED"):
            continue
        if status_filter == "pending" and status != "PENDING":
            continue

        processed_videos.append(
            {
                "name": item.video.name.split("/")[-1],
                "capture_id": str(item.capture_id),
                "uploaded_at": _format_local_timestamp(item.uploaded_at),
                "status": status,
                "ai_detection_status": item.ai_detection_status or "UNAVAILABLE",
                "ai_risk_score": item.ai_risk_score,
                "verified_video_url": _get_verified_video_url(item),
            }
        )

    context = {
        "active_page": "dashboard",
        "videos": processed_videos,
        "query": query,
        "status_filter": status_filter,
        "counts": {
            "total": len(processed_videos),
            "authentic": len([v for v in processed_videos if v["status"].startswith("AUTHENTIC")]),
            "tampered": len([v for v in processed_videos if v["status"].startswith("TAMPERED")]),
            "pending": len([v for v in processed_videos if v["status"] == "PENDING"]),
        },
    }

    return render(request, "dashboard.html", context)