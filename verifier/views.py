import uuid
import hashlib
import base64
import hmac
import json
import time
from pathlib import Path

from django.conf import settings
from django.contrib.auth import authenticate
from django.contrib.auth.models import User
from django.db.models import Q
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from .models import SecureCredential, Video

from .frame_extractor import extract_frames
from .merkel import generate_merkle_root
from .ai_detector import analyze_image_ai_risk, analyze_video_ai_risk
from .security import decrypt_value, encrypt_value
from .signature import sign_data
from .video_stamp import create_verified_video
from .verification import verify_hash_signature, verify_video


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


def _get_media_field(video_obj):
    media_type = video_obj.media_type or "video"
    if media_type == "image":
        return video_obj.image
    return video_obj.video


def _get_media_path(video_obj):
    media = _get_media_field(video_obj)
    return media.path if media else None


def _get_media_name(video_obj):
    media = _get_media_field(video_obj)
    if not media:
        return "unknown"
    return (media.name or "").replace("\\", "/").split("/")[-1] or "unknown"


def _get_uploaded_media_url(video_obj):
    media = _get_media_field(video_obj)
    if not media:
        return None
    name = (media.name or "").replace("\\", "/")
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
    video_obj.media_type = "video"
    video_obj.media_hash = _file_sha256(video_path)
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
        "file_name": _get_media_name(video_obj),
        "media_type": "video",
        "hash_value": video_obj.merkle_root,
        "merkle_root": video_obj.merkle_root,
        "signature_status": "ECDSA SIGNED",
        "verification_status": verification_status,
        "is_authentic": verification_status.startswith("AUTHENTIC"),
        "ai_detection_status": ai_result["status"],
        "ai_risk_score": ai_result["risk_score"],
        "ai_reason": ai_result["reason"],
        "timestamp": _format_local_timestamp(video_obj.uploaded_at),
        "verified_video_url": _get_verified_video_url(video_obj),
        "uploaded_media_url": _get_uploaded_media_url(video_obj),
    }


def _process_image(video_obj):
    image_path = video_obj.image.path

    media_hash = _file_sha256(image_path)
    ai_result = analyze_image_ai_risk(image_path, include_region_details=True)
    sign_result = sign_data(media_hash)

    SecureCredential.objects.update_or_create(
        video=video_obj,
        defaults={
            "encrypted_signature": encrypt_value(sign_result["signature"]),
            "encrypted_private_key": encrypt_value(sign_result["private_key"]),
        },
    )

    video_obj.media_hash = media_hash
    video_obj.merkle_root = None
    video_obj.signature = None
    video_obj.public_key = sign_result["public_key"]
    video_obj.ai_risk_score = ai_result["risk_score"]
    video_obj.ai_detection_status = ai_result["status"]
    video_obj.save()

    verification_status = verify_hash_signature(media_hash, video_obj.public_key, sign_result["signature"])

    return {
        "verification_id": str(video_obj.capture_id),
        "capture_id": str(video_obj.capture_id),
        "file_name": _get_media_name(video_obj),
        "media_type": "image",
        "hash_value": media_hash,
        "merkle_root": media_hash,
        "signature_status": "ECDSA SIGNED",
        "verification_status": verification_status,
        "is_authentic": verification_status.startswith("AUTHENTIC"),
        "ai_detection_status": ai_result["status"],
        "ai_risk_score": ai_result["risk_score"],
        "ai_reason": ai_result["reason"],
        "timestamp": _format_local_timestamp(video_obj.uploaded_at),
        "verified_video_url": None,
        "uploaded_media_url": _get_uploaded_media_url(video_obj),
    }


def _processing_steps(media_type="video"):
    if media_type == "image":
        return [
            "Loading Image...",
            "Generating SHA256 Hash...",
            "Applying ECDSA Signature...",
            "Running AI Tamper Analysis...",
            "Final Integrity Verification...",
        ]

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
            "name": _get_media_name(v),
            "media_type": v.media_type or "video",
            "uploaded_at": v.uploaded_at,
        }
        for v in recent
    ]


def home_page(request):
    return render(request, "home.html")


def auth_page(request):
    return render(request, "auth.html")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("utf-8")


def _make_jwt(username: str, expires_in_seconds: int = 3600) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": username,
        "iat": int(time.time()),
        "exp": int(time.time()) + expires_in_seconds,
    }

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("utf-8")
    signature = hmac.new(settings.SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()
    signature_b64 = _b64url_encode(signature)
    return f"{header_b64}.{payload_b64}.{signature_b64}"


def signup_api(request):
    if request.method != "POST":
        return JsonResponse({"error": "Only POST method is allowed."}, status=405)

    try:
        body = json.loads(request.body.decode("utf-8") or "{}")
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON payload."}, status=400)

    username = (body.get("username") or "").strip()
    password = body.get("password") or ""

    if not username or not password:
        return JsonResponse({"error": "Username and password are required."}, status=400)

    if len(password) < 6:
        return JsonResponse({"error": "Password must be at least 6 characters."}, status=400)

    if User.objects.filter(username=username).exists():
        return JsonResponse({"error": "Username already exists."}, status=409)

    user = User.objects.create_user(username=username, password=password)
    token = _make_jwt(user.username)
    return JsonResponse(
        {
            "message": "Sign up successful.",
            "token": token,
            "username": user.username,
        },
        status=201,
    )


def signin_api(request):
    if request.method != "POST":
        return JsonResponse({"error": "Only POST method is allowed."}, status=405)

    try:
        body = json.loads(request.body.decode("utf-8") or "{}")
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON payload."}, status=400)

    username = (body.get("username") or "").strip()
    password = body.get("password") or ""

    if not username or not password:
        return JsonResponse({"error": "Username and password are required."}, status=400)

    user = authenticate(request, username=username, password=password)
    if user is None:
        return JsonResponse({"error": "Invalid username or password."}, status=401)

    token = _make_jwt(user.username)
    return JsonResponse({"message": "Sign in successful.", "token": token, "username": user.username})


def upload_video(request):
    selected_media_type = (request.POST.get("media_type") or request.GET.get("media_type") or "video").strip().lower()
    if selected_media_type not in {"video", "image"}:
        selected_media_type = "video"

    context = {
        "active_page": "upload",
        "media_type": selected_media_type,
        "processing_steps": _processing_steps(selected_media_type),
    }

    if request.method == "POST":
        uploaded_media = request.FILES.get("media") or request.FILES.get("video") or request.FILES.get("image")

        if not uploaded_media:
            context["error"] = "Please choose a file before uploading."

        if uploaded_media:
            video_obj = None
            try:
                if selected_media_type == "image":
                    video_obj = Video.objects.create(media_type="image", image=uploaded_media)
                    result = _process_image(video_obj)
                else:
                    video_obj = Video.objects.create(media_type="video", video=uploaded_media)
                    result = _process_video(video_obj)

                context.update(result)
                context["success"] = "Your media is now secure."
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
                "merkle_root": result["merkle_root"],
                "signature_status": result["signature_status"],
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
    candidate_media = request.FILES.get("media") or request.FILES.get("video") or request.FILES.get("image")

    if not verification_id:
        return JsonResponse({"error": "Verification ID is required for tamper check."}, status=400)
    if not candidate_media:
        return JsonResponse({"error": "Please upload a media file to re-verify."}, status=400)

    original = Video.objects.filter(capture_id=verification_id).first()
    if not original:
        return JsonResponse({"error": "Verification ID not found in Verixa records."}, status=404)

    original_media_type = original.media_type or "video"
    original_signature = _get_stored_signature(original)
    if not original_signature or not original.public_key:
        return JsonResponse({"error": "Original proof data is incomplete for this verification ID."}, status=400)

    candidate = None
    try:
        if original_media_type == "image":
            candidate = Video.objects.create(media_type="image", image=candidate_media)
            candidate_path = candidate.image.path
            candidate_hash = _file_sha256(candidate_path)

            original_path = _get_media_path(original)
            original_hash = original.media_hash or (_file_sha256(original_path) if original_path else None)
            if not original_hash:
                return JsonResponse({"error": "Original image hash is missing for this verification ID."}, status=400)

            signature_state = verify_hash_signature(original_hash, original.public_key, original_signature)
            integrity_status = "AUTHENTIC ✅" if candidate_hash == original_hash and signature_state.startswith("AUTHENTIC") else "TAMPERED ❌"

            ai_result = analyze_image_ai_risk(candidate_path, include_region_details=True)
            candidate.ai_risk_score = ai_result["risk_score"]
            candidate.ai_detection_status = ai_result["status"]
            candidate.save(update_fields=["ai_risk_score", "ai_detection_status"])

            is_integrity_ok = integrity_status.startswith("AUTHENTIC")
            is_ai_suspected = ai_result["status"] == "AI_MODIFIED_SUSPECTED"

            if is_integrity_ok and not is_ai_suspected:
                final_status = "AUTHENTIC"
                message = "No modification detected and AI risk is low."
            elif not is_integrity_ok and is_ai_suspected:
                final_status = "TAMPERED + AI_SUSPECTED"
                message = "Tampering detected and AI tamper artifacts are suspected."
            elif not is_integrity_ok:
                final_status = "TAMPERED"
                message = "Tampering detected. Candidate does not match original proof."
            else:
                final_status = "AI_SUSPECTED"
                message = "Integrity matched original proof, but AI tamper artifacts are suspected."

            return JsonResponse(
                {
                    "verification_id": str(original.capture_id),
                    "capture_id": str(original.capture_id),
                    "media_type": "image",
                    "verification_status": final_status,
                    "integrity_status": integrity_status,
                    "is_authentic": final_status == "AUTHENTIC",
                    "hash_value": original_hash,
                    "signature_status": signature_state,
                    "ai_detection_status": ai_result["status"],
                    "ai_risk_score": ai_result["risk_score"],
                    "ai_reason": ai_result["reason"],
                    "suspicious_regions": ai_result.get("suspicious_regions") or [],
                    "message": message,
                }
            )

        candidate = Video.objects.create(media_type="video", video=candidate_media)
        candidate_hash = _file_sha256(candidate.video.path)
        original_path = _get_media_path(original)
        original_hash = original.media_hash or (_file_sha256(original_path) if original_path else None)
        verified_hash = None
        if original.verified_video:
            try:
                verified_hash = _file_sha256(original.verified_video.path)
            except Exception:
                verified_hash = None

        # Accept exact-file matches for both original source and Verixa verified exports.
        if original_hash and (candidate_hash == original_hash or (verified_hash and candidate_hash == verified_hash)):
            ai_result = analyze_video_ai_risk(candidate.video.path)
            candidate.ai_risk_score = ai_result["risk_score"]
            candidate.ai_detection_status = ai_result["status"]
            candidate.save(update_fields=["ai_risk_score", "ai_detection_status"])

            return JsonResponse(
                {
                    "verification_id": str(original.capture_id),
                    "capture_id": str(original.capture_id),
                    "media_type": "video",
                    "verification_status": "AUTHENTIC",
                    "integrity_status": "AUTHENTIC ✅",
                    "is_authentic": True,
                    "hash_value": original.merkle_root,
                    "signature_status": "ECDSA VERIFIED",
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
                "media_type": "video",
                "verification_status": final_status,
                "integrity_status": integrity_status,
                "is_authentic": final_status == "AUTHENTIC",
                "hash_value": original.merkle_root,
                "signature_status": "ECDSA VERIFIED" if integrity_status.startswith("AUTHENTIC") else "SIGNATURE/CONTENT INVALID",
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


def ai_tamper_analysis(request):
    if request.method != "POST":
        return JsonResponse({"error": "Only POST method is allowed."}, status=405)

    media = request.FILES.get("media") or request.FILES.get("video") or request.FILES.get("image")
    if not media:
        return JsonResponse({"error": "Please upload a media file for AI analysis."}, status=400)

    media_type = (request.POST.get("media_type") or "").strip().lower()
    if media_type not in {"video", "image"}:
        content_type = (getattr(media, "content_type", "") or "").lower()
        media_type = "image" if content_type.startswith("image/") else "video"

    probe = None
    try:
        if media_type == "image":
            probe = Video.objects.create(media_type="image", image=media)
            ai_result = analyze_image_ai_risk(probe.image.path, include_region_details=True)
        else:
            probe = Video.objects.create(media_type="video", video=media)
            ai_result = analyze_video_ai_risk(probe.video.path, include_frame_details=True)

        raw_risk_score = float(ai_result.get("risk_score") or 0.0)
        risk_percent = raw_risk_score * 100.0 if raw_risk_score <= 1.0 else raw_risk_score
        risk_percent = max(0.0, min(100.0, risk_percent))

        if media_type == "image":
            if risk_percent < 30:
                risk_level = "Low"
            elif risk_percent < 55:
                risk_level = "Medium"
            else:
                risk_level = "High"
        elif risk_percent < 35:
            risk_level = "Low"
        elif risk_percent < 70:
            risk_level = "Medium"
        else:
            risk_level = "High"

        synthetic_percent = float(ai_result.get("synthetic_score") or 0.0)
        if synthetic_percent <= 1.0:
            synthetic_percent *= 100.0
        anomaly_percent = float(ai_result.get("anomaly_score") or 0.0)
        if anomaly_percent <= 1.0:
            anomaly_percent *= 100.0

        if media_type == "image":
            is_tampered = (
                ai_result.get("status") == "AI_MODIFIED_SUSPECTED"
                or risk_percent >= 45
                or synthetic_percent >= 55
            )
        else:
            is_tampered = ai_result.get("status") == "AI_MODIFIED_SUSPECTED" or risk_percent >= 60

        confidence_score = round(risk_percent if is_tampered else max(0.0, 100.0 - risk_percent), 2)

        suspicious_frames = ai_result.get("suspicious_frame_indices") or []
        suspicious_regions = ai_result.get("suspicious_regions") or []

        return JsonResponse(
            {
                "result": "Possible Tampering Detected ⚠️" if is_tampered else "No Tampering Detected ✅",
                "is_tampered": is_tampered,
                "media_type": media_type,
                "confidence_score": confidence_score,
                "risk_level": risk_level,
                "synthetic_score": round(synthetic_percent, 2),
                "anomaly_score": round(anomaly_percent, 2),
                "ai_detection_status": ai_result.get("status") or "UNAVAILABLE",
                "ai_risk_score": round(risk_percent, 2),
                "ai_reason": ai_result.get("reason") or "No additional details available.",
                "suspicious_frames": suspicious_frames,
                "suspicious_regions": suspicious_regions,
            }
        )
    except Exception as exc:
        return JsonResponse({"error": f"AI tamper analysis failed: {exc}"}, status=400)
    finally:
        if probe is not None:
            probe.delete()


def dashboard(request):
    query = request.GET.get("q", "").strip()
    status_filter = request.GET.get("status", "all")

    videos_qs = Video.objects.all().order_by("-uploaded_at")

    if query:
        videos_qs = videos_qs.filter(Q(video__icontains=query) | Q(image__icontains=query))

    processed_videos = []
    for item in videos_qs:
        if (not item.merkle_root and not item.media_hash) or not item.public_key:
            continue

        status = item.ai_detection_status or "PENDING"

        signature_to_verify = _get_stored_signature(item)

        if (item.merkle_root or item.media_hash) and signature_to_verify and item.public_key:
            try:
                if (item.media_type or "video") == "image":
                    hash_to_verify = item.media_hash
                    if not hash_to_verify:
                        media_path = _get_media_path(item)
                        hash_to_verify = _file_sha256(media_path) if media_path else None
                    status = verify_hash_signature(hash_to_verify, item.public_key, signature_to_verify) if hash_to_verify else "ERROR"
                else:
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
                "id": item.id,
                "name": _get_media_name(item),
                "media_type": item.media_type or "video",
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


def dashboard_delete_item(request):
    if request.method != "POST":
        return JsonResponse({"error": "Only POST method is allowed."}, status=405)

    video_id = (request.POST.get("video_id") or "").strip()
    capture_id = (request.POST.get("capture_id") or "").strip()

    item = None
    if video_id.isdigit():
        item = Video.objects.filter(id=int(video_id)).first()
    if item is None and capture_id:
        item = Video.objects.filter(capture_id=capture_id).first()

    if item:
        item.delete()

    return redirect(request.META.get("HTTP_REFERER", "/dashboard/"))