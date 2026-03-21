import uuid

from django.db import models


class Video(models.Model):
    MEDIA_CHOICES = (
        ("video", "Video"),
        ("image", "Image"),
    )

    capture_id = models.UUIDField(default=uuid.uuid4, editable=False, db_index=True)

    media_type = models.CharField(max_length=10, choices=MEDIA_CHOICES, default="video")
    video = models.FileField(upload_to='videos/', null=True, blank=True)
    image = models.FileField(upload_to='images/', null=True, blank=True)
    verified_video = models.FileField(upload_to='verified_videos/', null=True, blank=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    media_hash = models.CharField(max_length=256, null=True, blank=True)
    merkle_root = models.CharField(max_length=256, null=True)
    signature = models.TextField(null=True)
    public_key = models.TextField(null=True)
    ai_risk_score = models.FloatField(null=True, blank=True)
    ai_detection_status = models.CharField(max_length=64, null=True, blank=True)


class SecureCredential(models.Model):
    video = models.OneToOneField(Video, on_delete=models.CASCADE, related_name='secure_credential')
    encrypted_signature = models.TextField()
    encrypted_private_key = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)