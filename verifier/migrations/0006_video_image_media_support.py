from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("verifier", "0005_video_ai_detection_status_video_ai_risk_score"),
    ]

    operations = [
        migrations.AddField(
            model_name="video",
            name="image",
            field=models.FileField(blank=True, null=True, upload_to="images/"),
        ),
        migrations.AddField(
            model_name="video",
            name="media_hash",
            field=models.CharField(blank=True, max_length=256, null=True),
        ),
        migrations.AddField(
            model_name="video",
            name="media_type",
            field=models.CharField(
                choices=[("video", "Video"), ("image", "Image")],
                default="video",
                max_length=10,
            ),
        ),
        migrations.AlterField(
            model_name="video",
            name="video",
            field=models.FileField(blank=True, null=True, upload_to="videos/"),
        ),
    ]
