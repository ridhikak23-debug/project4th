from django.db import models

class ScanRecord(models.Model):
    filename = models.CharField(max_length=255)
    result = models.CharField(max_length=20)
    confidence = models.FloatField()
    scan_date = models.DateTimeField(auto_now_add=True)
    shap_image = models.TextField(blank=True)
    lime_html = models.TextField(blank=True)
    virustotal_data = models.TextField(blank=True)

    def __str__(self):
        return f"{self.filename} - {self.result} ({self.confidence}%)"
