from django.contrib import admin
from .models import ScanRecord

@admin.register(ScanRecord)
class ScanRecordAdmin(admin.ModelAdmin):
    list_display = ('filename', 'result', 'confidence', 'scan_date')
    search_fields = ('filename', 'result')
    list_filter = ('result', 'scan_date')
