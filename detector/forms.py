# scanner/forms.py
from django import forms

class FileUploadForm(forms.Form):
    file = forms.FileField(label='Upload a file for analysis')
