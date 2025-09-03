'''import os
import joblib
import pandas as pd
from django.shortcuts import render
from django.conf import settings
from django.core.files.storage import FileSystemStorage
from .extract_features import extract_features

# ✅ Model and feature column paths
MODEL_PATH = os.path.join(settings.BASE_DIR, "model", "model/malware_model.pkl")
FEATURE_PATH = os.path.join(settings.BASE_DIR, "model", "model/feature_columns.txt")

# ✅ Try loading model once when server starts
model = None
feature_columns = []
model_load_error = None

try:
    model = joblib.load(MODEL_PATH)
    with open(FEATURE_PATH, "r") as f:
        feature_columns = [line.strip() for line in f]
    print("✅ Model and features loaded successfully")
except Exception as e:
    model_load_error = str(e)
    print("❌ Error loading model:", model_load_error)

# ✅ Home Page
def index(request):
    return render(request, "detector/index.html")

# ✅ Detection View
def detect(request):
    if request.method == "POST" and request.FILES.get("file"):
        if model is None:
            return render(request, "detector/result.html", {
                "result": f"Model not loaded: {model_load_error}",
                "confidence": 0
            })

        # ✅ Save uploaded file
        uploaded_file = request.FILES["file"]
        fs = FileSystemStorage()
        filename = fs.save(uploaded_file.name, uploaded_file)
        file_path = os.path.join(settings.MEDIA_ROOT, filename)

        try:
            # ✅ Extract features
            features = extract_features(file_path)

            # ✅ Predict
            df = pd.DataFrame([features])[feature_columns]
            prediction = model.predict(df)[0]
            confidence = model.predict_proba(df)[0][prediction]

            return render(request, "detector/result.html", {
                "result": "Malicious" if prediction else "Benign",
                "confidence": round(confidence * 100, 2)
            })

        except Exception as e:
            return render(request, "detector/result.html", {
                "result": f"Prediction Error: {str(e)}",
                "confidence": 0
            })

    return render(request, "detector/index.html")
import os
import joblib
import pandas as pd
import shap
import matplotlib.pyplot as plt
import base64
from io import BytesIO
from lime.lime_tabular import LimeTabularExplainer

from django.shortcuts import render
from django.conf import settings
from django.core.files.storage import FileSystemStorage
from .extract_features import extract_features

# ✅ Load model and feature columns ONCE when server starts
MODEL_PATH = os.path.join(settings.BASE_DIR, "model", "model/malware_model.pkl")
FEATURE_PATH = os.path.join(settings.BASE_DIR, "model", "model/feature_columns.txt")

model = None
feature_columns = []
model_load_error = ""

try:
    model = joblib.load(MODEL_PATH)
    with open(FEATURE_PATH) as f:
        feature_columns = [line.strip() for line in f]
except Exception as e:
    model_load_error = str(e)
    print("❌ Error loading model:", model_load_error)


def index(request):
    return render(request, "detector/index.html")


def detect(request):
    if request.method == "POST" and request.FILES.get("file"):
        if model is None:
            return render(request, "detector/result.html", {
                "result": f"Model not loaded: {model_load_error}",
                "confidence": 0
            })

        uploaded_file = request.FILES["file"]
        fs = FileSystemStorage()
        filename = fs.save(uploaded_file.name, uploaded_file)
        full_path = os.path.join(settings.MEDIA_ROOT, filename)

        try:
            features = extract_features(full_path)
            df = pd.DataFrame([features])[feature_columns]

            prediction = model.predict(df)[0]
            confidence = model.predict_proba(df)[0][prediction]

            # 🔍 SHAP Explanation (Bar Plot)
            explainer_shap = shap.TreeExplainer(model)
            shap_values = explainer_shap.shap_values(df)

            plt.figure()
            shap.summary_plot(shap_values, df, plot_type="bar", show=False)
            buf = BytesIO()
            plt.savefig(buf, format="png")
            buf.seek(0)
            shap_img = base64.b64encode(buf.read()).decode("utf-8")
            plt.close()

            # 🔍 LIME Explanation
            lime_explainer = LimeTabularExplainer(
                training_data=df.values,
                feature_names=feature_columns,
                class_names=["Benign", "Malicious"],
                mode="classification"
            )
            lime_exp = lime_explainer.explain_instance(df.values[0], model.predict_proba)
            lime_html = lime_exp.as_html()

            return render(request, "detector/result.html", {
                "result": "Malicious" if prediction else "Benign",
                "confidence": round(confidence * 100, 2),
                "shap_img": shap_img,
                "lime_html": lime_html
            })

        except Exception as e:
            return render(request, "detector/result.html", {
                "result": "Error during prediction",
                "confidence": 0,
                "shap_img": "",
                "lime_html": f"<p>Error: {str(e)}</p>"
            })

    return render(request, "detector/index.html")

import os
import requests
import tempfile
import time
from django.conf import settings
from django.shortcuts import render
from .forms import FileUploadForm


def virustotal_scan(file_path):
    api_key = settings.VIRUSTOTAL_API_KEY
    upload_url = 'https://www.virustotal.com/api/v3/files'

    # Upload file
    with open(file_path, 'rb') as file:
        response = requests.post(
            upload_url,
            headers={'x-apikey': api_key},
            files={'file': file}
        )

    if response.status_code != 200:
        return {'error': 'Upload to VirusTotal failed.'}

    try:
        analysis_id = response.json()['data']['id']
    except KeyError:
        return {'error': 'Invalid response from VirusTotal'}

    # Poll the analysis report
    analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"

    max_attempts = 20       # ⬅️ Try up to 20 times
    delay_seconds = 5       # ⬅️ Wait 5 seconds between tries

    for _ in range(max_attempts):
        res = requests.get(analysis_url, headers={'x-apikey': api_key})
        if res.status_code != 200:
            time.sleep(delay_seconds)
            continue
        data = res.json()
        if data.get('data', {}).get('attributes', {}).get('status') == 'completed':
            return data['data']['attributes']['stats']
        time.sleep(delay_seconds)

    return {'error': 'Scan still pending after multiple attempts. Please try again later.'}



def analyze_file(request):
    result = None

    if request.method == 'POST':
        form = FileUploadForm(request.POST, request.FILES)
        if form.is_valid():
            uploaded_file = form.cleaned_data['file']

            # Save the file temporarily
            temp_dir = tempfile.gettempdir()
            temp_path = os.path.join(temp_dir, uploaded_file.name)

            with open(temp_path, 'wb+') as destination:
                for chunk in uploaded_file.chunks():
                    destination.write(chunk)

            # Call the VirusTotal scan function
            vt_result = virustotal_scan(temp_path)

            # Construct the result dictionary
            result = {
                'classification': 'Malware',
                'confidence': 0.9231,
                'shap': 'Coming soon',
                'lime': 'Coming soon',
                'virustotal': vt_result,
            }

            # Clean up the temporary file
            os.remove(temp_path)

    else:
        form = FileUploadForm()

    return render(request, 'detector/result.html', {'form': form, 'result': result})'''
    
    
    
'''import os
import joblib
import pandas as pd
import shap
import base64
import time
import requests
import matplotlib.pyplot as plt

from io import BytesIO
from lime.lime_tabular import LimeTabularExplainer
from django.shortcuts import render
from django.core.files.storage import FileSystemStorage
from django.conf import settings
from .forms import FileUploadForm
from .extract_features import extract_features

# Load model + features
MODEL_PATH = os.path.join(settings.BASE_DIR, "model", "model/malware_model.pkl")
FEATURE_PATH = os.path.join(settings.BASE_DIR, "model", "model/feature_columns.txt")
model, feature_columns, model_error = None, [], None

try:
    model = joblib.load(MODEL_PATH)
    with open(FEATURE_PATH, "r") as f:
        feature_columns = [line.strip() for line in f]
    print("✅ Model and features loaded.")
except Exception as e:
    model_error = str(e)
    print("❌ Failed to load model or features:", model_error)


# === Home Page ===
def index(request):
    return render(request, "detector/index.html")


# === ML-based Detection Only ===
def detect(request):
    result = {}
    shap_img = ""
    lime_html = ""

    if request.method == "POST":
        form = FileUploadForm(request.POST, request.FILES)
        if form.is_valid():
            uploaded_file = form.cleaned_data["file"]
            fs = FileSystemStorage()
            filename = fs.save(uploaded_file.name, uploaded_file)
            file_path = os.path.join(settings.MEDIA_ROOT, filename)

            try:
                # Prediction
                features = extract_features(file_path)
                df = pd.DataFrame([features])[feature_columns]
                prediction = model.predict(df)[0]
                confidence = model.predict_proba(df)[0][prediction]

                # SHAP
                explainer_shap = shap.TreeExplainer(model)
                shap_values = explainer_shap.shap_values(df)

                plt.figure()
                shap.summary_plot(shap_values, df, plot_type="bar", show=False)
                buf = BytesIO()
                plt.savefig(buf, format="png")
                shap_img = base64.b64encode(buf.getvalue()).decode("utf-8")
                plt.close()

                # LIME
                lime_explainer = LimeTabularExplainer(
                    training_data=df.values,
                    feature_names=feature_columns,
                    class_names=["Benign", "Malicious"],
                    mode="classification"
                )
                lime_exp = lime_explainer.explain_instance(df.values[0], model.predict_proba)
                lime_html = lime_exp.as_html()

                result = {
                    "result": "Malicious" if prediction else "Benign",
                    "confidence": round(confidence * 100, 2)
                }

            except Exception as e:
                result = {
                    "result": f"Error: {str(e)}",
                    "confidence": 0
                }

            if os.path.exists(file_path):
                os.remove(file_path)
    else:
        form = FileUploadForm()

    return render(request, "detector/result.html", {
        "form": form,
        "result": result,
        "shap_img": shap_img,
        "lime_html": lime_html,
        "virustotal": None  # not used in this view
    })


# === VirusTotal Scan Only ===
def virustotal_scan(file_path):
    api_key = settings.VIRUSTOTAL_API_KEY
    url = "https://www.virustotal.com/api/v3/files"

    with open(file_path, "rb") as f:
        response = requests.post(url, headers={"x-apikey": api_key}, files={"file": f})

    if response.status_code != 200:
        return {"error": "Upload to VirusTotal failed."}

    try:
        analysis_id = response.json()["data"]["id"]
    except KeyError:
        return {"error": "Invalid VirusTotal response."}

    report_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    for _ in range(20):  # max wait = 100 sec
        res = requests.get(report_url, headers={"x-apikey": api_key})
        if res.status_code != 200:
            time.sleep(5)
            continue
        data = res.json()
        if data["data"]["attributes"]["status"] == "completed":
            return data["data"]["attributes"]["stats"]
        time.sleep(5)

    return {"error": "VirusTotal scan timed out."}


def analyze_file(request):
    result = None
    if request.method == "POST":
        form = FileUploadForm(request.POST, request.FILES)
        if form.is_valid():
            uploaded_file = form.cleaned_data["file"]
            fs = FileSystemStorage()
            filename = fs.save(uploaded_file.name, uploaded_file)
            file_path = os.path.join(settings.MEDIA_ROOT, filename)

            try:
                vt_result = virustotal_scan(file_path)
                result = {
                    "virustotal": vt_result
                }
            except Exception as e:
                result = {
                    "virustotal": {"error": str(e)}
                }

            if os.path.exists(file_path):
                os.remove(file_path)
    else:
        form = FileUploadForm()

    return render(request, "detector/result.html", {
        "form": form,
        "result": None,
        "shap_img": None,
        "lime_html": None,
        "virustotal": result["virustotal"] if result else None
    })'''






















'''import os
import joblib
import pandas as pd
import shap
import base64
import time
import tempfile
import requests
import matplotlib.pyplot as plt

from io import BytesIO
from lime.lime_tabular import LimeTabularExplainer
from django.shortcuts import render
from django.core.files.storage import FileSystemStorage
from django.conf import settings
from .forms import FileUploadForm
from .extract_features import extract_features
import matplotlib
matplotlib.use('Agg') 
# === Model Setup ===
MODEL_PATH = os.path.join(settings.BASE_DIR, "model", "model/malware_model.pkl")
FEATURE_PATH = os.path.join(settings.BASE_DIR, "model", "model/feature_columns.txt")

model = None
feature_columns = []
model_error = None

try:
    model = joblib.load(MODEL_PATH)
    with open(FEATURE_PATH, "r") as f:
        feature_columns = [line.strip() for line in f]
    print("✅ Model and features loaded.")
except Exception as e:
    model_error = str(e)
    print("❌ Failed to load model or features:", model_error)

# === VirusTotal Scanner ===
def virustotal_scan(file_path):
    api_key = settings.VIRUSTOTAL_API_KEY
    url = "https://www.virustotal.com/api/v3/files"

    with open(file_path, "rb") as f:
        response = requests.post(url, headers={"x-apikey": api_key}, files={"file": f})

    if response.status_code != 200:
        return {"error": "Upload to VirusTotal failed."}

    try:
        analysis_id = response.json()["data"]["id"]
    except KeyError:
        return {"error": "Invalid VirusTotal response."}

    report_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    for _ in range(20):  # Max 100 seconds
        res = requests.get(report_url, headers={"x-apikey": api_key})
        if res.status_code != 200:
            time.sleep(5)
            continue
        data = res.json()
        if data["data"]["attributes"]["status"] == "completed":
            return data["data"]["attributes"]["stats"]
        time.sleep(5)

    return {"error": "VirusTotal scan timed out."}

# === Unified Analysis View ===
def analyze_file(request):
    result = None
    shap_img = ""
    lime_html = ""

    if request.method == "POST":
        form = FileUploadForm(request.POST, request.FILES)
        if form.is_valid():
            uploaded_file = form.cleaned_data["file"]
            fs = FileSystemStorage()
            filename = fs.save(uploaded_file.name, uploaded_file)
            file_path = os.path.join(settings.MEDIA_ROOT, filename)

            try:
                # === Extract Features and Predict
                features = extract_features(file_path)
                df = pd.DataFrame([features])[feature_columns]
                prediction = model.predict(df)[0]
                confidence = model.predict_proba(df)[0][prediction]

                # === SHAP Bar Plot
                explainer = shap.TreeExplainer(model)
                shap_values = explainer.shap_values(df)

                plt.figure()
                shap.summary_plot(shap_values, df, plot_type="bar", show=False)
                buf = BytesIO()
                plt.savefig(buf, format="png")
                shap_img = base64.b64encode(buf.getvalue()).decode("utf-8")
                plt.close()

                # === LIME HTML Explanation
                lime_explainer = LimeTabularExplainer(
                    training_data=df.values,
                    feature_names=feature_columns,
                    class_names=["Benign", "Malicious"],
                    mode="classification"
                )
                lime_exp = lime_explainer.explain_instance(df.values[0], model.predict_proba)
                lime_html = lime_exp.as_html()

                # === VirusTotal Scan
                vt_result = virustotal_scan(file_path)

                result = {
                    "result": "Malicious" if prediction else "Benign",
                    "confidence": round(confidence * 100, 2),
                    "shap": shap_img,
                    "lime": lime_html,
                    "virustotal": vt_result
                }

            except Exception as e:
                result = {
                    "result": f"Error: {str(e)}",
                    "confidence": 0,
                    "shap": "",
                    "lime": f"<p>{str(e)}</p>",
                    "virustotal": {}
                }

            # Clean up
            if os.path.exists(file_path):
                os.remove(file_path)
    else:
        form = FileUploadForm()

    return render(request, "detector/result.html", {
        "form": form,
        "result": result,
        "shap_img": shap_img,
        "lime_html": lime_html,
        "virustotal": result["virustotal"] if result else None
    })


# === Home Page ===
def index(request):
    return render(request, "detector/index.html")'''
    
    
    
    
    
import os
import time
import joblib
import shap
import base64
import requests
import tempfile
import pdfkit
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

from io import BytesIO
from lime.lime_tabular import LimeTabularExplainer
from django.shortcuts import render
from django.http import HttpResponse
from django.template.loader import render_to_string
from django.views.decorators.csrf import csrf_exempt
from django.conf import settings
from django.core.files.storage import FileSystemStorage
from .forms import FileUploadForm
from .extract_features import extract_features
from django.shortcuts import render
from .models import ScanRecord
import joblib
import os
import pandas as pd

# === Load Model & Feature Columns ===
MODEL_PATH = os.path.join(settings.BASE_DIR, "model", "model/malware_model.pkl")
FEATURE_PATH = os.path.join(settings.BASE_DIR, "model", "model/feature_columns.txt")

model, feature_columns, model_error = None, [], None
try:
    model = joblib.load(MODEL_PATH)
    with open(FEATURE_PATH, "r") as f:
        feature_columns = [line.strip() for line in f]
    print("✅ Model and features loaded.")
except Exception as e:
    model_error = str(e)
    print("❌ Model load failed:", model_error)


# === VirusTotal Integration ===
def virustotal_scan(file_path):
    api_key = settings.VIRUSTOTAL_API_KEY
    url = "https://www.virustotal.com/api/v3/files"
    with open(file_path, "rb") as f:
        response = requests.post(url, headers={"x-apikey": api_key}, files={"file": f})
    if response.status_code != 200:
        return {"error": "Upload to VirusTotal failed."}
    try:
        analysis_id = response.json()["data"]["id"]
    except KeyError:
        return {"error": "Invalid VirusTotal response."}
    report_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    for _ in range(20):
        res = requests.get(report_url, headers={"x-apikey": api_key})
        if res.status_code != 200:
            time.sleep(5)
            continue
        data = res.json()
        if data["data"]["attributes"]["status"] == "completed":
            return data["data"]["attributes"]["stats"]
        time.sleep(5)
    return {"error": "VirusTotal scan timed out."}


# === Analysis View with PDF and Explainability ===
'''def analyze_file(request):
    shap_img = ""
    lime_html = ""
    result = {}

    if request.method == "POST":
        form = FileUploadForm(request.POST, request.FILES)
        if form.is_valid():
            uploaded_file = form.cleaned_data["file"]
            fs = FileSystemStorage()
            filename = fs.save(uploaded_file.name, uploaded_file)
            file_path = os.path.join(settings.MEDIA_ROOT, filename)

            try:
                features = extract_features(file_path)
                df = pd.DataFrame([features])[feature_columns]
                prediction = model.predict(df)[0]
                confidence = model.predict_proba(df)[0][prediction]

                # === SHAP
                explainer = shap.TreeExplainer(model)
                shap_values = explainer.shap_values(df)
                plt.figure()
                shap.summary_plot(shap_values, df, plot_type="bar", show=False)
                buf = BytesIO()
                plt.savefig(buf, format="png")
                shap_img = base64.b64encode(buf.getvalue()).decode("utf-8")
                plt.close()

                # === LIME
                lime_explainer = LimeTabularExplainer(
                    training_data=df.values,
                    feature_names=feature_columns,
                    class_names=["Benign", "Malicious"],
                    mode="classification"
                )
                lime_exp = lime_explainer.explain_instance(df.values[0], model.predict_proba)
                lime_html = lime_exp.as_html()

                # === VirusTotal
                vt_result = virustotal_scan(file_path)
                ScanRecord.objects.create(
            filename=uploaded_file.name,
            result=result_label,
            confidence=confidence_percent
        )

                result = {
                    "filename": uploaded_file.name,
                    "result": "Malicious" if prediction else "Benign",
                    "confidence": round(confidence * 100, 2),
                    "shap_img": shap_img,
                    "lime_html": lime_html,
                    "virustotal": vt_result
                }

            except Exception as e:
                result = {
                    "result": f"Error: {str(e)}",
                    "confidence": 0,
                    "shap_img": "",
                    "lime_html": f"<p>{str(e)}</p>",
                    "virustotal": {}
                }

            if os.path.exists(file_path):
                os.remove(file_path)

    else:
        form = FileUploadForm()

    return render(request, "detector/result.html", {
        "form": FileUploadForm(),
        "result": result,
        "shap_img": shap_img,
        "lime_html": lime_html,
        "virustotal": result.get("virustotal", None)
    })'''
from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import User
from django.contrib import messages

def home(request):
    return render(request, 'detector/index.html')

# -------- SIGN UP --------
def signup_view(request):
    if request.method == "POST":
        username = request.POST.get("username")
        password1 = request.POST.get("password1")
        password2 = request.POST.get("password2")

        if password1 != password2:
            messages.error(request, "Passwords do not match.")
            return redirect("home")

        if User.objects.filter(username=username).exists():
            messages.error(request, "Username already exists.")
            return redirect("home")

        user = User.objects.create_user(username=username, password=password1)
        login(request, user)  # log them in immediately
        return redirect("home")

    return redirect("home")

# -------- LOGIN --------
def login_view(request):
    if request.method == "POST":
        username = request.POST.get("username")
        password = request.POST.get("password")
        user = authenticate(request, username=username, password=password)

        if user is not None:
            login(request, user)
            return redirect("home")
        else:
            messages.error(request, "Invalid username or password.")
            return redirect("home")

    return redirect("home")

# -------- LOGOUT --------
def logout_view(request):
    logout(request)
    return redirect("home")    
def analyze_file(request):
    shap_img = ""
    lime_html = ""
    result = {}

    if request.method == "POST":
        form = FileUploadForm(request.POST, request.FILES)
        if form.is_valid():
            uploaded_file = form.cleaned_data["file"]
            fs = FileSystemStorage()
            filename = fs.save(uploaded_file.name, uploaded_file)
            file_path = os.path.join(settings.MEDIA_ROOT, filename)

            try:
                features = extract_features(file_path)
                df = pd.DataFrame([features])[feature_columns]
                prediction = model.predict(df)[0]
                confidence = model.predict_proba(df)[0][prediction]

                # === Convert for display ===
                result_label = "Malicious" if prediction else "Benign"
                confidence_percent = round(confidence * 100, 2)

                # === SHAP
                explainer = shap.TreeExplainer(model)
                shap_values = explainer.shap_values(df)
                plt.figure()
                shap.summary_plot(shap_values, df, plot_type="bar", show=False)
                buf = BytesIO()
                plt.savefig(buf, format="png")
                shap_img = base64.b64encode(buf.getvalue()).decode("utf-8")
                plt.close()

                # === LIME
                lime_explainer = LimeTabularExplainer(
                    training_data=df.values,
                    feature_names=feature_columns,
                    class_names=["Benign", "Malicious"],
                    mode="classification"
                )
                lime_exp = lime_explainer.explain_instance(df.values[0], model.predict_proba)
                lime_html = lime_exp.as_html()

                # === VirusTotal
                vt_result = virustotal_scan(file_path)

                # ✅ Save to database
                ScanRecord.objects.create(
                    filename=uploaded_file.name,
                    result=result_label,
                    confidence=confidence_percent,
                    shap_image=shap_img,
                    lime_html=lime_html,
                    virustotal_data=str(vt_result)
                )

                # Final result dictionary
                '''result = {
                    "filename": uploaded_file.name,
                    "result": result_label,
                    "confidence": confidence_percent,
                    "shap_img": shap_img,
                    "lime_html": lime_html,
                    "virustotal": vt_result
                }'''
                result = {
                    "filename": uploaded_file.name,
                     "result": result_label,
                    "confidence": confidence_percent,
                    "shap_img": shap_img,
                    "lime_html": lime_html,
                    "virustotal": vt_result
                }

                return render(request, "detector/result.html", {
                    "form": form,
                    "result": result,
                    "shap_img": shap_img,
                    "lime_html": lime_html,
                    "virustotal": result.get("virustotal", None)
                })


            except Exception as e:
                result = {
                    "result": f"Error: {str(e)}",
                    "confidence": 0,
                    "shap_img": "",
                    "lime_html": f"<p>{str(e)}</p>",
                    "virustotal": {}
                }

            if os.path.exists(file_path):
                os.remove(file_path)

    else:
        form = FileUploadForm()

    return render(request, "detector/result.html", {
        "form": form,
        "result": result,
        "shap_img": shap_img,
        "lime_html": lime_html,
        "virustotal": result.get("virustotal", None)
    })



# === PDF Download View ===
'''from django.http import HttpResponse
from reportlab.pdfgen import canvas
import io

def download_report(request):
    # Create an in-memory buffer
    buffer = io.BytesIO()
    
    # Create a PDF object
    p = canvas.Canvas(buffer)
    p.drawString(100, 800, "🧪 Malware Analysis Report")
    p.drawString(100, 770, "Classification: Malicious")
    p.drawString(100, 740, "Confidence: 95%")
    p.drawString(100, 710, "Explainability: SHAP + LIME")

    # Finalize the PDF
    p.showPage()
    p.save()

    # Rewind the buffer
    buffer.seek(0)

    # Create response
    response = HttpResponse(buffer, content_type='application/pdf')
    response['Content-Disposition'] = 'attachment; filename="malware_report.pdf"'
    return response'''


# === Home Page ===
def index(request):
    return render(request, "detector/index.html")
    
    
from django.views.decorators.csrf import csrf_exempt
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter
import io
import json
from django.http import HttpResponse

from django.views.decorators.csrf import csrf_exempt
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter
import io
import json
from django.http import HttpResponse

@csrf_exempt
def download_report(request):
    if request.method == "POST":
        # Fetch POST data
        filename = request.POST.get("filename", "Unknown File")
        result = request.POST.get("result", "Unknown")
        confidence = request.POST.get("confidence", "0")
        virustotal_data = request.POST.get("virustotal_data", "{}")

        # Try to parse VirusTotal data if it's valid JSON
        try:
            virustotal_dict = json.loads(virustotal_data)
        except Exception:
            virustotal_dict = {}

        # Create in-memory PDF
        buffer = io.BytesIO()
        p = canvas.Canvas(buffer, pagesize=letter)
        width, height = letter

        # Title
        p.setFont("Helvetica-Bold", 16)
        p.drawString(50, height - 50, "🧪 Malware Analysis Report")

        # Main details
        p.setFont("Helvetica", 12)
        p.drawString(50, height - 100, f"File Name: {filename}")
        p.drawString(50, height - 130, f"Classification Result: {result}")
        p.drawString(50, height - 160, f"Confidence: {confidence}%")

        # SHAP & LIME note
        p.drawString(50, height - 200, "Explainability Used:")
        p.drawString(70, height - 220, "- SHAP (Feature Impact)")
        p.drawString(70, height - 240, "- LIME (Local Explanation)")

        # VirusTotal (Optional)
        y = height - 280
        if virustotal_dict and isinstance(virustotal_dict, dict):
            p.setFont("Helvetica-Bold", 13)
            p.drawString(50, y, "🔎 VirusTotal Results:")
            y -= 20
            p.setFont("Helvetica", 11)
            for key, val in virustotal_dict.items():
                p.drawString(70, y, f"{key.capitalize()}: {val}")
                y -= 18
        else:
            p.drawString(50, y, "No VirusTotal data available.")

        # Finalize PDF
        p.showPage()
        p.save()

        buffer.seek(0)
        return HttpResponse(buffer, content_type='application/pdf', headers={
            'Content-Disposition': 'attachment; filename="malware_report.pdf"',
        })

    return HttpResponse("Invalid request method", status=405)

