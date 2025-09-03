'''from django.urls import path
from . import views

urlpatterns = [
    path('', views.index, name='index'),
    path('analyze/', views.analyze_file, name='analyze'), 
   # path('download/', views.download_report, name='download_report'),# ✅ this view is defined in views.py
  # path('download-report/', views.download_report, name='download_report'),
   path('download/', views.download_report, name='download_report'),
]'''
from django.urls import path
from . import views

urlpatterns = [
    path('', views.index, name='index'),
    path('analyze/', views.analyze_file, name='analyze_file'),
    path('download/', views.download_report, name='download_report'),
    path('download/', views.download_report, name='download_report'),
    path('', views.home, name='home'),           # main page (index.html)
    path('signup/', views.signup_view, name='signup'),
    path('login/', views.login_view, name='login'),
    path('logout/', views.logout_view, name='logout'),
    path('analyze/', views.analyze_file, name='analyze'),
]

