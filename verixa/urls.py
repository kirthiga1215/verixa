"""
URL configuration for verixa project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/5.2/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.contrib import admin
from django.urls import path
from django.conf import settings
from django.conf.urls.static import static
from verifier import views

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', views.auth_page, name='root_auth'),
    path('home/', views.home_page, name='home'),
    path('auth/', views.auth_page, name='auth_page'),
    path('upload/', views.upload_video, name='upload_video'),
    path('capture/', views.capture_page, name='capture_page'),
    path('tamper-check/', views.tamper_check_page, name='tamper_page'),
    path('api/auth/signup/', views.signup_api, name='signup_api'),
    path('api/auth/signin/', views.signin_api, name='signin_api'),
    path('api/capture/', views.capture_video, name='capture_video'),
    path('api/reverify/', views.reverify_video, name='reverify_video'),
    path('api/ai-tamper/', views.ai_tamper_analysis, name='ai_tamper_analysis'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('dashboard/delete-item/', views.dashboard_delete_item, name='dashboard_delete_item'),
]

if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)