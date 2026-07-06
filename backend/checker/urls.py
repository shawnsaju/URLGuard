from django.urls import path
from .views import URLCheckView, ScanHistoryListView, StatsView

urlpatterns = [
    path('check/', URLCheckView.as_view(), name='url-check'),
    path('history/', ScanHistoryListView.as_view(), name='scan-history'),
    path('stats/', StatsView.as_view(), name='stats'),
]
