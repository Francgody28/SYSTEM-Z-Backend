from django.urls import path
from . import views

urlpatterns = [
    path('admin-login/', views.admin_login, name='admin_login'),
    path('login/', views.user_login, name='user_login'),
    path('logout/', views.admin_logout, name='admin_logout'),
    path('check-auth/', views.check_auth, name='check_auth'),
    path('create-user/', views.create_user, name='create_user'),
    path('users/', views.list_users, name='list_users'),
    path('dashboard/', views.user_dashboard, name='user_dashboard'),
]