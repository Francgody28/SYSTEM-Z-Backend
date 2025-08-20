from django.urls import path
from . import views

urlpatterns = [
    path('admin-login/', views.admin_login, name='admin_login'),
    path('login/', views.user_login, name='user_login'),
    path('logout/', views.admin_logout, name='admin_logout'),
    path('check-auth/', views.check_auth, name='check_auth'),
    path('create-user/', views.create_user, name='create_user'),  # Original registration endpoint
    path('users/', views.list_users, name='list_users'),  # Only GET for listing
    path('users/<int:user_id>/', views.user_detail, name='user_detail'),
    path('users/<int:user_id>/update/', views.update_user, name='update_user'),
    path('users/<int:user_id>/delete/', views.delete_user, name='delete_user'),
    path('get-csrf-token/', views.get_csrf_token, name='get_csrf_token'),
]