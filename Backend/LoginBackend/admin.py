from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import CustomUser, UserLoginLog, UserRegistrationRequest

@admin.register(CustomUser)
class CustomUserAdmin(UserAdmin):
    """
    Admin interface for CustomUser model
    """
    list_display = ('username', 'email', 'first_name', 'last_name', 'employee_number', 
                   'department', 'is_staff', 'is_active', 'date_joined')
    list_filter = ('is_staff', 'is_superuser', 'is_active', 'gender', 'department', 'date_joined')
    search_fields = ('username', 'first_name', 'last_name', 'email', 'employee_number')
    ordering = ('username',)
    
    fieldsets = UserAdmin.fieldsets + (
        ('Personal Information', {
            'fields': ('middle_name', 'date_of_birth', 'gender', 'phone_number', 'profile_image')
        }),
        ('Employment Information', {
            'fields': ('employee_number', 'department', 'position')
        }),
        ('Security', {
            'fields': ('security_question', 'security_answer')
        }),
        ('Admin Information', {
            'fields': ('created_by', 'created_at', 'updated_at'),
            'classes': ('collapse',)
        }),
    )
    
    readonly_fields = ('created_at', 'updated_at')
    
    def get_readonly_fields(self, request, obj=None):
        if obj:  # editing an existing object
            return self.readonly_fields + ('created_by',)
        return self.readonly_fields


@admin.register(UserLoginLog)
class UserLoginLogAdmin(admin.ModelAdmin):
    """
    Admin interface for UserLoginLog model
    """
    list_display = ('user', 'login_time', 'ip_address', 'login_successful', 'logout_time')
    list_filter = ('login_successful', 'login_time')
    search_fields = ('user__username', 'user__email', 'ip_address')
    ordering = ('-login_time',)
    readonly_fields = ('user', 'login_time', 'ip_address', 'user_agent', 'login_successful', 'logout_time')
    
    def has_add_permission(self, request):
        return False  # Don't allow manual creation
    
    def has_change_permission(self, request, obj=None):
        return False  # Don't allow editing


@admin.register(UserRegistrationRequest)
class UserRegistrationRequestAdmin(admin.ModelAdmin):
    """
    Admin interface for UserRegistrationRequest model
    """
    list_display = ('requested_username', 'requested_email', 'requested_by', 'status', 'request_time')
    list_filter = ('status', 'request_time')
    search_fields = ('requested_username', 'requested_email', 'requested_by__username')
    ordering = ('-request_time',)
    readonly_fields = ('requested_username', 'requested_email', 'requested_by', 'request_time', 'created_user')
    
    fieldsets = (
        ('Request Information', {
            'fields': ('requested_username', 'requested_email', 'requested_by', 'request_time')
        }),
        ('Status', {
            'fields': ('status', 'created_user', 'notes')
        }),
    )
