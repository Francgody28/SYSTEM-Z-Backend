from django.db import models
from django.contrib.auth.models import AbstractUser
from django.core.validators import RegexValidator

class CustomUser(AbstractUser):
    """
    Custom User model extending Django's AbstractUser
    with additional fields for employee information
    """
    
    GENDER_CHOICES = [
        ('M', 'Male'),
        ('F', 'Female'),
        ('O', 'Other'),
    ]
    
    DEPARTMENT_CHOICES = [
        ('admin_hr', 'Administration and Human Resources'),
        ('finance_marketing', 'Finance and Marketing'),
        ('ict', 'ICT'),
        ('lab_experiment', 'Laboratory and Experiment'),
        ('research_analysis', 'Research and Analysis'),
        ('other', 'Other'),
    ]
    
    # Personal Information
    middle_name = models.CharField(max_length=50, blank=True, null=True)
    date_of_birth = models.DateField(blank=True, null=True)
    gender = models.CharField(max_length=1, choices=GENDER_CHOICES, blank=True)
    
    # Employment Information
    employee_number = models.CharField(
        max_length=20, 
        unique=True, 
        blank=True, 
        null=True,
        help_text="Unique employee identifier"
    )
    department = models.CharField(
        max_length=50, 
        choices=DEPARTMENT_CHOICES, 
        blank=True,
        help_text="Employee department"
    )
    position = models.CharField(max_length=100, blank=True, help_text="Job title/position")
    
    # Contact Information
    phone_regex = RegexValidator(
        regex=r'^\+?1?\d{9,15}$', 
        message="Phone number must be entered in the format: '+999999999'. Up to 15 digits allowed."
    )
    phone_number = models.CharField(
        validators=[phone_regex], 
        max_length=17, 
        blank=True,
        help_text="Phone number with country code"
    )
    
    # Security
    security_question = models.CharField(
        max_length=200, 
        blank=True,
        help_text="Security question for password recovery"
    )
    security_answer = models.CharField(
        max_length=200, 
        blank=True,
        help_text="Answer to security question"
    )
    
    # Profile Image
    profile_image = models.ImageField(
        upload_to='profiles/', 
        blank=True, 
        null=True,
        help_text="Employee profile picture/passport photo"
    )
    
    # Timestamps
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey(
        'self', 
        on_delete=models.SET_NULL, 
        blank=True, 
        null=True,
        related_name='created_users',
        help_text="Admin user who created this account"
    )
    
    class Meta:
        verbose_name = "User"
        verbose_name_plural = "Users"
        ordering = ['username']
    
    def __str__(self):
        return f"{self.username} - {self.get_full_name()}"
    
    def get_full_name(self):
        """Returns the full name of the user"""
        if self.middle_name:
            return f"{self.first_name} {self.middle_name} {self.last_name}".strip()
        return f"{self.first_name} {self.last_name}".strip()
    
    def get_department_display_name(self):
        """Returns the human-readable department name"""
        return dict(self.DEPARTMENT_CHOICES).get(self.department, self.department)


class UserLoginLog(models.Model):
    """
    Model to track user login attempts and sessions
    """
    user = models.ForeignKey(CustomUser, on_delete=models.CASCADE, related_name='login_logs')
    login_time = models.DateTimeField(auto_now_add=True)
    ip_address = models.GenericIPAddressField(blank=True, null=True)
    user_agent = models.TextField(blank=True)
    login_successful = models.BooleanField(default=True)
    logout_time = models.DateTimeField(blank=True, null=True)
    
    class Meta:
        verbose_name = "User Login Log"
        verbose_name_plural = "User Login Logs"
        ordering = ['-login_time']
    
    def __str__(self):
        status = "Successful" if self.login_successful else "Failed"
        return f"{self.user.username} - {status} login at {self.login_time}"


class UserRegistrationRequest(models.Model):
    """
    Model to track user registration requests by admins
    """
    STATUS_CHOICES = [
        ('pending', 'Pending'),
        ('approved', 'Approved'),
        ('rejected', 'Rejected'),
    ]
    
    requested_username = models.CharField(max_length=150)
    requested_email = models.EmailField()
    requested_by = models.ForeignKey(
        CustomUser, 
        on_delete=models.CASCADE, 
        related_name='registration_requests'
    )
    request_time = models.DateTimeField(auto_now_add=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    created_user = models.ForeignKey(
        CustomUser, 
        on_delete=models.SET_NULL, 
        blank=True, 
        null=True,
        related_name='registration_record'
    )
    notes = models.TextField(blank=True)
    
    class Meta:
        verbose_name = "User Registration Request"
        verbose_name_plural = "User Registration Requests"
        ordering = ['-request_time']
    
    def __str__(self):
        return f"Registration request for {self.requested_username} by {self.requested_by.username}"
