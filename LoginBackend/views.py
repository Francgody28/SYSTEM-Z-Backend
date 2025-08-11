from django.shortcuts import render
from django.contrib.auth import authenticate, login, logout
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.utils.decorators import method_decorator
from django.views import View
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework import status
from django.db import transaction
from datetime import datetime
import json

from .models import CustomUser, UserLoginLog, UserRegistrationRequest

@api_view(['POST'])
@permission_classes([AllowAny])
def admin_login(request):
    """
    Admin login endpoint - only allows superuser/admin access
    """
    try:
        data = json.loads(request.body)
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return Response({
                'error': 'Username and password are required'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Authenticate user
        user = authenticate(request, username=username, password=password)
        
        if user is not None:
            # Check if user is admin/superuser
            if user.is_superuser or user.is_staff:
                login(request, user)
                return Response({
                    'success': True,
                    'message': 'Login successful',
                    'user': {
                        'id': user.id,
                        'username': user.username,
                        'email': user.email,
                        'is_superuser': user.is_superuser,
                        'is_staff': user.is_staff,
                        'first_name': user.first_name,
                        'last_name': user.last_name,
                    }
                }, status=status.HTTP_200_OK)
            else:
                return Response({
                    'error': 'Access denied. Admin privileges required.'
                }, status=status.HTTP_403_FORBIDDEN)
        else:
            return Response({
                'error': 'Invalid username or password'
            }, status=status.HTTP_401_UNAUTHORIZED)
            
    except json.JSONDecodeError:
        return Response({
            'error': 'Invalid JSON data'
        }, status=status.HTTP_400_BAD_REQUEST)
    except Exception as e:
        return Response({
            'error': 'An error occurred during login'
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def admin_logout(request):
    """
    Admin logout endpoint
    """
    try:
        logout(request)
        return Response({
            'success': True,
            'message': 'Logout successful'
        }, status=status.HTTP_200_OK)
    except Exception as e:
        return Response({
            'error': 'An error occurred during logout'
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def check_auth(request):
    """
    Check if user is authenticated and is admin
    """
    user = request.user
    if user.is_superuser or user.is_staff:
        return Response({
            'authenticated': True,
            'user': {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'is_superuser': user.is_superuser,
                'is_staff': user.is_staff,
                'first_name': user.first_name,
                'last_name': user.last_name,
            }
        }, status=status.HTTP_200_OK)
    else:
        return Response({
            'authenticated': False,
            'error': 'Admin privileges required'
        }, status=status.HTTP_403_FORBIDDEN)

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def create_user(request):
    """
    Create new user - only accessible by admin
    """
    if not (request.user.is_superuser or request.user.is_staff):
        return Response({
            'error': 'Admin privileges required'
        }, status=status.HTTP_403_FORBIDDEN)
    
    try:
        data = json.loads(request.body)
        
        # Required fields
        username = data.get('username')
        password = data.get('password')
        email = data.get('email', '')
        
        # Optional fields
        first_name = data.get('firstName', '')
        second_name = data.get('secondName', '')
        last_name = data.get('lastName', '')
        middle_name = data.get('middleName', '')
        
        # Employee details
        employee_number = data.get('employeeNo', '')
        department = data.get('department', '')
        position = data.get('position', '')
        phone_number = data.get('phone', '')
        
        # Personal details
        gender = data.get('gender', '')
        date_of_birth = data.get('dateOfBirth', '')
        
        # Security
        security_question = data.get('securityQuestion', '')
        security_answer = data.get('securityAnswer', '')
        
        # Permissions
        is_staff = data.get('is_staff', False)
        is_superuser = data.get('is_superuser', False)
        
        if not username or not password:
            return Response({
                'error': 'Username and password are required'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Check if user already exists
        if CustomUser.objects.filter(username=username).exists():
            return Response({
                'error': 'Username already exists'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Check if employee number already exists (if provided)
        if employee_number and CustomUser.objects.filter(employee_number=employee_number).exists():
            return Response({
                'error': 'Employee number already exists'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        # Parse date of birth if provided
        dob = None
        if date_of_birth:
            try:
                dob = datetime.strptime(date_of_birth, '%Y-%m-%d').date()
            except ValueError:
                return Response({
                    'error': 'Invalid date format. Use YYYY-MM-DD'
                }, status=status.HTTP_400_BAD_REQUEST)
        
        with transaction.atomic():
            # Create new user
            user = CustomUser.objects.create_user(
                username=username,
                password=password,
                email=email,
                first_name=first_name,
                last_name=last_name
            )
            
            # Set additional fields
            user.middle_name = middle_name
            user.employee_number = employee_number if employee_number else None
            user.department = department
            user.position = position
            user.phone_number = phone_number
            user.gender = gender
            user.date_of_birth = dob
            user.security_question = security_question
            user.security_answer = security_answer
            user.is_staff = is_staff
            user.is_superuser = is_superuser
            user.created_by = request.user
            user.save()
            
            # Create registration request record
            UserRegistrationRequest.objects.create(
                requested_username=username,
                requested_email=email,
                requested_by=request.user,
                status='approved',
                created_user=user,
                notes=f"User created by admin {request.user.username}"
            )
        
        return Response({
            'success': True,
            'message': 'User registered successfully',
            'user': {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'first_name': user.first_name,
                'last_name': user.last_name,
                'full_name': user.get_full_name(),
                'employee_number': user.employee_number,
                'department': user.get_department_display_name(),
                'position': user.position,
                'is_staff': user.is_staff,
                'is_superuser': user.is_superuser,
            }
        }, status=status.HTTP_201_CREATED)
        
    except json.JSONDecodeError:
        return Response({
            'error': 'Invalid JSON data'
        }, status=status.HTTP_400_BAD_REQUEST)
    except Exception as e:
        return Response({
            'error': f'An error occurred: {str(e)}'
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def list_users(request):
    """
    List all users - only accessible by admin
    """
    if not (request.user.is_superuser or request.user.is_staff):
        return Response({
            'error': 'Admin privileges required'
        }, status=status.HTTP_403_FORBIDDEN)
    
    try:
        users = CustomUser.objects.all()
        users_data = []
        
        for user in users:
            users_data.append({
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'first_name': user.first_name,
                'last_name': user.last_name,
                'full_name': user.get_full_name(),
                'employee_number': user.employee_number,
                'department': user.get_department_display_name(),
                'position': user.position,
                'phone_number': user.phone_number,
                'is_staff': user.is_staff,
                'is_superuser': user.is_superuser,
                'is_active': user.is_active,
                'date_joined': user.date_joined,
                'last_login': user.last_login,
            })
        
        return Response({
            'success': True,
            'users': users_data
        }, status=status.HTTP_200_OK)
        
    except Exception as e:
        return Response({
            'error': f'An error occurred: {str(e)}'
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
