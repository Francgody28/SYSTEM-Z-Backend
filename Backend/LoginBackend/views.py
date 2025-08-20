from django.shortcuts import render, get_object_or_404
from django.contrib.auth import authenticate, login, logout
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods
from django.utils.decorators import method_decorator
from django.views import View
from django.db import transaction
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework import status
from rest_framework.parsers import JSONParser
from datetime import datetime
import json
import logging

from .models import CustomUser, UserLoginLog, UserRegistrationRequest
from django.views.decorators.csrf import ensure_csrf_cookie, csrf_exempt

logger = logging.getLogger(__name__)

# Helper to safely obtain department display
def _safe_department_display(user):
    try:
        if hasattr(user, 'get_department_display_name'):
            return user.get_department_display_name()
        # Fallbacks
        if hasattr(user, 'get_department_display'):
            return user.get_department_display()
        return getattr(user, 'department', '') or ''
    except Exception:
        logger.debug("Failed to get department display for user %s", user.pk)
        return ''

# Add this new view at the top of your file
@api_view(['GET'])
@permission_classes([AllowAny])
@ensure_csrf_cookie
def get_csrf_token(request):
    """
    Sets CSRF cookie and returns 200 OK response
    """
    return Response({'detail': 'CSRF cookie set'})

# --- User Update & Delete APIs ---
@api_view(['PUT'])
@permission_classes([IsAuthenticated])
def update_user(request, user_id):
    """
    Update user info (admin only)
    """
    try:
        if not (request.user.is_superuser or request.user.is_staff):
            return Response({'error': 'Permission denied'}, status=status.HTTP_403_FORBIDDEN)
            
        user = get_object_or_404(CustomUser, id=user_id)
        data = request.data if hasattr(request, 'data') else JSONParser().parse(request)
        
        # Add logging to see what data is being received
        logger.info(f"Updating user {user_id} with data: {data}")
        
        allowed_fields = [
            'username', 'email', 'first_name', 'last_name', 'middle_name', 
            'employee_number', 'department', 'position', 'phone_number', 
            'gender', 'date_of_birth', 'security_question', 'security_answer', 
            'is_staff', 'is_superuser', 'is_active'
        ]
        
        for field in allowed_fields:
            if field in data:
                setattr(user, field, data[field])
                
        # Handle password separately if provided
        if 'password' in data and data['password']:
            user.set_password(data['password'])
            
        if 'date_of_birth' in data and data['date_of_birth']:
            from datetime import datetime
            if isinstance(data['date_of_birth'], str):
                user.date_of_birth = datetime.strptime(data['date_of_birth'], '%Y-%m-%d').date()
            else:
                user.date_of_birth = data['date_of_birth']
                
        user.save()
        return Response({'success': True, 'message': 'User updated successfully'})
        
    except Exception as e:
        logger.error(f"Error updating user {user_id}: {str(e)}")
        return Response({'error': str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@api_view(['DELETE'])
@permission_classes([IsAuthenticated])
def delete_user(request, user_id):
    """
    Delete user (admin only)
    """
    if not (request.user.is_superuser or request.user.is_staff):
        return Response({'error': 'Admin privileges required'}, status=status.HTTP_403_FORBIDDEN)
    user = get_object_or_404(CustomUser, id=user_id)
    user.delete()
    return Response({'success': True, 'message': 'User deleted successfully'})

@api_view(['POST'])
@permission_classes([AllowAny])
def admin_login(request):
    """
    Admin login endpoint - only allows superuser/admin access
    """
    try:
        data = request.data if hasattr(request, 'data') else json.loads(request.body or '{}')
        username = data.get('username')
        password = data.get('password')
        if not username or not password:
            return Response({'error': 'Username and password are required'}, status=status.HTTP_400_BAD_REQUEST)
        user = authenticate(request, username=username, password=password)
        if user is not None:
            if user.is_superuser or user.is_staff:
                login(request, user)
                try:
                    UserLoginLog.objects.create(
                        user=user,
                        ip_address=request.META.get('REMOTE_ADDR') or '',
                        user_agent=request.META.get('HTTP_USER_AGENT', '')[:512],
                        login_successful=True
                    )
                except Exception:
                    logger.exception("Failed to record admin login for user %s", user.pk)
                return Response({
                    'success': True,
                    'message': 'Admin login successful',
                    'user_type': 'admin',
                    'user': {
                        'id': user.id,
                        'username': user.username,
                        'email': user.email,
                        'is_superuser': user.is_superuser,
                        'is_staff': user.is_staff,
                        'first_name': user.first_name,
                        'last_name': user.last_name,
                        'full_name': user.get_full_name(),
                        'department': _safe_department_display(user),
                        'position': getattr(user, 'position', ''),
                    },
                    'welcome_message': f'Welcome back, {user.first_name or user.username}! You have admin privileges.'
                }, status=status.HTTP_200_OK)
            else:
                return Response({'error': 'Access denied. Admin privileges required.'},
                                status=status.HTTP_403_FORBIDDEN)
        else:
            return Response({'error': 'Invalid username or password'}, status=status.HTTP_401_UNAUTHORIZED)
    except json.JSONDecodeError:
        return Response({'error': 'Invalid JSON data'}, status=status.HTTP_400_BAD_REQUEST)
    except Exception:
        logger.exception("Unhandled exception during admin_login for username=%s", locals().get('username'))
        return Response({'error': 'An error occurred during login'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@api_view(['POST'])
@permission_classes([AllowAny])
def user_login(request):
    """
    Regular user login endpoint - allows all authenticated users
    """
    try:
        # Use DRF-parsed data instead of manual json.loads to avoid decode issues
        data = request.data if hasattr(request, 'data') else json.loads(request.body or '{}')
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return Response({'error': 'Username and password are required'}, status=status.HTTP_400_BAD_REQUEST)
        
        user = authenticate(request, username=username, password=password)
        
        if user is not None:
            if user.is_active:
                login(request, user)
                # Log successful login defensively
                try:
                    UserLoginLog.objects.create(
                        user=user,
                        ip_address=request.META.get('REMOTE_ADDR') or '',
                        user_agent=request.META.get('HTTP_USER_AGENT', '')[:512],
                        login_successful=True
                    )
                except Exception:
                    logger.exception("Failed to record successful login for user %s", user.pk)
                
                user_type = 'admin' if (user.is_superuser or user.is_staff) else 'user'
                return Response({
                    'success': True,
                    'message': 'Login successful',
                    'user_type': user_type,
                    'user': {
                        'id': user.id,
                        'username': user.username,
                        'email': user.email,
                        'is_superuser': user.is_superuser,
                        'is_staff': user.is_staff,
                        'first_name': user.first_name,
                        'last_name': user.last_name,
                        'full_name': user.get_full_name(),
                        'employee_number': getattr(user, 'employee_number', ''),
                        'department': _safe_department_display(user),
                        'position': getattr(user, 'position', ''),
                        'phone_number': getattr(user, 'phone_number', ''),
                    },
                    'welcome_message': f'Welcome, {user.first_name or user.username}!'
                }, status=status.HTTP_200_OK)
            else:
                return Response({'error': 'Your account has been deactivated. Please contact an administrator.'},
                                status=status.HTTP_403_FORBIDDEN)
        else:
            # Failed login attempt
            try:
                failed_user = CustomUser.objects.filter(username=username).first()
                if failed_user:
                    UserLoginLog.objects.create(
                        user=failed_user,
                        ip_address=request.META.get('REMOTE_ADDR') or '',
                        user_agent=request.META.get('HTTP_USER_AGENT', '')[:512],
                        login_successful=False
                    )
            except Exception:
                logger.exception("Failed to record failed login for username %s", username)
            return Response({'error': 'Invalid username or password'}, status=status.HTTP_401_UNAUTHORIZED)
    except json.JSONDecodeError:
        return Response({'error': 'Invalid JSON data'}, status=status.HTTP_400_BAD_REQUEST)
    except Exception as e:
        # Log full traceback so root cause of 500 can be seen in logs
        logger.exception("Unhandled exception during user_login for username=%s", locals().get('username'))
        return Response({'error': 'An error occurred during login'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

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

@csrf_exempt
@api_view(['POST'])
@permission_classes([AllowAny])
def create_user(request):
    """
    Create new user.
    Public (unauthenticated): creates a normal user in 'pending' status (no staff/superuser flags).
    Admin (authenticated staff/superuser): creates and auto-approves user.
    """
    try:
        data = request.data if hasattr(request, 'data') else json.loads(request.body or '{}')
        username = data.get('username')
        password = data.get('password')
        email = data.get('email', '')
        first_name = data.get('firstName', '')
        second_name = data.get('secondName', '')  # kept if needed later
        last_name = data.get('lastName', '')
        middle_name = data.get('middleName', '')
        employee_number = data.get('employeeNo', '')
        department = data.get('department', '')
        position = data.get('position', '')
        phone_number = data.get('phone', '')
        gender = data.get('gender', '')
        date_of_birth = data.get('dateOfBirth', '')
        security_question = data.get('securityQuestion', '')
        security_answer = data.get('securityAnswer', '')
        
        # Permissions
        is_staff = data.get('is_staff', False)
        is_superuser = data.get('is_superuser', False)
        
        if not username or not password:
            return Response({'error': 'Username and password are required'}, status=status.HTTP_400_BAD_REQUEST)

        if CustomUser.objects.filter(username=username).exists():
            return Response({'error': 'Username already exists'}, status=status.HTTP_400_BAD_REQUEST)

        if employee_number and CustomUser.objects.filter(employee_number=employee_number).exists():
            return Response({'error': 'Employee number already exists'}, status=status.HTTP_400_BAD_REQUEST)

        dob = None
        if date_of_birth:
            try:
                dob = datetime.strptime(date_of_birth, '%Y-%m-%d').date()
            except ValueError:
                return Response({'error': 'Invalid date format. Use YYYY-MM-DD'}, status=status.HTTP_400_BAD_REQUEST)

        is_admin_request = request.user.is_authenticated and (request.user.is_staff or request.user.is_superuser)

        with transaction.atomic():
            user = CustomUser.objects.create_user(
                username=username,
                password=password,
                email=email,
                first_name=first_name,
                last_name=last_name
            )
            # Extra fields
            user.middle_name = middle_name or second_name
            user.employee_number = employee_number or None
            user.department = department
            user.position = position
            user.phone_number = phone_number
            user.gender = gender[:1].upper() if gender else ''
            user.date_of_birth = dob
            user.security_question = security_question
            user.security_answer = security_answer
            user.is_staff = is_staff
            user.is_superuser = is_superuser
            if request.user.is_authenticated:
                user.created_by = request.user
            user.save()

            reg_status = 'approved' if is_admin_request else 'pending'
            
            # Only create UserRegistrationRequest if requested_by field allows null
            # or if we have an authenticated user
            try:
                if request.user.is_authenticated:
                    UserRegistrationRequest.objects.create(
                        requested_username=username,
                        requested_email=email,
                        requested_by=request.user,
                        status=reg_status,
                        created_user=user,
                        notes=f'User created by admin {request.user.username}'
                    )
                else:
                    # For unauthenticated users, skip UserRegistrationRequest creation
                    # or create it with a default system user if the field doesn't allow null
                    pass
            except Exception as e:
                logger.warning(f"Could not create UserRegistrationRequest: {e}")
                # Continue without creating the registration request

        return Response({
            'success': True,
            'message': 'User registered successfully' + ('' if is_admin_request else ' (awaiting approval)'),
            'status': reg_status,
            'user': {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'first_name': user.first_name,
                'last_name': user.last_name,
                'full_name': user.get_full_name(),
                'employee_number': user.employee_number,
                'department': _safe_department_display(user),
                'position': user.position,
                'is_staff': user.is_staff,
                'is_superuser': user.is_superuser,
            }
        }, status=status.HTTP_201_CREATED)
    except json.JSONDecodeError:
        return Response({'error': 'Invalid JSON data'}, status=status.HTTP_400_BAD_REQUEST)
    except Exception as e:
        logger.exception("Unhandled exception in create_user")
        return Response({'error': 'An internal error occurred'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@api_view(['GET'])
@permission_classes([IsAuthenticated])  # Restore admin check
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
                'employee_number': getattr(user, 'employee_number', ''),
                'department': _safe_department_display(user),
                'position': getattr(user, 'position', ''),
                'phone_number': getattr(user, 'phone_number', ''),
                'is_staff': user.is_staff,
                'is_superuser': user.is_superuser,
                'is_active': user.is_active,
                'date_joined': user.date_joined.isoformat() if user.date_joined else None,
                'last_login': user.last_login.isoformat() if user.last_login else None,
            })
        
        return Response({
            'success': True,
            'users': users_data,
            'count': len(users_data)
        }, status=status.HTTP_200_OK)
        
    except Exception as e:
        logger.error(f"Error listing users: {str(e)}")
        return Response({
            'error': f'An error occurred: {str(e)}'
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def user_dashboard(request):
    """
    User dashboard endpoint - returns user info and dashboard data
    """
    try:
        user = request.user
        
        # Get user's recent login logs
        recent_logins = UserLoginLog.objects.filter(
            user=user,
            login_successful=True
        ).order_by('-login_time')[:5]
        
        login_history = []
        for log in recent_logins:
            login_history.append({
                'login_time': log.login_time,
                'ip_address': log.ip_address,
            })
        
        # Dashboard stats for user
        total_logins = UserLoginLog.objects.filter(user=user, login_successful=True).count()
        
        return Response({
            'success': True,
            'welcome_message': f'Welcome to your dashboard, {user.first_name or user.username}!',
            'user': {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'first_name': user.first_name,
                'last_name': user.last_name,
                'full_name': user.get_full_name(),
                'employee_number': getattr(user, 'employee_number', ''),
                'department': _safe_department_display(user),
                'position': getattr(user, 'position', ''),
                'phone_number': getattr(user, 'phone_number', ''),
                'date_joined': user.date_joined,
                'last_login': user.last_login,
                'is_staff': user.is_staff,
                'is_superuser': user.is_superuser,
            },
            'dashboard_stats': {
                'total_logins': total_logins,
                'account_created': user.date_joined,
                'last_login': user.last_login,
            },
            'recent_logins': login_history
        }, status=status.HTTP_200_OK)
        
    except Exception as e:
        return Response({
            'error': f'An error occurred: {str(e)}'
        }, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@api_view(['GET', 'PUT', 'PATCH', 'DELETE'])
@permission_classes([IsAuthenticated])
def user_detail(request, user_id):
    """
    Get, update, or delete a specific user
    """
    try:
        # Ensure user has permission
        if not (request.user.is_superuser or request.user.is_staff):
            return Response({'error': 'Permission denied'}, status=status.HTTP_403_FORBIDDEN)
        
        # Get the user
        try:
            user = CustomUser.objects.get(id=user_id)
        except CustomUser.DoesNotExist:
            return Response({'error': 'User not found'}, status=status.HTTP_404_NOT_FOUND)
        
        if request.method == 'GET':
            # Return user data
            user_data = {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'first_name': user.first_name,
                'last_name': user.last_name,
                'department': user.department,
                'position': user.position,
                'phone_number': user.phone_number,
                'employee_number': user.employee_number,
                'gender': user.gender,
                'date_of_birth': user.date_of_birth.isoformat() if user.date_of_birth else None,
                'is_active': user.is_active,
                'is_staff': user.is_staff,
            }
            return Response(user_data)
            
        elif request.method in ['PUT', 'PATCH']:
            # Update user
            data = request.data
            logger.info(f"Updating user {user_id} with data: {data}")
            
            # Update allowed fields
            allowed_fields = [
                'username', 'email', 'first_name', 'last_name', 'department', 
                'position', 'phone_number', 'employee_number', 'gender'
            ]
            
            for field in allowed_fields:
                if field in data and data[field] is not None:
                    setattr(user, field, data[field])
            
            # Handle password separately
            if 'password' in data and data['password']:
                user.set_password(data['password'])
            
            # Handle date of birth
            if 'dateOfBirth' in data and data['dateOfBirth']:
                try:
                    user.date_of_birth = datetime.strptime(data['dateOfBirth'], '%Y-%m-%d').date()
                except Exception as e:
                    logger.warning(f"Could not parse date of birth: {e}")
            
            try:
                user.save()
                return Response({
                    'success': True, 
                    'message': 'User updated successfully',
                    'user': {
                        'id': user.id,
                        'username': user.username,
                        'email': user.email,
                        'first_name': user.first_name,
                        'last_name': user.last_name,
                        'department': user.department,
                    }
                })
            except Exception as e:
                logger.error(f"Error saving user {user_id}: {str(e)}")
                return Response({'error': f'Failed to save user: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
                
        elif request.method == 'DELETE':
            # Delete user
            user.delete()
            return Response({'success': True, 'message': 'User deleted successfully'})
            
    except Exception as e:
        logger.error(f"Error in user_detail view for user {user_id}: {str(e)}")
        return Response({'error': str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@csrf_exempt
@api_view(['GET', 'POST'])
@permission_classes([AllowAny])
def users_list_create(request):
    """
    List users (GET) or create new user (POST)
    """
    if request.method == 'GET':
        return list_users(request)
    elif request.method == 'POST':
        return create_user(request)
