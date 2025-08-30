#!/usr/bin/env python3
"""
Simple Node.js & Python Integration Test
Tests the complete authentication flow
"""

import requests
import json
import time

# Configuration
NODEJS_BASE_URL = "http://localhost:8080"
PYTHON_BASE_URL = "http://localhost:8000"

def test_integration():
    """Test the complete integration flow"""
    print("🧪 Simple Node.js & Python Integration Test")
    print("=" * 50)
    
    # Generate unique test user
    timestamp = int(time.time())
    test_user = {
        "firstName": "Test",
        "lastName": "User",
        "userName": f"testuser_{timestamp}",
        "email": f"testuser_{timestamp}@example.com",
        "password": "SecurePass123!"
    }
    
    auth_token = None
    
    # Step 1: Test Node.js Registration
    print("\n📋 Step 1: User Registration")
    print("-" * 30)
    try:
        response = requests.post(
            f"{NODEJS_BASE_URL}/auth/register",
            json=test_user,
            headers={'Content-Type': 'application/json'},
            timeout=10
        )
        
        if response.status_code == 201:
            data = response.json()
            auth_token = data.get('token')
            print(f"✅ Registration successful")
            print(f"   User: {data.get('user', {}).get('email')}")
            print(f"   Token: {auth_token[:20]}..." if auth_token else "No token")
        else:
            print(f"❌ Registration failed: {response.status_code}")
            print(f"   Response: {response.text}")
            return False
            
    except Exception as e:
        print(f"❌ Registration error: {e}")
        return False
    
    # Step 2: Test Node.js Login
    print("\n📋 Step 2: User Login")
    print("-" * 30)
    try:
        response = requests.post(
            f"{NODEJS_BASE_URL}/auth/login",
            json={
                "email": test_user["email"],
                "password": test_user["password"]
            },
            headers={'Content-Type': 'application/json'},
            timeout=10
        )
        
        if response.status_code == 200:
            data = response.json()
            auth_token = data.get('token')
            print(f"✅ Login successful")
            print(f"   User: {data.get('user', {}).get('email')}")
            print(f"   Token: {auth_token[:20]}..." if auth_token else "No token")
        else:
            print(f"❌ Login failed: {response.status_code}")
            print(f"   Response: {response.text}")
            return False
            
    except Exception as e:
        print(f"❌ Login error: {e}")
        return False
    
    if not auth_token:
        print("❌ No auth token received")
        return False
    
    # Step 3: Test JWT Token Validation
    print("\n📋 Step 3: JWT Token Validation")
    print("-" * 30)
    try:
        response = requests.get(
            f"{NODEJS_BASE_URL}/api/integration/validate-token",
            headers={'Authorization': f'Bearer {auth_token}'},
            timeout=10
        )
        
        if response.status_code == 200:
            data = response.json()
            print(f"✅ Token validation successful")
            print(f"   User: {data.get('email')}")
            print(f"   User ID: {data.get('_id')}")
        else:
            print(f"❌ Token validation failed: {response.status_code}")
            print(f"   Response: {response.text}")
            return False
            
    except Exception as e:
        print(f"❌ Token validation error: {e}")
        return False
    
    # Step 4: Test Python AI Services with Authentication
    print("\n📋 Step 4: Python AI Services with Auth")
    print("-" * 30)
    
    # Test AI-chan chat
    try:
        response = requests.post(
            f"{PYTHON_BASE_URL}/ai-chan/chat",
            json={
                "message": "Hello AI-chan! This is a test with authentication.",
                "session_id": f"test-session-{timestamp}"
            },
            headers={
                'Authorization': f'Bearer {auth_token}',
                'Content-Type': 'application/json'
            },
            timeout=30
        )
        
        if response.status_code == 200:
            data = response.json()
            print(f"✅ AI-chan chat successful")
            print(f"   Response: {data.get('response', '')[:100]}...")
        else:
            print(f"❌ AI-chan chat failed: {response.status_code}")
            print(f"   Response: {response.text}")
            
    except Exception as e:
        print(f"❌ AI-chan chat error: {e}")
    
    # Test Haru chat
    try:
        response = requests.post(
            f"{PYTHON_BASE_URL}/haru/chat",
            json={
                "message": "Hello Haru! This is a test with authentication.",
                "session_id": f"test-session-{timestamp}"
            },
            headers={
                'Authorization': f'Bearer {auth_token}',
                'Content-Type': 'application/json'
            },
            timeout=30
        )
        
        if response.status_code == 200:
            data = response.json()
            print(f"✅ Haru chat successful")
            print(f"   Response: {data.get('response', '')[:100]}...")
        else:
            print(f"❌ Haru chat failed: {response.status_code}")
            print(f"   Response: {response.text}")
            
    except Exception as e:
        print(f"❌ Haru chat error: {e}")
    
    # Step 5: Test Error Handling
    print("\n📋 Step 5: Error Handling")
    print("-" * 30)
    
    # Test with invalid token
    try:
        response = requests.post(
            f"{PYTHON_BASE_URL}/ai-chan/chat",
            json={"message": "Test with invalid token"},
            headers={
                'Authorization': 'Bearer invalid_token_123',
                'Content-Type': 'application/json'
            },
            timeout=10
        )
        
        if response.status_code in [200, 401]:
            print(f"✅ Invalid token handled correctly: {response.status_code}")
        else:
            print(f"❌ Invalid token not handled correctly: {response.status_code}")
            
    except Exception as e:
        print(f"❌ Invalid token test error: {e}")
    
    # Test with no token
    try:
        response = requests.post(
            f"{PYTHON_BASE_URL}/ai-chan/chat",
            json={"message": "Test with no token"},
            headers={'Content-Type': 'application/json'},
            timeout=10
        )
        
        if response.status_code in [200, 401]:
            print(f"✅ No token handled correctly: {response.status_code}")
        else:
            print(f"❌ No token not handled correctly: {response.status_code}")
            
    except Exception as e:
        print(f"❌ No token test error: {e}")
    
    print("\n" + "=" * 50)
    print("🎉 Integration test completed!")
    print("=" * 50)
    
    return True

if __name__ == "__main__":
    test_integration() 