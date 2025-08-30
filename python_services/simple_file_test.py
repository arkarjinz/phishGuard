#!/usr/bin/env python3
"""
Simple single file upload test to debug 500 error
"""

import requests
import os

def test_single_file():
    """Test uploading a single simple file"""
    base_url = "http://localhost:8000"
    
    # Create a simple test file
    test_content = "This is a simple test file for upload testing."
    filename = "simple_test.txt"
    
    with open(filename, 'w') as f:
        f.write(test_content)
    
    print(f"📁 Created test file: {filename}")
    print(f"📏 File size: {os.path.getsize(filename)} bytes")
    
    try:
        # Test the upload
        url = f"{base_url}/upload/file"
        headers = {'Authorization': 'Bearer test_token_123'}
        
        print(f"\n🔄 Uploading to: {url}")
        
        with open(filename, 'rb') as f:
            files = {'file': (filename, f, 'text/plain')}
            response = requests.post(url, files=files, headers=headers)
        
        print(f"📊 Status Code: {response.status_code}")
        print(f"⏱️ Response Time: {response.elapsed.total_seconds():.3f}s")
        
        if response.status_code == 200:
            print("✅ SUCCESS!")
            try:
                data = response.json()
                print(f"📄 Response: {data}")
            except:
                print(f"📄 Response Text: {response.text}")
        else:
            print("❌ FAILED!")
            print(f"📄 Response Text: {response.text}")
            
            # Try to get more details about the error
            if response.status_code == 500:
                print("\n🔍 Debugging 500 error:")
                print("1. Check if the server is running properly")
                print("2. Check server logs for detailed error")
                print("3. Verify file upload service is configured")
                
                # Test if other endpoints work
                print("\n🧪 Testing other endpoints...")
                try:
                    health_response = requests.get(f"{base_url}/health", timeout=5)
                    print(f"Health check: {health_response.status_code}")
                except Exception as e:
                    print(f"Health check failed: {e}")
                
                try:
                    root_response = requests.get(f"{base_url}/", timeout=5)
                    print(f"Root endpoint: {root_response.status_code}")
                except Exception as e:
                    print(f"Root endpoint failed: {e}")
    
    except Exception as e:
        print(f"❌ Exception: {e}")
    
    finally:
        # Clean up
        if os.path.exists(filename):
            os.remove(filename)
            print(f"\n🧹 Cleaned up: {filename}")

if __name__ == "__main__":
    test_single_file() 