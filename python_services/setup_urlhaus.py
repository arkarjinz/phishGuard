#!/usr/bin/env python3
"""
URLhaus API Setup Script for PhishGuard
Helps users get and configure their URLhaus API key for enhanced phishing detection
"""

import os
import sys
import webbrowser
from pathlib import Path

def main():
    """Main setup function"""
    print("🔑 URLhaus API Setup for PhishGuard")
    print("=" * 50)
    print()
    
    # Check if API key already exists
    existing_key = os.getenv('URLHAUS_AUTH_KEY')
    if existing_key:
        print(f"✅ URLhaus API key already configured: {existing_key[:8]}...")
        print("   You can test the integration with: python test_urlhaus_integration.py")
        return
    
    print("📋 To get your free URLhaus API key:")
    print()
    print("1. Visit the abuse.ch Authentication Portal")
    print("2. Create a free account")
    print("3. Generate your Auth-Key")
    print("4. Copy the key and set it as an environment variable")
    print()
    
    # Ask if user wants to open the portal
    try:
        response = input("🌐 Open URLhaus Authentication Portal in browser? (y/n): ").lower().strip()
        if response in ['y', 'yes']:
            print("🔗 Opening URLhaus Authentication Portal...")
            webbrowser.open("https://urlhaus.abuse.ch/api/")
            print("✅ Portal opened in your browser")
    except Exception as e:
        print(f"⚠️ Could not open browser: {e}")
        print("   Please manually visit: https://urlhaus.abuse.ch/api/")
    
    print()
    print("📝 After getting your API key, set it using one of these methods:")
    print()
    
    # Windows instructions
    if os.name == 'nt':
        print("🪟 Windows (PowerShell):")
        print("   $env:URLHAUS_AUTH_KEY=\"your_auth_key_here\"")
        print()
        print("🪟 Windows (Command Prompt):")
        print("   set URLHAUS_AUTH_KEY=your_auth_key_here")
        print()
        print("🪟 Windows (Permanent - add to .env file):")
        print("   echo URLHAUS_AUTH_KEY=your_auth_key_here >> .env")
    else:
        # Unix/Linux/Mac instructions
        print("🐧 Linux/Mac (Terminal):")
        print("   export URLHAUS_AUTH_KEY=\"your_auth_key_here\"")
        print()
        print("🐧 Linux/Mac (Permanent - add to .env file):")
        print("   echo 'URLHAUS_AUTH_KEY=your_auth_key_here' >> .env")
    
    print()
    print("🧪 Test your setup:")
    print("   python test_urlhaus_integration.py")
    print()
    print("🚀 Start the enhanced service:")
    print("   python main.py")
    print()
    print("📚 For more information, see:")
    print("   ENHANCED_URLHAUS_INTEGRATION_GUIDE.md")
    print()
    
    # Check if .env file exists and offer to create it
    env_file = Path(".env")
    if not env_file.exists():
        try:
            response = input("📄 Create .env file for permanent configuration? (y/n): ").lower().strip()
            if response in ['y', 'yes']:
                with open(env_file, 'w') as f:
                    f.write("# URLhaus API Configuration\n")
                    f.write("# Get your free auth key from: https://urlhaus.abuse.ch/api/\n")
                    f.write("URLHAUS_AUTH_KEY=your_auth_key_here\n")
                    f.write("\n# Other configuration options\n")
                    f.write("HOST=0.0.0.0\n")
                    f.write("PORT=8000\n")
                    f.write("DEBUG=True\n")
                
                print("✅ Created .env file")
                print("   Edit it and replace 'your_auth_key_here' with your actual API key")
        except Exception as e:
            print(f"⚠️ Could not create .env file: {e}")
    
    print()
    print("🎉 Setup complete! Get your API key and start detecting threats!")

if __name__ == "__main__":
    main() 
"""
URLhaus API Setup Script for PhishGuard
Helps users get and configure their URLhaus API key for enhanced phishing detection
"""

import os
import sys
import webbrowser
from pathlib import Path

def main():
    """Main setup function"""
    print("🔑 URLhaus API Setup for PhishGuard")
    print("=" * 50)
    print()
    
    # Check if API key already exists
    existing_key = os.getenv('URLHAUS_AUTH_KEY')
    if existing_key:
        print(f"✅ URLhaus API key already configured: {existing_key[:8]}...")
        print("   You can test the integration with: python test_urlhaus_integration.py")
        return
    
    print("📋 To get your free URLhaus API key:")
    print()
    print("1. Visit the abuse.ch Authentication Portal")
    print("2. Create a free account")
    print("3. Generate your Auth-Key")
    print("4. Copy the key and set it as an environment variable")
    print()
    
    # Ask if user wants to open the portal
    try:
        response = input("🌐 Open URLhaus Authentication Portal in browser? (y/n): ").lower().strip()
        if response in ['y', 'yes']:
            print("🔗 Opening URLhaus Authentication Portal...")
            webbrowser.open("https://urlhaus.abuse.ch/api/")
            print("✅ Portal opened in your browser")
    except Exception as e:
        print(f"⚠️ Could not open browser: {e}")
        print("   Please manually visit: https://urlhaus.abuse.ch/api/")
    
    print()
    print("📝 After getting your API key, set it using one of these methods:")
    print()
    
    # Windows instructions
    if os.name == 'nt':
        print("🪟 Windows (PowerShell):")
        print("   $env:URLHAUS_AUTH_KEY=\"your_auth_key_here\"")
        print()
        print("🪟 Windows (Command Prompt):")
        print("   set URLHAUS_AUTH_KEY=your_auth_key_here")
        print()
        print("🪟 Windows (Permanent - add to .env file):")
        print("   echo URLHAUS_AUTH_KEY=your_auth_key_here >> .env")
    else:
        # Unix/Linux/Mac instructions
        print("🐧 Linux/Mac (Terminal):")
        print("   export URLHAUS_AUTH_KEY=\"your_auth_key_here\"")
        print()
        print("🐧 Linux/Mac (Permanent - add to .env file):")
        print("   echo 'URLHAUS_AUTH_KEY=your_auth_key_here' >> .env")
    
    print()
    print("🧪 Test your setup:")
    print("   python test_urlhaus_integration.py")
    print()
    print("🚀 Start the enhanced service:")
    print("   python main.py")
    print()
    print("📚 For more information, see:")
    print("   ENHANCED_URLHAUS_INTEGRATION_GUIDE.md")
    print()
    
    # Check if .env file exists and offer to create it
    env_file = Path(".env")
    if not env_file.exists():
        try:
            response = input("📄 Create .env file for permanent configuration? (y/n): ").lower().strip()
            if response in ['y', 'yes']:
                with open(env_file, 'w') as f:
                    f.write("# URLhaus API Configuration\n")
                    f.write("# Get your free auth key from: https://urlhaus.abuse.ch/api/\n")
                    f.write("URLHAUS_AUTH_KEY=your_auth_key_here\n")
                    f.write("\n# Other configuration options\n")
                    f.write("HOST=0.0.0.0\n")
                    f.write("PORT=8000\n")
                    f.write("DEBUG=True\n")
                
                print("✅ Created .env file")
                print("   Edit it and replace 'your_auth_key_here' with your actual API key")
        except Exception as e:
            print(f"⚠️ Could not create .env file: {e}")
    
    print()
    print("🎉 Setup complete! Get your API key and start detecting threats!")

if __name__ == "__main__":
    main() 