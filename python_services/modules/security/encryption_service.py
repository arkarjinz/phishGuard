"""
Encryption Service for PhishGuard
Provides data encryption, decryption, and secure key management
"""

import os
import base64
import hashlib
import logging
from typing import Dict, Any, Optional, Union
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
import json
import secrets
import time

logger = logging.getLogger(__name__)

class EncryptionService:
    """
    Advanced encryption service for PhishGuard
    Supports symmetric and asymmetric encryption
    """
    
    def __init__(self, config):
        self.config = config
        self.secret_key = None
        self.fernet = None
        self.private_key = None
        self.public_key = None
        
        # Initialize encryption keys
        self._initialize_keys()
        
        logger.info("🔐 Encryption service initialized")
    
    def _initialize_keys(self):
        """Initialize encryption keys from environment or generate new ones"""
        try:
            # Try to get secret key from environment
            secret_key = os.getenv('PHISHGUARD_SECRET_KEY')
            
            if not secret_key:
                # Generate new secret key
                secret_key = Fernet.generate_key()
                logger.info("🔑 Generated new encryption secret key")
            else:
                # If it's a string, try to convert it to a proper Fernet key
                if isinstance(secret_key, str):
                    try:
                        # Try to decode it as base64 first
                        import base64
                        base64.b64decode(secret_key)
                        # If successful, it's already base64 encoded
                        secret_key = secret_key.encode()
                    except:
                        # If not base64, generate a proper key from the string
                        import hashlib
                        key_hash = hashlib.sha256(secret_key.encode()).digest()
                        secret_key = base64.urlsafe_b64encode(key_hash)
                        logger.info("🔑 Converted string secret to proper Fernet key")
            
            self.secret_key = secret_key
            self.fernet = Fernet(secret_key)
            
            # Initialize RSA keys for asymmetric encryption
            self._initialize_rsa_keys()
            
        except Exception as e:
            logger.error(f"❌ Failed to initialize encryption keys: {e}")
            # Fallback to generated key
            try:
                secret_key = Fernet.generate_key()
                self.secret_key = secret_key
                self.fernet = Fernet(secret_key)
                logger.warning("⚠️ Using generated fallback encryption key")
                self._initialize_rsa_keys()
            except Exception as fallback_error:
                logger.error(f"❌ Fallback encryption key failed: {fallback_error}")
                raise
    
    def _initialize_rsa_keys(self):
        """Initialize RSA keys for asymmetric encryption"""
        try:
            # Try to load existing keys
            private_key_path = self.config.BASE_DIR / "secure_cache" / "private_key.pem"
            public_key_path = self.config.BASE_DIR / "secure_cache" / "public_key.pem"
            
            if private_key_path.exists() and public_key_path.exists():
                # Load existing keys
                with open(private_key_path, 'rb') as f:
                    self.private_key = serialization.load_pem_private_key(
                        f.read(), password=None
                    )
                
                with open(public_key_path, 'rb') as f:
                    self.public_key = serialization.load_pem_public_key(f.read())
                
                logger.info("🔑 Loaded existing RSA keys")
            else:
                # Generate new RSA keys
                self.private_key = rsa.generate_private_key(
                    public_exponent=65537,
                    key_size=2048
                )
                self.public_key = self.private_key.public_key()
                
                # Save keys
                self._save_rsa_keys()
                logger.info("🔑 Generated new RSA keys")
                
        except Exception as e:
            logger.error(f"❌ Failed to initialize RSA keys: {e}")
    
    def _save_rsa_keys(self):
        """Save RSA keys to secure storage"""
        try:
            secure_dir = self.config.BASE_DIR / "secure_cache"
            secure_dir.mkdir(exist_ok=True)
            
            # Save private key
            private_key_path = secure_dir / "private_key.pem"
            with open(private_key_path, 'wb') as f:
                f.write(self.private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                ))
            
            # Save public key
            public_key_path = secure_dir / "public_key.pem"
            with open(public_key_path, 'wb') as f:
                f.write(self.public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                ))
                
        except Exception as e:
            logger.error(f"❌ Failed to save RSA keys: {e}")
    
    def encrypt_data(self, data: Union[str, bytes, Dict], use_asymmetric: bool = False) -> str:
        """
        Encrypt data using symmetric or asymmetric encryption
        
        Args:
            data: Data to encrypt (string, bytes, or dict)
            use_asymmetric: Use RSA asymmetric encryption if True
            
        Returns:
            Base64 encoded encrypted data
        """
        try:
            # Convert data to bytes
            if isinstance(data, dict):
                data_bytes = json.dumps(data).encode('utf-8')
            elif isinstance(data, str):
                data_bytes = data.encode('utf-8')
            else:
                data_bytes = data
            
            if use_asymmetric and self.public_key:
                # Use asymmetric encryption (RSA)
                encrypted = self.public_key.encrypt(
                    data_bytes,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
            else:
                # Use symmetric encryption (Fernet)
                encrypted = self.fernet.encrypt(data_bytes)
            
            # Return base64 encoded
            return base64.b64encode(encrypted).decode('utf-8')
            
        except Exception as e:
            logger.error(f"❌ Encryption failed: {e}")
            raise
    
    def decrypt_data(self, encrypted_data: str, use_asymmetric: bool = False) -> Union[str, bytes, Dict]:
        """
        Decrypt data using symmetric or asymmetric decryption
        
        Args:
            encrypted_data: Base64 encoded encrypted data
            use_asymmetric: Use RSA asymmetric decryption if True
            
        Returns:
            Decrypted data
        """
        try:
            # Decode base64
            encrypted_bytes = base64.b64decode(encrypted_data.encode('utf-8'))
            
            if use_asymmetric and self.private_key:
                # Use asymmetric decryption (RSA)
                decrypted = self.private_key.decrypt(
                    encrypted_bytes,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
            else:
                # Use symmetric decryption (Fernet)
                decrypted = self.fernet.decrypt(encrypted_bytes)
            
            # Try to decode as JSON first, then as string
            try:
                return json.loads(decrypted.decode('utf-8'))
            except:
                return decrypted.decode('utf-8')
                
        except Exception as e:
            logger.error(f"❌ Decryption failed: {e}")
            raise
    
    def encrypt_api_key(self, api_key: str, service_name: str) -> str:
        """Encrypt API key for secure storage"""
        try:
            # Add service identifier and timestamp
            key_data = {
                'service': service_name,
                'key': api_key,
                'timestamp': str(int(time.time())),
                'checksum': hashlib.sha256(api_key.encode()).hexdigest()[:16]
            }
            return self.encrypt_data(key_data)
        except Exception as e:
            logger.error(f"❌ Failed to encrypt API key: {e}")
            raise
    
    def decrypt_api_key(self, encrypted_key: str) -> Dict[str, str]:
        """Decrypt API key and return service info"""
        try:
            key_data = self.decrypt_data(encrypted_key)
            if isinstance(key_data, dict):
                return key_data
            else:
                raise ValueError("Invalid encrypted API key format")
        except Exception as e:
            logger.error(f"❌ Failed to decrypt API key: {e}")
            raise
    
    def hash_password(self, password: str) -> str:
        """Hash password using PBKDF2"""
        try:
            salt = os.urandom(16)
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
            )
            key = base64.b64encode(kdf.derive(password.encode()))
            salt_b64 = base64.b64encode(salt).decode('utf-8')
            return f"{salt_b64}:{key.decode('utf-8')}"
        except Exception as e:
            logger.error(f"❌ Password hashing failed: {e}")
            raise
    
    def verify_password(self, password: str, hashed: str) -> bool:
        """Verify password against hash"""
        try:
            salt_b64, key_b64 = hashed.split(':')
            salt = base64.b64decode(salt_b64)
            key = base64.b64decode(key_b64)
            
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
            )
            kdf.verify(password.encode(), key)
            return True
        except Exception:
            return False
    
    def generate_secure_token(self, length: int = 32) -> str:
        """Generate cryptographically secure token"""
        return secrets.token_urlsafe(length)
    
    def encrypt_file(self, file_path: str, output_path: Optional[str] = None) -> str:
        """Encrypt a file"""
        try:
            if not output_path:
                output_path = f"{file_path}.encrypted"
            
            with open(file_path, 'rb') as f:
                data = f.read()
            
            encrypted_data = self.encrypt_data(data)
            
            with open(output_path, 'w') as f:
                f.write(encrypted_data)
            
            return output_path
        except Exception as e:
            logger.error(f"❌ File encryption failed: {e}")
            raise
    
    def decrypt_file(self, encrypted_file_path: str, output_path: Optional[str] = None) -> str:
        """Decrypt a file"""
        try:
            if not output_path:
                output_path = encrypted_file_path.replace('.encrypted', '.decrypted')
            
            with open(encrypted_file_path, 'r') as f:
                encrypted_data = f.read()
            
            decrypted_data = self.decrypt_data(encrypted_data)
            
            if isinstance(decrypted_data, str):
                decrypted_data = decrypted_data.encode('utf-8')
            
            with open(output_path, 'wb') as f:
                f.write(decrypted_data)
            
            return output_path
        except Exception as e:
            logger.error(f"❌ File decryption failed: {e}")
            raise 