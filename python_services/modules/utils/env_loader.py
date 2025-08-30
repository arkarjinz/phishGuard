"""
Environment Variable Loader for PhishGuard
Loads environment variables from multiple sources
"""

import os
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

def load_environment_variables():
    """
    Load environment variables from multiple sources
    Priority: OS environment > .env file > env_example_with_virustotal.txt
    """
    
    # Get base directory
    base_dir = Path(__file__).parent.parent.parent
    
    # List of potential environment files
    env_files = [
        base_dir / '.env',
        base_dir / 'env_example_with_virustotal.txt'
    ]
    
    # Load from files
    for env_file in env_files:
        if env_file.exists():
            try:
                load_env_file(env_file)
                logger.info(f"✅ Loaded environment variables from: {env_file.name}")
            except Exception as e:
                logger.warning(f"⚠️ Failed to load {env_file.name}: {e}")
        else:
            logger.debug(f"Environment file not found: {env_file}")
    
    # Check for required API keys
    check_api_keys()

def load_env_file(file_path: Path):
    """Load environment variables from a specific file"""
    with open(file_path, 'r', encoding='utf-8') as f:
        for line_number, line in enumerate(f, 1):
            line = line.strip()
            
            # Skip empty lines and comments
            if not line or line.startswith('#'):
                continue
            
            # Parse key=value pairs
            if '=' in line:
                key, value = line.split('=', 1)
                key = key.strip()
                value = value.strip()
                
                # Remove quotes if present
                if value.startswith('"') and value.endswith('"'):
                    value = value[1:-1]
                elif value.startswith("'") and value.endswith("'"):
                    value = value[1:-1]
                
                # Only set if not already in environment
                if key not in os.environ:
                    os.environ[key] = value
                    logger.debug(f"Set {key} from {file_path.name}")
                else:
                    logger.debug(f"Skipped {key} (already in environment)")

def check_api_keys():
    """Check and report API key status"""
    api_keys = {
        'VIRUSTOTAL_API_KEY': 'VirusTotal',
        'URLHAUS_AUTH_KEY': 'URLhaus'
    }
    
    logger.info("🔑 API Key Status:")
    for key, service in api_keys.items():
        value = os.getenv(key)
        if value and value != f'your_actual_{key.lower()}_here':
            logger.info(f"   ✅ {service}: Configured")
        else:
            logger.warning(f"   ❌ {service}: Not configured ({key})")

def get_env_var(key: str, default: str = None) -> str:
    """Get environment variable with fallback"""
    return os.getenv(key, default)

def is_api_key_configured(service: str) -> bool:
    """Check if a specific API key is configured"""
    if service.lower() == 'virustotal':
        key = os.getenv('VIRUSTOTAL_API_KEY')
        return bool(key and key != 'your_api_key_here')
    elif service.lower() == 'urlhaus':
        key = os.getenv('URLHAUS_AUTH_KEY')
        return bool(key and key != 'your_actual_urlhaus_api_key_here')
    return False

# Auto-load when module is imported
load_environment_variables() 