"""
File Upload Service for PhishGuard Chatbot
Handles file uploads and VirusTotal analysis
"""

import os
import hashlib
import asyncio
import logging
from typing import Dict, Any, Optional, List
from pathlib import Path
from datetime import datetime
import aiofiles
import uuid

# Import VirusTotal service
from modules.services.virustotal_official_service import VirusTotalOfficialService

logger = logging.getLogger(__name__)

class FileUploadService:
    """
    File upload and analysis service for PhishGuard chatbot
    Integrates with VirusTotal for comprehensive threat analysis
    """
    
    def __init__(self, config):
        self.config = config
        self.upload_dir = Path(config.BASE_DIR) / "temp_uploads"
        self.upload_dir.mkdir(exist_ok=True)
        
        # Supported file types for analysis
        self.supported_extensions = {
            # Executables
            '.exe', '.dll', '.msi', '.bat', '.cmd', '.ps1', '.vbs', '.js',
            # Documents
            '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
            # Archives
            '.zip', '.rar', '.7z', '.tar', '.gz',
            # Images
            '.jpg', '.jpeg', '.png', '.gif', '.bmp',
            # Other
            '.txt', '.log', '.csv', '.json', '.xml'
        }
        
        # File size limits
        self.max_file_size = 32 * 1024 * 1024  # 32MB (VirusTotal limit)
        self.max_file_size_mb = 32
        
        # Initialize VirusTotal service
        try:
            self.vt_service = VirusTotalOfficialService(config)
            logger.info("✅ File upload service initialized with VirusTotal integration")
        except Exception as e:
            logger.warning(f"⚠️ VirusTotal service not available: {e}")
            self.vt_service = None
    
    async def save_uploaded_file(self, file_content: bytes, filename: str) -> Dict[str, Any]:
        """
        Save uploaded file and prepare for analysis
        
        Args:
            file_content (bytes): File content
            filename (str): Original filename
            
        Returns:
            Dict containing file info and analysis results
        """
        try:
            # Generate unique filename
            file_id = str(uuid.uuid4())
            file_extension = Path(filename).suffix.lower()
            safe_filename = f"{file_id}{file_extension}"
            file_path = self.upload_dir / safe_filename
            
            # Check file size
            if len(file_content) > self.max_file_size:
                return {
                    'status': 'error',
                    'error': f'File too large. Maximum size is {self.max_file_size_mb}MB',
                    'filename': filename,
                    'size': len(file_content)
                }
            
            # Check file extension
            if file_extension not in self.supported_extensions:
                return {
                    'status': 'error',
                    'error': f'Unsupported file type: {file_extension}',
                    'filename': filename,
                    'supported_types': list(self.supported_extensions)
                }
            
            # Save file
            async with aiofiles.open(file_path, 'wb') as f:
                await f.write(file_content)
            
            # Calculate file hashes
            md5_hash = hashlib.md5(file_content).hexdigest()
            sha1_hash = hashlib.sha1(file_content).hexdigest()
            sha256_hash = hashlib.sha256(file_content).hexdigest()
            
            # Basic file info
            file_info = {
                'status': 'success',
                'file_id': file_id,
                'original_filename': filename,
                'saved_filename': safe_filename,
                'file_path': str(file_path),
                'file_size': len(file_content),
                'file_extension': file_extension,
                'upload_time': datetime.now().isoformat(),
                'hashes': {
                    'md5': md5_hash,
                    'sha1': sha1_hash,
                    'sha256': sha256_hash
                }
            }
            
            logger.info(f"📁 File saved: {filename} -> {safe_filename}")
            return file_info
            
        except Exception as e:
            logger.error(f"❌ Error saving file {filename}: {e}")
            return {
                'status': 'error',
                'error': f'Failed to save file: {str(e)}',
                'filename': filename
            }
    
    async def analyze_file(self, file_info: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze file using VirusTotal and other methods
        
        Args:
            file_info (Dict): File information from save_uploaded_file
            
        Returns:
            Dict containing comprehensive analysis results
        """
        if file_info.get('status') != 'success':
            return file_info
        
        try:
            analysis_result = {
                'file_info': file_info,
                'virustotal_analysis': None,
                'local_analysis': {},
                'threat_assessment': {
                    'risk_level': 'unknown',
                    'confidence': 0.0,
                    'recommendations': []
                }
            }
            
            # Local analysis
            analysis_result['local_analysis'] = await self._perform_local_analysis(file_info)
            
            # VirusTotal analysis
            if self.vt_service:
                vt_result = await self._perform_virustotal_analysis(file_info)
                analysis_result['virustotal_analysis'] = vt_result
                
                # Combine analysis for threat assessment
                analysis_result['threat_assessment'] = self._assess_threat_level(
                    analysis_result['local_analysis'], 
                    vt_result
                )
            else:
                # Use only local analysis
                analysis_result['threat_assessment'] = self._assess_threat_level(
                    analysis_result['local_analysis'], 
                    None
                )
            
            return analysis_result
            
        except Exception as e:
            logger.error(f"❌ Error analyzing file: {e}")
            return {
                'status': 'error',
                'error': f'Analysis failed: {str(e)}',
                'file_info': file_info
            }
    
    async def _perform_local_analysis(self, file_info: Dict[str, Any]) -> Dict[str, Any]:
        """Perform local file analysis"""
        local_analysis = {
            'file_type': 'unknown',
            'suspicious_indicators': [],
            'risk_factors': [],
            'file_characteristics': {}
        }
        
        filename = file_info['original_filename']
        file_size = file_info['file_size']
        file_extension = file_info['file_extension']
        
        # Check file size
        if file_size == 0:
            local_analysis['suspicious_indicators'].append('Empty file')
        elif file_size < 1024:
            local_analysis['suspicious_indicators'].append('Very small file')
        
        # Check filename for suspicious patterns
        suspicious_patterns = [
            'invoice', 'payment', 'urgent', 'security', 'update', 'scan',
            'virus', 'clean', 'fix', 'repair', 'install', 'setup'
        ]
        
        filename_lower = filename.lower()
        for pattern in suspicious_patterns:
            if pattern in filename_lower:
                local_analysis['suspicious_indicators'].append(f'Suspicious filename pattern: {pattern}')
        
        # Check file extension
        executable_extensions = ['.exe', '.dll', '.msi', '.bat', '.cmd', '.ps1', '.vbs', '.js']
        if file_extension in executable_extensions:
            local_analysis['risk_factors'].append('Executable file')
            local_analysis['file_type'] = 'executable'
        elif file_extension in ['.pdf', '.doc', '.docx']:
            local_analysis['file_type'] = 'document'
        elif file_extension in ['.zip', '.rar', '.7z']:
            local_analysis['file_type'] = 'archive'
        else:
            local_analysis['file_type'] = 'other'
        
        # File characteristics
        local_analysis['file_characteristics'] = {
            'size_bytes': file_size,
            'size_mb': round(file_size / (1024 * 1024), 2),
            'extension': file_extension,
            'is_executable': file_extension in executable_extensions,
            'is_archive': file_extension in ['.zip', '.rar', '.7z', '.tar', '.gz']
        }
        
        return local_analysis
    
    async def _perform_virustotal_analysis(self, file_info: Dict[str, Any]) -> Dict[str, Any]:
        """Perform VirusTotal analysis"""
        try:
            # Try SHA256 hash first (most comprehensive)
            sha256_hash = file_info['hashes']['sha256']
            vt_result = await self.vt_service.check_file_hash(sha256_hash)
            
            if vt_result.get('status') == 'success':
                return vt_result
            else:
                # If hash not found, try uploading the file
                file_path = file_info['file_path']
                upload_result = await self.vt_service.scan_file(file_path)
                return upload_result
                
        except Exception as e:
            logger.error(f"❌ VirusTotal analysis failed: {e}")
            return {
                'status': 'error',
                'error': f'VirusTotal analysis failed: {str(e)}'
            }
    
    def _assess_threat_level(self, local_analysis: Dict, vt_analysis: Optional[Dict]) -> Dict[str, Any]:
        """Assess overall threat level based on all analysis"""
        risk_score = 0.0
        risk_factors = []
        recommendations = []
        
        # Local analysis scoring
        if local_analysis.get('suspicious_indicators'):
            risk_score += len(local_analysis['suspicious_indicators']) * 0.2
            risk_factors.extend(local_analysis['suspicious_indicators'])
        
        if local_analysis.get('risk_factors'):
            risk_score += len(local_analysis['risk_factors']) * 0.3
            risk_factors.extend(local_analysis['risk_factors'])
        
        # VirusTotal analysis scoring
        if vt_analysis and vt_analysis.get('status') == 'success':
            if vt_analysis.get('is_malicious'):
                risk_score += 0.8
                risk_factors.append(f"VirusTotal: {vt_analysis.get('detection_ratio', 'N/A')} vendors detected threats")
                recommendations.append("🚨 CRITICAL: File detected as malicious by VirusTotal")
                recommendations.append("🛡️ Do not open or execute this file")
                recommendations.append("📞 Report to your IT department immediately")
            else:
                risk_score -= 0.2
                recommendations.append("✅ VirusTotal analysis shows file appears safe")
        
        # Determine risk level
        if risk_score >= 0.8:
            risk_level = 'critical'
            recommendations.append("🚨 HIGH RISK: Multiple threat indicators detected")
        elif risk_score >= 0.5:
            risk_level = 'high'
            recommendations.append("⚠️ MEDIUM-HIGH RISK: Suspicious indicators found")
        elif risk_score >= 0.3:
            risk_level = 'medium'
            recommendations.append("🔍 MEDIUM RISK: Some suspicious indicators")
        elif risk_score >= 0.1:
            risk_level = 'low'
            recommendations.append("✅ LOW RISK: Minimal threat indicators")
        else:
            risk_level = 'safe'
            recommendations.append("✅ SAFE: No significant threat indicators")
        
        return {
            'risk_level': risk_level,
            'confidence': min(risk_score, 1.0),
            'risk_score': risk_score,
            'risk_factors': risk_factors,
            'recommendations': recommendations[:5]  # Top 5 recommendations
        }
    
    async def cleanup_file(self, file_info: Dict[str, Any]) -> bool:
        """Clean up uploaded file"""
        try:
            if file_info.get('status') == 'success':
                file_path = Path(file_info['file_path'])
                if file_path.exists():
                    file_path.unlink()
                    logger.info(f"🗑️ Cleaned up file: {file_info['original_filename']}")
                    return True
            return False
        except Exception as e:
            logger.error(f"❌ Error cleaning up file: {e}")
            return False
    
    def get_supported_formats(self) -> List[str]:
        """Get list of supported file formats"""
        return list(self.supported_extensions)
    
    def get_file_size_limit(self) -> Dict[str, Any]:
        """Get file size limits"""
        return {
            'max_size_bytes': self.max_file_size,
            'max_size_mb': self.max_file_size_mb,
            'max_size_formatted': f"{self.max_file_size_mb}MB"
        } 