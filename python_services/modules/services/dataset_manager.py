"""
Dataset Manager for PhishGuard AI Chatbot
Allows loading custom datasets for enhanced RAG knowledge
"""

import os
import json
import csv
import logging
from typing import Dict, List, Optional, Any
from pathlib import Path
import pandas as pd

logger = logging.getLogger(__name__)

class DatasetManager:
    """
    Dataset manager for loading custom phishing detection datasets
    Supports CSV, JSON, TXT, and Excel formats
    """
    
    def __init__(self, config):
        self.config = config
        self.base_dir = Path(config.BASE_DIR) / "datasets"
        self.base_dir.mkdir(exist_ok=True)
        
        # Create subdirectories for different dataset types
        self.subdirs = {
            "phishing_urls": self.base_dir / "phishing_urls",
            "phishing_emails": self.base_dir / "phishing_emails", 
            "phishing_techniques": self.base_dir / "phishing_techniques",
            "threat_intelligence": self.base_dir / "threat_intelligence",
            "industry_specific": self.base_dir / "industry_specific",
            "user_reports": self.base_dir / "user_reports"
        }
        
        for subdir in self.subdirs.values():
            subdir.mkdir(exist_ok=True)
        
        logger.info(f"✅ Dataset manager initialized at: {self.base_dir}")
    
    def load_custom_datasets(self) -> List[Dict[str, Any]]:
        """
        Load all custom datasets from the datasets directory
        
        Returns:
            List of knowledge entries for RAG system
        """
        knowledge_entries = []
        
        for category, directory in self.subdirs.items():
            entries = self._load_from_directory(directory, category)
            knowledge_entries.extend(entries)
            logger.info(f"📋 Loaded {len(entries)} entries from {category}")
        
        logger.info(f"✅ Total custom dataset entries loaded: {len(knowledge_entries)}")
        return knowledge_entries
    
    def _load_from_directory(self, directory: Path, category: str) -> List[Dict[str, Any]]:
        """Load datasets from a specific directory"""
        entries = []
        
        for file_path in directory.glob("*"):
            if file_path.is_file():
                try:
                    file_entries = self._load_file(file_path, category)
                    entries.extend(file_entries)
                    logger.info(f"📄 Loaded {len(file_entries)} entries from {file_path.name}")
                except Exception as e:
                    logger.error(f"❌ Failed to load {file_path.name}: {e}")
        
        return entries
    
    def _load_file(self, file_path: Path, category: str) -> List[Dict[str, Any]]:
        """Load dataset from a specific file"""
        file_extension = file_path.suffix.lower()
        
        if file_extension == '.json':
            return self._load_json_file(file_path, category)
        elif file_extension == '.csv':
            return self._load_csv_file(file_path, category)
        elif file_extension in ['.txt', '.md']:
            return self._load_text_file(file_path, category)
        elif file_extension in ['.xlsx', '.xls']:
            return self._load_excel_file(file_path, category)
        else:
            logger.warning(f"⚠️ Unsupported file format: {file_extension}")
            return []
    
    def _load_json_file(self, file_path: Path, category: str) -> List[Dict[str, Any]]:
        """Load JSON dataset file"""
        with open(file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        entries = []
        if isinstance(data, list):
            for i, item in enumerate(data):
                entry = self._create_knowledge_entry(
                    id=f"{file_path.stem}_{i}",
                    content=item.get('content', str(item)),
                    category=item.get('category', category),
                    keywords=item.get('keywords', []),
                    metadata=item.get('metadata', {}),
                    source=file_path.name
                )
                entries.append(entry)
        elif isinstance(data, dict):
            entry = self._create_knowledge_entry(
                id=file_path.stem,
                content=data.get('content', str(data)),
                category=data.get('category', category),
                keywords=data.get('keywords', []),
                metadata=data.get('metadata', {}),
                source=file_path.name
            )
            entries.append(entry)
        
        return entries
    
    def _load_csv_file(self, file_path: Path, category: str) -> List[Dict[str, Any]]:
        """Load CSV dataset file"""
        df = pd.read_csv(file_path)
        entries = []
        
        for i, row in df.iterrows():
            # Try to find common column names
            content = ""
            keywords = []
            metadata = {}
            
            # Look for content in common column names
            content_columns = ['content', 'text', 'description', 'url', 'email', 'message']
            for col in content_columns:
                if col in df.columns:
                    content = str(row[col])
                    break
            
            # Look for keywords
            keyword_columns = ['keywords', 'tags', 'labels', 'type', 'threat_type']
            for col in keyword_columns:
                if col in df.columns:
                    keyword_val = str(row[col])
                    if keyword_val and keyword_val != 'nan':
                        keywords = keyword_val.split(',') if ',' in keyword_val else [keyword_val]
                    break
            
            # Add other columns as metadata
            for col in df.columns:
                if col not in content_columns + keyword_columns:
                    val = row[col]
                    if pd.notna(val):
                        metadata[col] = str(val)
            
            if content:
                entry = self._create_knowledge_entry(
                    id=f"{file_path.stem}_{i}",
                    content=content,
                    category=category,
                    keywords=keywords,
                    metadata=metadata,
                    source=file_path.name
                )
                entries.append(entry)
        
        return entries
    
    def _load_text_file(self, file_path: Path, category: str) -> List[Dict[str, Any]]:
        """Load text dataset file"""
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        # Split by lines or paragraphs
        if '\n\n' in content:
            sections = content.split('\n\n')
        else:
            sections = content.split('\n')
        
        entries = []
        for i, section in enumerate(sections):
            section = section.strip()
            if section:
                # Extract keywords from content
                keywords = self._extract_keywords_from_text(section)
                
                entry = self._create_knowledge_entry(
                    id=f"{file_path.stem}_{i}",
                    content=section,
                    category=category,
                    keywords=keywords,
                    metadata={'source_line': i},
                    source=file_path.name
                )
                entries.append(entry)
        
        return entries
    
    def _load_excel_file(self, file_path: Path, category: str) -> List[Dict[str, Any]]:
        """Load Excel dataset file"""
        df = pd.read_excel(file_path)
        return self._load_csv_file(file_path, category)  # Same logic as CSV
    
    def _extract_keywords_from_text(self, text: str) -> List[str]:
        """Extract keywords from text content"""
        # Common phishing-related keywords
        phishing_keywords = [
            'phishing', 'scam', 'fraud', 'malware', 'suspicious', 'threat',
            'malicious', 'fake', 'spoof', 'credential', 'password', 'login',
            'verification', 'urgent', 'security', 'account', 'payment',
            'banking', 'finance', 'email', 'url', 'link', 'attachment'
        ]
        
        text_lower = text.lower()
        found_keywords = [keyword for keyword in phishing_keywords if keyword in text_lower]
        
        return found_keywords[:5]  # Limit to top 5 keywords
    
    def _create_knowledge_entry(self, id: str, content: str, category: str, 
                               keywords: List[str], metadata: Dict, source: str) -> Dict[str, Any]:
        """Create a standardized knowledge entry"""
        return {
            "id": id,
            "content": content,
            "category": category,
            "keywords": keywords,
            "metadata": {
                **metadata,
                "source": source,
                "custom_dataset": True
            }
        }
    
    def add_sample_datasets(self):
        """Add sample datasets for demonstration"""
        # Sample phishing URLs dataset
        phishing_urls = [
            {
                "content": "Suspicious URL with typosquatting: goog1e.com instead of google.com",
                "category": "phishing_urls",
                "keywords": ["typosquatting", "fake domain", "google"],
                "metadata": {"threat_type": "typosquatting", "severity": "high"}
            },
            {
                "content": "URL shortener used to hide malicious destination: bit.ly/fake-bank-login",
                "category": "phishing_urls", 
                "keywords": ["url shortener", "banking", "hidden redirect"],
                "metadata": {"threat_type": "url_shortener", "severity": "medium"}
            }
        ]
        
        # Sample phishing techniques
        phishing_techniques = [
            {
                "content": "CEO fraud: Attackers impersonate executives to request wire transfers or sensitive information",
                "category": "phishing_techniques",
                "keywords": ["CEO fraud", "executive impersonation", "wire transfer"],
                "metadata": {"technique": "social_engineering", "target": "corporate"}
            },
            {
                "content": "Watering hole attack: Compromising websites frequently visited by target victims",
                "category": "phishing_techniques",
                "keywords": ["watering hole", "website compromise", "targeted attack"],
                "metadata": {"technique": "watering_hole", "target": "specific_groups"}
            }
        ]
        
        # Save sample datasets
        with open(self.subdirs["phishing_urls"] / "sample_urls.json", 'w') as f:
            json.dump(phishing_urls, f, indent=2)
        
        with open(self.subdirs["phishing_techniques"] / "sample_techniques.json", 'w') as f:
            json.dump(phishing_techniques, f, indent=2)
        
        logger.info("✅ Sample datasets created")
    
    def create_dataset_template(self, dataset_type: str) -> str:
        """Create a template file for adding custom datasets"""
        templates = {
            "phishing_urls": [
                {
                    "content": "Description of the phishing URL or pattern",
                    "category": "phishing_urls",
                    "keywords": ["keyword1", "keyword2", "keyword3"],
                    "metadata": {
                        "threat_type": "type_of_threat",
                        "severity": "low/medium/high",
                        "target_industry": "banking/healthcare/general"
                    }
                }
            ],
            "phishing_emails": [
                {
                    "content": "Description of the phishing email pattern or content",
                    "category": "phishing_emails",
                    "keywords": ["email", "subject", "sender"],
                    "metadata": {
                        "email_type": "spear_phishing/mass_phishing",
                        "target": "individuals/corporate"
                    }
                }
            ],
            "threat_intelligence": [
                {
                    "content": "Threat intelligence information or IOC",
                    "category": "threat_intelligence",
                    "keywords": ["ioc", "indicator", "threat"],
                    "metadata": {
                        "ioc_type": "ip/domain/hash",
                        "confidence": "high/medium/low",
                        "source": "internal/external"
                    }
                }
            ]
        }
        
        if dataset_type in templates:
            template_path = self.subdirs[dataset_type] / f"{dataset_type}_template.json"
            with open(template_path, 'w') as f:
                json.dump(templates[dataset_type], f, indent=2)
            
            return str(template_path)
        else:
            return f"Unknown dataset type: {dataset_type}"
    
    def get_dataset_info(self) -> Dict[str, Any]:
        """Get information about loaded datasets"""
        info = {
            "total_files": 0,
            "categories": {},
            "file_formats": {}
        }
        
        for category, directory in self.subdirs.items():
            files = list(directory.glob("*"))
            file_count = len([f for f in files if f.is_file()])
            info["categories"][category] = file_count
            info["total_files"] += file_count
            
            # Count file formats
            for file_path in files:
                if file_path.is_file():
                    ext = file_path.suffix.lower()
                    info["file_formats"][ext] = info["file_formats"].get(ext, 0) + 1
        
        return info 