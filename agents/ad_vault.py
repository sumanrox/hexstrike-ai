from enum import Enum
from typing import List, Dict
from datetime import datetime
import os
import base64
import json
import logging
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

logger = logging.getLogger(__name__)

class CredentialType(Enum):
    PASSWORD = "password"
    NTHASH = "nthash"
    AESKEY = "aeskey"
    TICKET = "ticket"

class ADVault:
    def __init__(self, master_key: str = None, storage_path: str = "hexstrike_vault.json"):
        self.credentials = []
        self.storage_path = storage_path
        
        # Initialize encryption
        if not master_key:
            master_key = os.getenv("HEXSTRIKE_MASTER_KEY", "hexstrike-default-secret")
        
        salt = b'hexstrike-salt'
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(master_key.encode()))
        self.fernet = Fernet(key)
        
        self.load()

    def store_credential(self, username: str, cred_type: str, value: str, source: str):
        encrypted_value = self.fernet.encrypt(value.encode()).decode()
        self.credentials.append({
            "username": username,
            "type": cred_type,
            "value": encrypted_value,
            "source": source,
            "timestamp": datetime.now().isoformat()
        })
        self.save()

    def get_credentials(self, username: str = None) -> List[Dict]:
        results = []
        subset = [c for c in self.credentials if c["username"] == username] if username else self.credentials
        
        for cred in subset:
            try:
                decrypted_value = self.fernet.decrypt(cred["value"].encode()).decode()
                cred_copy = cred.copy()
                cred_copy["value"] = decrypted_value
                results.append(cred_copy)
            except Exception as e:
                logger.error(f"Failed to decrypt credential for {cred.get('username')}: {e}")
            
        return results

    def save(self):
        try:
            with open(self.storage_path, "w") as f:
                json.dump(self.credentials, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save vault: {e}")

    def load(self):
        if os.path.exists(self.storage_path):
            try:
                with open(self.storage_path, "r") as f:
                    self.credentials = json.load(f)
            except Exception as e:
                logger.error(f"Failed to load vault: {e}")
