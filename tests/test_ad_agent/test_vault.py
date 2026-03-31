import os
import pytest
from agents.ad_vault import ADVault, CredentialType

def test_vault_store_and_retrieve():
    test_path = "test_vault.json"
    if os.path.exists(test_path): os.remove(test_path)
    
    vault = ADVault(storage_path=test_path)
    vault.store_credential("svc_admin", "nthash", "31d6cfe0d16ae931b73c59d7e0c089c0", "SMB_RELAY")
    
    creds = vault.get_credentials(username="svc_admin")
    assert len(creds) == 1
    assert creds[0]["value"] == "31d6cfe0d16ae931b73c59d7e0c089c0"
    
    if os.path.exists(test_path): os.remove(test_path)
