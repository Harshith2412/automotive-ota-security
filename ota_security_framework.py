"""
Automotive OTA Security Framework
==================================
Comprehensive implementation of OTA update security mechanisms:
- Code Signing & Verification (RSA-4096)
- Secure Boot Chain
- Encrypted Communication Channels (AES-256-GCM)
- Rollback Protection
- Comprehensive Audit Logging

Author: Harshith
Purpose: Portfolio demonstration for automotive cybersecurity roles
Standards: ISO/SAE 21434, UNECE WP.29 R155, SAE J3061
"""

import hashlib
import json
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict
from enum import Enum

# Cryptography imports
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.backends import default_backend
import os


class SecurityLevel(Enum):
    """Security classification for ECU components"""
    CRITICAL = "CRITICAL"      # Safety-critical (braking, steering)
    HIGH = "HIGH"             # Powertrain, ADAS
    MEDIUM = "MEDIUM"         # Infotainment
    LOW = "LOW"               # Non-safety systems


class UpdateStatus(Enum):
    """Status of firmware update process"""
    PENDING = "PENDING"
    VALIDATING = "VALIDATING"
    INSTALLING = "INSTALLING"
    VERIFIED = "VERIFIED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    ROLLED_BACK = "ROLLED_BACK"


@dataclass
class FirmwareMetadata:
    """Metadata for firmware update package"""
    version: str
    timestamp: float
    ecu_target: str
    size: int
    checksum: str
    critical_safety: bool
    security_level: str = "HIGH"
    dependencies: List[str] = None
    
    def __post_init__(self):
        if self.dependencies is None:
            self.dependencies = []


@dataclass
class BootChainEntry:
    """Entry in the secure boot chain"""
    stage: str
    component: str
    hash_value: str
    signature: bytes
    verified: bool
    timestamp: float


class CodeSigningAuthority:
    """
    Certificate Authority for code signing operations.
    Simulates OEM's PKI infrastructure for firmware signing.
    """
    
    def __init__(self):
        """Initialize CA with RSA-4096 key pair"""
        print("[CA] Generating RSA-4096 key pair...")
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend()
        )
        self.public_key = self.private_key.public_key()
        
        # Generate self-signed certificate
        self.certificate = self._generate_certificate()
        print("[CA] Certificate Authority initialized")
    
    def _generate_certificate(self) -> x509.Certificate:
        """Generate self-signed X.509 certificate"""
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Michigan"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Detroit"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Automotive OEM"),
            x509.NameAttribute(NameOID.COMMON_NAME, "OTA Code Signing CA"),
        ])
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            self.public_key
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.utcnow()
        ).not_valid_after(
            datetime.utcnow() + timedelta(days=3650)
        ).sign(self.private_key, hashes.SHA256(), default_backend())
        
        return cert
    
    def sign_firmware(self, firmware_data: bytes) -> bytes:
        """
        Sign firmware with RSA-4096 private key.
        Uses PSS padding with SHA-256 for maximum security.
        """
        signature = self.private_key.sign(
            firmware_data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return signature
    
    def verify_signature(self, firmware_data: bytes, signature: bytes) -> bool:
        """Verify firmware signature using public key"""
        try:
            self.public_key.verify(
                signature,
                firmware_data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception as e:
            print(f"[CA] Signature verification failed: {e}")
            return False


class SecureChannel:
    """
    Encrypted communication channel using AES-256-GCM.
    Simulates TLS/DTLS for OTA update delivery.
    """
    
    def __init__(self):
        """Initialize with AES-256 key"""
        self.key = AESGCM.generate_key(bit_length=256)
        self.aesgcm = AESGCM(self.key)
        print("[SecureChannel] AES-256-GCM encryption initialized")
    
    def encrypt(self, plaintext: bytes) -> Tuple[bytes, bytes]:
        """
        Encrypt data with AES-256-GCM.
        Returns (ciphertext, nonce) tuple.
        """
        nonce = os.urandom(12)  # 96-bit nonce for GCM
        ciphertext = self.aesgcm.encrypt(nonce, plaintext, None)
        return ciphertext, nonce
    
    def decrypt(self, ciphertext: bytes, nonce: bytes) -> Optional[bytes]:
        """Decrypt data with AES-256-GCM"""
        try:
            plaintext = self.aesgcm.decrypt(nonce, ciphertext, None)
            return plaintext
        except Exception as e:
            print(f"[SecureChannel] Decryption failed: {e}")
            return None


class RollbackProtection:
    """
    Monotonic counter for version control.
    Prevents downgrade attacks by maintaining version history.
    """
    
    def __init__(self):
        """Initialize with version counter"""
        self.version_counter = 0
        self.version_history = []
        print("[RollbackProtection] Version control initialized")
    
    def validate_version(self, new_version: str) -> bool:
        """
        Validate that new version is not a downgrade.
        Uses semantic versioning comparison.
        """
        try:
            new_version_tuple = tuple(map(int, new_version.split('.')))
            
            if not self.version_history:
                return True
            
            current_version = self.version_history[-1]
            current_version_tuple = tuple(map(int, current_version.split('.')))
            
            if new_version_tuple <= current_version_tuple:
                print(f"[RollbackProtection] ❌ Rollback detected: {new_version} <= {current_version}")
                return False
            
            return True
        except Exception as e:
            print(f"[RollbackProtection] Version validation error: {e}")
            return False
    
    def update_version(self, version: str) -> None:
        """Record new version in history"""
        self.version_history.append(version)
        self.version_counter += 1
        print(f"[RollbackProtection] Version updated: {version} (counter: {self.version_counter})")
    
    def get_current_version(self) -> Optional[str]:
        """Get current firmware version"""
        return self.version_history[-1] if self.version_history else None


class SecureBootChain:
    """
    Secure boot verification chain.
    Ensures only verified firmware executes.
    """
    
    def __init__(self, ca: CodeSigningAuthority):
        """Initialize with reference to CA"""
        self.ca = ca
        self.boot_chain = []
        print("[SecureBoot] Boot chain verification initialized")
    
    def verify_component(self, stage: str, component_name: str, 
                        component_data: bytes) -> bool:
        """
        Verify a boot chain component.
        Each stage verifies the next stage before execution.
        """
        # Calculate hash
        hash_value = hashlib.sha256(component_data).hexdigest()
        
        # Sign the hash (simulating stored signature)
        signature = self.ca.sign_firmware(component_data)
        
        # Verify signature
        verified = self.ca.verify_signature(component_data, signature)
        
        # Record in boot chain
        entry = BootChainEntry(
            stage=stage,
            component=component_name,
            hash_value=hash_value,
            signature=signature,
            verified=verified,
            timestamp=time.time()
        )
        self.boot_chain.append(entry)
        
        status = "✓ VERIFIED" if verified else "✗ FAILED"
        print(f"[SecureBoot] {stage}: {component_name} {status}")
        
        return verified
    
    def get_chain_status(self) -> List[Dict]:
        """Get status of all boot chain components"""
        result = []
        for entry in self.boot_chain:
            entry_dict = asdict(entry)
            # Convert bytes to hex for JSON serialization
            if isinstance(entry_dict.get('signature'), bytes):
                entry_dict['signature'] = entry_dict['signature'][:32].hex() + "..."
            result.append(entry_dict)
        return result


class ECUSecurityFramework:
    """
    Main ECU security framework integrating all security mechanisms.
    """
    
    def __init__(self, ecu_id: str, security_level: SecurityLevel = SecurityLevel.HIGH):
        """Initialize complete security framework"""
        self.ecu_id = ecu_id
        self.security_level = security_level
        
        # Initialize security components
        self.ca = CodeSigningAuthority()
        self.secure_channel = SecureChannel()
        self.rollback_protection = RollbackProtection()
        self.secure_boot = SecureBootChain(self.ca)
        
        # State tracking
        self.update_log = []
        self.current_firmware = None
        
        print(f"\n{'='*70}")
        print(f"ECU SECURITY FRAMEWORK INITIALIZED")
        print(f"ECU ID: {self.ecu_id}")
        print(f"Security Level: {self.security_level.value}")
        print(f"{'='*70}\n")
    
    def create_update_package(self, firmware_data: bytes, 
                             metadata: FirmwareMetadata) -> Dict:
        """
        Create secure OTA update package.
        Includes encryption, signing, and metadata.
        """
        print(f"\n[CreatePackage] Preparing firmware v{metadata.version}")
        
        # Step 1: Calculate checksum
        checksum = hashlib.sha256(firmware_data).hexdigest()
        metadata.checksum = checksum
        print(f"[CreatePackage] ✓ Checksum: {checksum[:16]}...")
        
        # Step 2: Sign firmware
        signature = self.ca.sign_firmware(firmware_data)
        print(f"[CreatePackage] ✓ RSA-4096 signature generated")
        
        # Step 3: Encrypt firmware
        encrypted_data, nonce = self.secure_channel.encrypt(firmware_data)
        print(f"[CreatePackage] ✓ AES-256-GCM encryption applied")
        
        # Step 4: Package everything
        package = {
            'metadata': asdict(metadata),
            'encrypted_firmware': encrypted_data,
            'nonce': nonce,
            'signature': signature,
            'package_timestamp': time.time()
        }
        
        print(f"[CreatePackage] ✓ Update package created ({len(encrypted_data)} bytes)")
        return package
    
    def validate_and_install_update(self, update_package: Dict) -> bool:
        """
        Complete update validation and installation process.
        Implements defense-in-depth security validation.
        """
        print(f"\n{'='*70}")
        print(f"FIRMWARE UPDATE VALIDATION PROCESS")
        print(f"{'='*70}\n")
        
        try:
            metadata = FirmwareMetadata(**update_package['metadata'])
            
            # STAGE 1: Rollback Protection
            print("[Stage 1/5] Rollback Protection Check")
            if not self.rollback_protection.validate_version(metadata.version):
                self._log_update(metadata, UpdateStatus.FAILED, "Rollback attack prevented")
                return False
            print("✓ Version validation passed\n")
            
            # STAGE 2: Decrypt firmware
            print("[Stage 2/5] Secure Channel Decryption")
            decrypted_firmware = self.secure_channel.decrypt(
                update_package['encrypted_firmware'],
                update_package['nonce']
            )
            if decrypted_firmware is None:
                self._log_update(metadata, UpdateStatus.FAILED, "Decryption failed")
                return False
            print("✓ AES-256-GCM decryption successful\n")
            
            # STAGE 3: Verify signature
            print("[Stage 3/5] Code Signature Verification")
            signature_valid = self.ca.verify_signature(
                decrypted_firmware,
                update_package['signature']
            )
            if not signature_valid:
                self._log_update(metadata, UpdateStatus.FAILED, "Invalid signature")
                return False
            print("✓ RSA-4096 signature verified\n")
            
            # STAGE 4: Integrity check
            print("[Stage 4/5] Integrity Verification")
            calculated_checksum = hashlib.sha256(decrypted_firmware).hexdigest()
            if calculated_checksum != metadata.checksum:
                self._log_update(metadata, UpdateStatus.FAILED, "Checksum mismatch")
                return False
            print("✓ SHA-256 checksum verified\n")
            
            # STAGE 5: Secure boot preparation
            print("[Stage 5/5] Secure Boot Chain Update")
            boot_verified = self.secure_boot.verify_component(
                "FIRMWARE_UPDATE",
                f"v{metadata.version}",
                decrypted_firmware
            )
            if not boot_verified:
                self._log_update(metadata, UpdateStatus.FAILED, "Boot verification failed")
                return False
            print("✓ Boot chain verification passed\n")
            
            # Install firmware
            self.current_firmware = decrypted_firmware
            self.rollback_protection.update_version(metadata.version)
            self._log_update(metadata, UpdateStatus.COMPLETED, "Installation successful")
            
            print(f"{'='*70}")
            print(f"✓ FIRMWARE UPDATE SUCCESSFUL")
            print(f"Version: {metadata.version}")
            print(f"ECU: {metadata.ecu_target}")
            print(f"{'='*70}\n")
            
            return True
            
        except Exception as e:
            print(f"\n✗ UPDATE FAILED: {e}\n")
            self._log_update(metadata, UpdateStatus.FAILED, str(e))
            return False
    
    def _log_update(self, metadata: FirmwareMetadata, 
                   status: UpdateStatus, message: str) -> None:
        """Log update attempt for audit trail"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'ecu_id': self.ecu_id,
            'version': metadata.version,
            'status': status.value,
            'message': message
        }
        self.update_log.append(log_entry)
    
    def simulate_secure_boot_sequence(self, boot_components: List[Tuple[str, bytes]]) -> bool:
        """
        Simulate complete secure boot sequence.
        Each stage verifies the next before execution.
        """
        print(f"\n{'='*70}")
        print(f"SECURE BOOT SEQUENCE")
        print(f"{'='*70}\n")
        
        for stage, (component_name, component_data) in enumerate(boot_components, 1):
            stage_name = f"STAGE_{stage}"
            verified = self.secure_boot.verify_component(
                stage_name, component_name, component_data
            )
            if not verified:
                print(f"\n✗ BOOT FAILED at {stage_name}\n")
                return False
            time.sleep(0.1)  # Simulate boot delay
        
        print(f"\n{'='*70}")
        print(f"✓ SECURE BOOT COMPLETED")
        print(f"{'='*70}\n")
        return True
    
    def generate_security_report(self) -> Dict:
        """Generate comprehensive security status report"""
        return {
            'ecu_id': self.ecu_id,
            'security_level': self.security_level.value,
            'current_version': self.rollback_protection.get_current_version(),
            'version_counter': self.rollback_protection.version_counter,
            'update_history': self.update_log,
            'boot_chain_status': self.secure_boot.get_chain_status(),
            'encryption': 'AES-256-GCM',
            'signing': 'RSA-4096',
            'timestamp': datetime.now().isoformat()
        }


def main():
    """
    Demonstration of complete OTA security framework.
    Shows all security mechanisms in action.
    """
    print("\n" + "="*70)
    print("AUTOMOTIVE OTA SECURITY FRAMEWORK DEMONSTRATION")
    print("="*70 + "\n")
    
    # Initialize ECU with security framework
    ecu_framework = ECUSecurityFramework("ECU_POWERTRAIN_01", SecurityLevel.CRITICAL)
    
    # Create firmware version 2.0.0
    firmware_v2 = b"FIRMWARE_DATA_VERSION_2.0.0_" + os.urandom(200)
    metadata_v2 = FirmwareMetadata(
        version="2.0.0",
        timestamp=time.time(),
        ecu_target="ECU_POWERTRAIN_01",
        size=len(firmware_v2),
        checksum="",  # Will be calculated
        critical_safety=True,
        security_level="CRITICAL"
    )
    
    # Create and install update
    update_package = ecu_framework.create_update_package(firmware_v2, metadata_v2)
    ecu_framework.validate_and_install_update(update_package)
    
    # Demonstrate secure boot
    print("\n" + "="*70)
    print("SECURE BOOT CHAIN DEMONSTRATION")
    print("="*70 + "\n")
    
    boot_components = [
        ("Hardware Root of Trust", firmware_v2[:50]),
        ("Bootloader", firmware_v2[50:100]),
        ("Kernel", firmware_v2[100:150]),
        ("Application", firmware_v2[150:200])
    ]
    ecu_framework.simulate_secure_boot_sequence(boot_components)
    
    # Generate security report
    report = ecu_framework.generate_security_report()
    print("\n" + "="*70)
    print("SECURITY STATUS REPORT")
    print("="*70)
    print(json.dumps(report, indent=2, default=str))
    
    # Test rollback attack prevention
    print("\n" + "="*70)
    print("ROLLBACK ATTACK PREVENTION TEST")
    print("="*70 + "\n")
    
    old_firmware = b"FIRMWARE_VERSION_1.5.0_OLD_VULNERABLE"
    old_metadata = FirmwareMetadata(
        version="1.5.0",
        timestamp=time.time(),
        ecu_target="ECU_POWERTRAIN_01",
        size=len(old_firmware),
        checksum="",
        critical_safety=True
    )
    
    malicious_package = ecu_framework.create_update_package(old_firmware, old_metadata)
    print("\nAttempting to install older version 1.5.0...")
    ecu_framework.validate_and_install_update(malicious_package)
    
    print("\n" + "="*70)
    print("DEMONSTRATION COMPLETE")
    print("="*70 + "\n")


if __name__ == "__main__":
    main()