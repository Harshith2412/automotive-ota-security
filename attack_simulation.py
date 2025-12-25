
import hashlib
import os
import time
from typing import Dict
from ota_security_framework import (
    ECUSecurityFramework,
    SecurityLevel,
    FirmwareMetadata,
    AESGCM
)


class OTASecurityTester:
    """Comprehensive penetration testing for OTA security"""
    
    def __init__(self):
        """Initialize testing environment"""
        self.ecu = ECUSecurityFramework("ECU_TEST_01", SecurityLevel.HIGH)
        self.test_results = []
        print("\n" + "="*70)
        print("OTA SECURITY PENETRATION TESTING SUITE")
        print("="*70 + "\n")
    
    def test_mitm_attack(self) -> bool:
        """
        Test 1: Man-in-the-Middle Attack
        Attacker intercepts and modifies encrypted update package.
        Expected: Decryption failure due to tampered ciphertext.
        """
        print("\n" + "="*70)
        print("TEST 1: MAN-IN-THE-MIDDLE (MITM) ATTACK")
        print("="*70)
        print("\nScenario: Attacker intercepts OTA update and modifies data")
        print("Expected Defense: AES-256-GCM authentication fails\n")
        
        # Create legitimate update
        firmware = b"LEGITIMATE_FIRMWARE_v2.1.0" + os.urandom(100)
        metadata = FirmwareMetadata(
            version="2.1.0",
            timestamp=time.time(),
            ecu_target="ECU_TEST_01",
            size=len(firmware),
            checksum=hashlib.sha256(firmware).hexdigest(),
            critical_safety=True
        )
        
        package = self.ecu.create_update_package(firmware, metadata)
        
        # ATTACK: Modify encrypted data (MITM tampering)
        print("[ATTACK] Intercepting and modifying encrypted firmware...")
        original_encrypted = package['encrypted_firmware']
        
        # Flip bits in encrypted data
        tampered_encrypted = bytearray(original_encrypted)
        tampered_encrypted[10] ^= 0xFF  # Flip bits
        tampered_encrypted[50] ^= 0xFF
        package['encrypted_firmware'] = bytes(tampered_encrypted)
        
        print("[ATTACK] Encrypted data tampered (flipped bits at positions 10, 50)")
        print("[DEFENSE] Attempting to validate tampered package...\n")
        
        # Attempt to install tampered update
        success = self.ecu.validate_and_install_update(package)
        
        result = {
            'test': 'MITM Attack',
            'attack_type': 'Encrypted data tampering',
            'prevented': not success,
            'defense_mechanism': 'AES-256-GCM authenticated encryption'
        }
        self.test_results.append(result)
        
        status = "✓ ATTACK PREVENTED" if not success else "✗ ATTACK SUCCEEDED"
        print(f"\n{status}\n")
        
        return not success
    
    def test_firmware_tampering(self) -> bool:
        """
        Test 2: Firmware Tampering Attack
        Attacker modifies firmware content after decryption.
        Expected: Signature verification failure.
        """
        print("\n" + "="*70)
        print("TEST 2: FIRMWARE TAMPERING ATTACK")
        print("="*70)
        print("\nScenario: Attacker modifies firmware and re-signs with fake key")
        print("Expected Defense: RSA-4096 signature verification fails\n")
        
        # Create legitimate firmware
        firmware = b"LEGITIMATE_FIRMWARE_v2.2.0" + os.urandom(100)
        metadata = FirmwareMetadata(
            version="2.2.0",
            timestamp=time.time(),
            ecu_target="ECU_TEST_01",
            size=len(firmware),
            checksum=hashlib.sha256(firmware).hexdigest(),
            critical_safety=True
        )
        
        package = self.ecu.create_update_package(firmware, metadata)
        
        # ATTACK: Replace firmware with malicious version
        print("[ATTACK] Replacing legitimate firmware with malicious code...")
        malicious_firmware = b"MALICIOUS_BACKDOOR_CODE" + os.urandom(100)
        
        # Re-encrypt with malicious firmware
        encrypted_malicious, nonce = self.ecu.secure_channel.encrypt(malicious_firmware)
        package['encrypted_firmware'] = encrypted_malicious
        package['nonce'] = nonce
        
        # Attacker cannot generate valid signature without CA private key
        print("[ATTACK] Malicious firmware encrypted (signature still from original)")
        print("[DEFENSE] Attempting to validate tampered package...\n")
        
        # Attempt to install malicious update
        success = self.ecu.validate_and_install_update(package)
        
        result = {
            'test': 'Firmware Tampering',
            'attack_type': 'Malicious firmware substitution',
            'prevented': not success,
            'defense_mechanism': 'RSA-4096 code signing verification'
        }
        self.test_results.append(result)
        
        status = "✓ ATTACK PREVENTED" if not success else "✗ ATTACK SUCCEEDED"
        print(f"\n{status}\n")
        
        return not success
    
    def test_rollback_attack(self) -> bool:
        """
        Test 3: Rollback/Downgrade Attack
        Attacker forces installation of older vulnerable firmware.
        Expected: Monotonic counter prevents downgrade.
        """
        print("\n" + "="*70)
        print("TEST 3: ROLLBACK/DOWNGRADE ATTACK")
        print("="*70)
        print("\nScenario: Attacker attempts to install older vulnerable firmware")
        print("Expected Defense: Monotonic version counter prevents downgrade\n")
        
        # First, install a newer version
        print("[SETUP] Installing current firmware v2.5.0...")
        current_firmware = b"CURRENT_FIRMWARE_v2.5.0" + os.urandom(100)
        current_metadata = FirmwareMetadata(
            version="2.5.0",
            timestamp=time.time(),
            ecu_target="ECU_TEST_01",
            size=len(current_firmware),
            checksum=hashlib.sha256(current_firmware).hexdigest(),
            critical_safety=True
        )
        
        current_package = self.ecu.create_update_package(current_firmware, current_metadata)
        self.ecu.validate_and_install_update(current_package)
        
        # ATTACK: Try to install older vulnerable version
        print("\n[ATTACK] Attempting to downgrade to vulnerable v1.8.0...")
        old_firmware = b"OLD_VULNERABLE_v1.8.0_WITH_EXPLOIT" + os.urandom(100)
        old_metadata = FirmwareMetadata(
            version="1.8.0",
            timestamp=time.time(),
            ecu_target="ECU_TEST_01",
            size=len(old_firmware),
            checksum=hashlib.sha256(old_firmware).hexdigest(),
            critical_safety=True
        )
        
        old_package = self.ecu.create_update_package(old_firmware, old_metadata)
        
        print("[ATTACK] Old firmware properly signed and encrypted")
        print("[DEFENSE] Attempting to validate downgrade package...\n")
        
        # Attempt rollback
        success = self.ecu.validate_and_install_update(old_package)
        
        result = {
            'test': 'Rollback Attack',
            'attack_type': 'Version downgrade to vulnerable firmware',
            'prevented': not success,
            'defense_mechanism': 'Monotonic version counter'
        }
        self.test_results.append(result)
        
        status = "✓ ATTACK PREVENTED" if not success else "✗ ATTACK SUCCEEDED"
        print(f"\n{status}\n")
        
        return not success
    
    def test_unauthorized_update(self) -> bool:
        """
        Test 4: Unauthorized Update Attack
        Attacker creates update without valid CA signature.
        Expected: Signature verification failure.
        """
        print("\n" + "="*70)
        print("TEST 4: UNAUTHORIZED UPDATE ATTACK")
        print("="*70)
        print("\nScenario: Attacker creates fake update without CA private key")
        print("Expected Defense: RSA signature verification fails\n")
        
        # Create unauthorized firmware
        print("[ATTACK] Creating unauthorized firmware update...")
        unauthorized_firmware = b"UNAUTHORIZED_UPDATE_v2.6.0" + os.urandom(100)
        metadata = FirmwareMetadata(
            version="2.6.0",
            timestamp=time.time(),
            ecu_target="ECU_TEST_01",
            size=len(unauthorized_firmware),
            checksum=hashlib.sha256(unauthorized_firmware).hexdigest(),
            critical_safety=True
        )
        
        # Attacker encrypts but cannot create valid signature
        encrypted_data, nonce = self.ecu.secure_channel.encrypt(unauthorized_firmware)
        
        # Generate fake signature (just random bytes)
        fake_signature = os.urandom(512)  # RSA-4096 produces 512-byte signatures
        
        fake_package = {
            'metadata': {
                'version': metadata.version,
                'timestamp': metadata.timestamp,
                'ecu_target': metadata.ecu_target,
                'size': metadata.size,
                'checksum': metadata.checksum,
                'critical_safety': metadata.critical_safety,
                'security_level': metadata.security_level,
                'dependencies': []
            },
            'encrypted_firmware': encrypted_data,
            'nonce': nonce,
            'signature': fake_signature,
            'package_timestamp': time.time()
        }
        
        print("[ATTACK] Unauthorized package created with fake signature")
        print("[DEFENSE] Attempting to validate unauthorized package...\n")
        
        # Attempt to install
        success = self.ecu.validate_and_install_update(fake_package)
        
        result = {
            'test': 'Unauthorized Update',
            'attack_type': 'Fake firmware without valid CA signature',
            'prevented': not success,
            'defense_mechanism': 'Public key signature verification'
        }
        self.test_results.append(result)
        
        status = "✓ ATTACK PREVENTED" if not success else "✗ ATTACK SUCCEEDED"
        print(f"\n{status}\n")
        
        return not success
    
    def run_all_tests(self) -> Dict:
        """Execute complete penetration testing suite"""
        print("Starting comprehensive security testing...\n")
        
        tests = [
            self.test_mitm_attack,
            self.test_firmware_tampering,
            self.test_rollback_attack,
            self.test_unauthorized_update
        ]
        
        results = []
        for test in tests:
            try:
                prevented = test()
                results.append(prevented)
            except Exception as e:
                print(f"Test error: {e}")
                results.append(False)
        
        return self.generate_report(results)
    
    def generate_report(self, results: list) -> Dict:
        """Generate comprehensive test report"""
        print("\n" + "="*70)
        print("PENETRATION TESTING RESULTS SUMMARY")
        print("="*70 + "\n")
        
        total_tests = len(results)
        successful_defenses = sum(results)
        prevention_rate = (successful_defenses / total_tests) * 100
        
        print(f"Total Tests Run: {total_tests}")
        print(f"Attacks Prevented: {successful_defenses}")
        print(f"Attacks Succeeded: {total_tests - successful_defenses}")
        print(f"Prevention Rate: {prevention_rate:.1f}%\n")
        
        print("Detailed Results:")
        print("-" * 70)
        
        for i, result in enumerate(self.test_results, 1):
            status = "✓ PREVENTED" if result['prevented'] else "✗ FAILED"
            print(f"\n{i}. {result['test']}")
            print(f"   Attack Type: {result['attack_type']}")
            print(f"   Defense: {result['defense_mechanism']}")
            print(f"   Status: {status}")
        
        print("\n" + "="*70)
        
        if prevention_rate == 100:
            print("✓ ALL SECURITY TESTS PASSED")
            print("System successfully defended against all attack scenarios")
        elif prevention_rate >= 75:
            print("⚠ MOST SECURITY TESTS PASSED")
            print("System needs improvement in some areas")
        else:
            print("✗ CRITICAL SECURITY VULNERABILITIES DETECTED")
            print("Immediate security improvements required")
        
        print("="*70 + "\n")
        
        report = {
            'total_tests': total_tests,
            'successful_defenses': successful_defenses,
            'prevention_rate': prevention_rate,
            'test_details': self.test_results,
            'timestamp': time.time()
        }
        
        return report


def main():
    """Run complete penetration testing suite"""
    tester = OTASecurityTester()
    report = tester.run_all_tests()
    
    # Print final summary
    print("\n" + "="*70)
    print("TESTING COMPLETE")
    print("="*70)
    print(f"\nFinal Security Rating: {report['prevention_rate']:.1f}%")
    print(f"Framework Status: {'PRODUCTION READY' if report['prevention_rate'] == 100 else 'NEEDS IMPROVEMENT'}")
    print("\n")


if __name__ == "__main__":
    main()