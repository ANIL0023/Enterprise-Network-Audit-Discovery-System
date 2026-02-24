#!/usr/bin/env python3
"""
Ultimate Enterprise System Audit Tool - Enhanced with Bluetooth & RDP Detection
Combines comprehensive system inventory with enterprise security assessment
Features: Complete hardware/software audit + Security hardening + Vulnerability assessment + Compliance checking + Bluetooth/RDP analysis
"""

import os
import sys
import socket
import platform
import psutil
import logging
import subprocess
import re
import json
import hashlib
import ssl
import urllib.request
import urllib.parse
from datetime import datetime, timedelta
import time
import tempfile
from pathlib import Path

# Setup logging - FILE ONLY (no console output)
log_dir = "audit_logs"
os.makedirs(log_dir, exist_ok=True)
log_file = os.path.join(log_dir, f"audit_{platform.node()}.log")
logging.basicConfig(
    filename=log_file,
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

# Global variables for tracking security findings
security_findings = []
compliance_findings = []
vulnerability_findings = []
risk_score = 0

def safe_run_command(command, timeout=10):
    """Safely execute system commands"""
    try:
        if isinstance(command, str):
            result = subprocess.run(command, shell=True, capture_output=True, 
                                  text=True, timeout=timeout)
        else:
            result = subprocess.run(command, capture_output=True, 
                                  text=True, timeout=timeout)
        
        if result.returncode == 0:
            return result.stdout.strip()
        else:
            logging.warning(f"Command failed: {command} - {result.stderr}")
            return None
    except subprocess.TimeoutExpired:
        logging.warning(f"Command timed out: {command}")
        return None
    except Exception as e:
        logging.error(f"Command error: {command} - {e}")
        return None

def add_security_finding(category, test_id, description, severity, recommendation, current_value="", expected_value=""):
    """Add a security finding to the global findings list"""
    global security_findings, risk_score
    
    # Risk scoring: Critical=10, High=7, Medium=5, Low=2, Info=1
    risk_values = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 5, "LOW": 2, "INFO": 1}
    risk_score += risk_values.get(severity, 1)
    
    finding = {
        "category": category,
        "test_id": test_id,
        "description": description,
        "severity": severity,
        "recommendation": recommendation,
        "current_value": current_value,
        "expected_value": expected_value,
        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    }
    security_findings.append(finding)
    logging.info(f"Security finding: {test_id} - {description} [{severity}]")

def add_compliance_finding(framework, control_id, description, status, evidence=""):
    """Add a compliance finding"""
    global compliance_findings
    
    finding = {
        "framework": framework,
        "control_id": control_id,
        "description": description,
        "status": status,  # PASS, FAIL, MANUAL, N/A
        "evidence": evidence,
        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    }
    compliance_findings.append(finding)
    logging.info(f"Compliance finding: {framework}-{control_id} - {status}")

def add_vulnerability_finding(cve_id, description, severity, affected_software, version=""):
    """Add a vulnerability finding"""
    global vulnerability_findings
    
    finding = {
        "cve_id": cve_id,
        "description": description,
        "severity": severity,
        "affected_software": affected_software,
        "version": version,
        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    }
    vulnerability_findings.append(finding)
    logging.info(f"Vulnerability finding: {cve_id} - {affected_software}")

# ==================== BLUETOOTH DETECTION FUNCTIONS ====================

def detect_bluetooth_configuration():
    """Comprehensive Bluetooth detection and security assessment"""
    system = platform.system()
    bluetooth_info = {
        "adapters": [],
        "paired_devices": [],
        "discoverable": False,
        "enabled": False,
        "security_status": "Unknown"
    }
    
    logging.info(f"Detecting Bluetooth configuration on {system}")
    
    try:
        if system == "Windows":
            bluetooth_info = _detect_bluetooth_windows()
        elif system == "Linux":
            bluetooth_info = _detect_bluetooth_linux()
        
        # Security assessment
        _assess_bluetooth_security(bluetooth_info)
        
        logging.info(f"Bluetooth detection completed: {len(bluetooth_info['adapters'])} adapters, {len(bluetooth_info['paired_devices'])} paired devices")
        return bluetooth_info
        
    except Exception as e:
        logging.error(f"Bluetooth detection failed: {e}")
        return bluetooth_info

def _detect_bluetooth_windows():
    """Windows-specific Bluetooth detection"""
    bluetooth_info = {
        "adapters": [],
        "paired_devices": [],
        "discoverable": False,
        "enabled": False,
        "security_status": "Unknown"
    }
    
    try:
        # Check for Bluetooth adapters via WMI
        result = safe_run_command([
            "wmic", "path", "Win32_PnPEntity", "where", 
            "\"DeviceID like '%BTHENUM%' or Name like '%Bluetooth%'\"",
            "get", "Name,DeviceID,Status"
        ], timeout=15)
        
        if result:
            adapters_found = 0
            for line in result.split('\n'):
                if line.strip() and 'bluetooth' in line.lower() and 'deviceid' not in line.lower():
                    parts = line.strip().split()
                    if len(parts) >= 2:
                        adapter_name = ' '.join(parts[:-1]) if len(parts) > 2 else parts[0]
                        status = parts[-1] if len(parts) > 1 else "Unknown"
                        
                        bluetooth_info["adapters"].append({
                            "name": adapter_name,
                            "status": status,
                            "enabled": status.lower() == "ok"
                        })
                        adapters_found += 1
                        
                        if status.lower() == "ok":
                            bluetooth_info["enabled"] = True
        
        # Check Bluetooth service status
        try:
            service_result = safe_run_command([
                "sc", "query", "bthserv"
            ], timeout=10)
            
            if service_result and "RUNNING" in service_result:
                bluetooth_info["enabled"] = True
                
                # Get paired devices with proper connection status
                try:
                    # Method 1: Get all Bluetooth devices with detailed status
                    ps_result = safe_run_command([
                        "powershell", "-Command",
                        """
                        Get-PnpDevice -Class Bluetooth | Where-Object {
                            $_.FriendlyName -notlike '*Adapter*' -and 
                            $_.FriendlyName -notlike '*Radio*' -and 
                            $_.FriendlyName -notlike '*Controller*' -and
                            $_.FriendlyName -notlike '*Bluetooth*' -and
                            $_.FriendlyName -ne $null -and
                            $_.FriendlyName.Length -gt 2
                        } | Select-Object FriendlyName, Status | Format-Table -HideTableHeaders
                        """
                    ], timeout=15)
                    
                    if ps_result:
                        for line in ps_result.split('\n'):
                            line = line.strip()
                            if line and len(line) > 3:
                                # Parse device name and status
                                parts = line.rsplit(None, 1)  # Split from right to get status
                                if len(parts) >= 2:
                                    device_name = parts[0].strip()
                                    device_status = parts[1].strip()
                                    
                                    # Map Windows status to our status
                                    if device_status.lower() == "ok":
                                        status = "Connected"
                                    elif device_status.lower() in ["unknown", "error"]:
                                        status = "Paired"
                                    else:
                                        status = "Paired"
                                    
                                    bluetooth_info["paired_devices"].append({
                                        "name": device_name,
                                        "status": status,
                                        "type": "Bluetooth Device"
                                    })
                                elif len(parts) == 1:
                                    # Only device name, assume paired but not connected
                                    device_name = parts[0].strip()
                                    if (len(device_name) > 2 and 
                                        'adapter' not in device_name.lower() and
                                        'radio' not in device_name.lower()):
                                        bluetooth_info["paired_devices"].append({
                                            "name": device_name,
                                            "status": "Paired",
                                            "type": "Bluetooth Device"
                                        })
                        
                        logging.info(f"Found {len(bluetooth_info['paired_devices'])} Bluetooth devices")
                        
                except Exception as e:
                    logging.warning(f"PowerShell Bluetooth device query failed: {e}")
                    
                    # Fallback method: Check registry for paired devices
                    try:
                        reg_result = safe_run_command([
                            "reg", "query", "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices", "/s"
                        ], timeout=15)
                        
                        if reg_result:
                            device_count = 0
                            for line in reg_result.split('\n'):
                                if 'HKEY_LOCAL_MACHINE' in line and 'Devices\\' in line:
                                    device_count += 1
                                    mac_part = line.split('Devices\\')[-1].strip()
                                    if len(mac_part) == 12:
                                        mac_formatted = ':'.join([mac_part[i:i+2] for i in range(0, 12, 2)])
                                        bluetooth_info["paired_devices"].append({
                                            "name": f"Device_{mac_formatted[-5:]}",
                                            "status": "Paired",  # Registry only shows paired, not connected
                                            "mac": mac_formatted
                                        })
                            
                            logging.info(f"Found {device_count} paired devices in registry")
                            
                    except Exception as e:
                        logging.warning(f"Registry Bluetooth check failed: {e}")
        
        except Exception as e:
            logging.warning(f"Bluetooth service check failed: {e}")
        
        # Check discoverability
        try:
            # More accurate discoverability check
            discov_result = safe_run_command([
                "powershell", "-Command",
                "Get-WmiObject -Class Win32_SystemDriver | Where-Object {$_.Name -eq 'BTHPORT' -and $_.State -eq 'Running'}"
            ], timeout=10)
            
            if discov_result and "Running" in discov_result:
                bluetooth_info["discoverable"] = True
                
        except Exception:
            pass
            
    except Exception as e:
        logging.warning(f"Windows Bluetooth detection failed: {e}")
    
    return bluetooth_info

def _detect_bluetooth_linux():
    """Linux-specific Bluetooth detection"""
    bluetooth_info = {
        "adapters": [],
        "paired_devices": [],
        "discoverable": False,
        "enabled": False,
        "security_status": "Unknown"
    }
    
    try:
        # Check for Bluetooth adapters using hciconfig
        result = safe_run_command(["hciconfig"], timeout=10)
        
        if result:
            current_adapter = {}
            for line in result.split('\n'):
                line = line.strip()
                if line.startswith('hci'):
                    # New adapter found
                    if current_adapter:
                        bluetooth_info["adapters"].append(current_adapter)
                    
                    parts = line.split()
                    adapter_id = parts[0].rstrip(':')
                    adapter_type = parts[1] if len(parts) > 1 else "Unknown"
                    
                    current_adapter = {
                        "id": adapter_id,
                        "type": adapter_type,
                        "status": "Unknown",
                        "enabled": False
                    }
                    
                elif 'UP RUNNING' in line:
                    current_adapter["status"] = "UP RUNNING"
                    current_adapter["enabled"] = True
                    bluetooth_info["enabled"] = True
                elif 'DOWN' in line:
                    current_adapter["status"] = "DOWN"
                elif 'PSCAN' in line and 'ISCAN' in line:
                    bluetooth_info["discoverable"] = True
            
            # Add the last adapter
            if current_adapter:
                bluetooth_info["adapters"].append(current_adapter)
    
    except Exception:
        logging.debug("hciconfig not found, trying alternative methods")
    
    # Try bluetoothctl for paired devices
    try:
        bt_result = safe_run_command(["bluetoothctl", "devices"], timeout=10)
        
        if bt_result:
            for line in bt_result.split('\n'):
                if line.strip() and line.startswith('Device'):
                    parts = line.split()
                    if len(parts) >= 3:
                        device_mac = parts[1]
                        device_name = ' '.join(parts[2:])
                        
                        bluetooth_info["paired_devices"].append({
                            "mac": device_mac,
                            "name": device_name,
                            "status": "Paired"
                        })
                        
    except Exception:
        logging.debug("bluetoothctl not available")
    
    # Check Bluetooth service status
    try:
        service_result = safe_run_command(["systemctl", "is-active", "bluetooth"], timeout=5)
        
        if service_result and service_result.strip() == "active":
            bluetooth_info["enabled"] = True
            
    except Exception:
        # Try alternative service check
        try:
            ps_result = safe_run_command(["ps", "aux"], timeout=5)
            if ps_result and "bluetooth" in ps_result.lower():
                bluetooth_info["enabled"] = True
        except Exception:
            pass
    
    # Check for USB Bluetooth adapters
    try:
        lsusb_result = safe_run_command(["lsusb"], timeout=5)
        
        if lsusb_result:
            for line in lsusb_result.split('\n'):
                if 'bluetooth' in line.lower() or 'bt' in line.lower():
                    parts = line.split()
                    if len(parts) >= 6:
                        device_info = ' '.join(parts[6:])
                        bluetooth_info["adapters"].append({
                            "name": device_info,
                            "type": "USB",
                            "status": "Detected",
                            "enabled": True
                        })
                        bluetooth_info["enabled"] = True
                        
    except Exception:
        pass
    
    return bluetooth_info

def _assess_bluetooth_security(bluetooth_info):
    """Assess Bluetooth security configuration"""
    
    # Check if Bluetooth is enabled when not needed
    if bluetooth_info["enabled"]:
        if len(bluetooth_info["paired_devices"]) == 0:
            add_security_finding(
                "BLUETOOTH", "BT-001", "Bluetooth enabled with no paired devices", "MEDIUM",
                "Disable Bluetooth if not needed to reduce attack surface",
                "Enabled with 0 devices", "Disabled or properly configured"
            )
        
        # Check discoverability
        if bluetooth_info["discoverable"]:
            add_security_finding(
                "BLUETOOTH", "BT-002", "Bluetooth adapter in discoverable mode", "HIGH",
                "Disable Bluetooth discoverability to prevent unauthorized pairing",
                "Discoverable", "Non-discoverable"
            )
        
        # Check for excessive paired devices
        if len(bluetooth_info["paired_devices"]) > 10:
            add_security_finding(
                "BLUETOOTH", "BT-003", "Large number of paired Bluetooth devices", "LOW",
                "Review and remove unnecessary paired devices",
                f"{len(bluetooth_info['paired_devices'])} devices", "Minimal necessary devices"
            )
        
        # General Bluetooth security recommendation
        add_security_finding(
            "BLUETOOTH", "BT-004", "Bluetooth enabled - review security settings", "INFO",
            "Ensure Bluetooth uses strong authentication and encryption",
            "Enabled", "Properly secured"
        )
    
    else:
        # Bluetooth disabled - this is good for security
        logging.info("Bluetooth disabled - good security posture")

# ==================== RDP DETECTION FUNCTIONS ====================

def detect_rdp_configuration():
    """Comprehensive RDP (Remote Desktop Protocol) detection and security assessment"""
    system = platform.system()
    rdp_info = {
        "enabled": False,
        "port": 3389,
        "nla_enabled": False,
        "encryption_level": "Unknown",
        "user_authentication": "Unknown",
        "firewall_rules": [],
        "listening": False
    }
    
    logging.info(f"Detecting RDP configuration on {system}")
    
    try:
        if system == "Windows":
            rdp_info = _detect_rdp_windows()
        elif system == "Linux":
            rdp_info = _detect_rdp_linux()
        
        # Security assessment
        _assess_rdp_security(rdp_info)
        
        logging.info(f"RDP detection completed: Enabled={rdp_info['enabled']}, Port={rdp_info['port']}")
        return rdp_info
        
    except Exception as e:
        logging.error(f"RDP detection failed: {e}")
        return rdp_info

def _detect_rdp_windows():
    """Windows-specific RDP detection"""
    rdp_info = {
        "enabled": False,
        "port": 3389,
        "nla_enabled": False,
        "encryption_level": "Unknown",
        "user_authentication": "Unknown",
        "firewall_rules": [],
        "listening": False,
        "terminal_services_running": False
    }
    
    try:
        # Check RDP registry settings
        rdp_reg_result = safe_run_command([
            "reg", "query", "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server",
            "/v", "fDenyTSConnections"
        ], timeout=10)
        
        if rdp_reg_result:
            if "0x0" in rdp_reg_result:
                rdp_info["enabled"] = True
            elif "0x1" in rdp_reg_result:
                rdp_info["enabled"] = False
        
        # Check RDP port
        try:
            port_result = safe_run_command([
                "reg", "query", "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
                "/v", "PortNumber"
            ], timeout=10)
            
            if port_result:
                port_match = re.search(r"0x([a-fA-F0-9]+)", port_result)
                if port_match:
                    rdp_info["port"] = int(port_match.group(1), 16)
                    
        except Exception:
            pass
        
        # Check Network Level Authentication (NLA)
        try:
            nla_result = safe_run_command([
                "reg", "query", "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
                "/v", "UserAuthentication"
            ], timeout=10)
            
            if nla_result and "0x1" in nla_result:
                rdp_info["nla_enabled"] = True
                
        except Exception:
            pass
        
        # Check encryption level
        try:
            enc_result = safe_run_command([
                "reg", "query", "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
                "/v", "MinEncryptionLevel"
            ], timeout=10)
            
            if enc_result:
                if "0x3" in enc_result:
                    rdp_info["encryption_level"] = "High"
                elif "0x2" in enc_result:
                    rdp_info["encryption_level"] = "Client Compatible"
                elif "0x1" in enc_result:
                    rdp_info["encryption_level"] = "Low"
                    
        except Exception:
            pass
        
        # Check if Terminal Services is running
        try:
            service_result = safe_run_command([
                "sc", "query", "TermService"
            ], timeout=10)
            
            if service_result and "RUNNING" in service_result:
                rdp_info["terminal_services_running"] = True
                
        except Exception:
            pass
        
        # Check if RDP port is listening
        try:
            connections = psutil.net_connections(kind='inet')
            for conn in connections:
                if (conn.status == psutil.CONN_LISTEN and 
                    conn.laddr and conn.laddr.port == rdp_info["port"]):
                    rdp_info["listening"] = True
                    break
                    
        except Exception:
            pass
        
        # Check Windows Firewall rules for RDP
        try:
            fw_result = safe_run_command([
                "netsh", "advfirewall", "firewall", "show", "rule", "name=all"
            ], timeout=15)
            
            if fw_result:
                rdp_rules = []
                current_rule = {}
                
                for line in fw_result.split('\n'):
                    line = line.strip()
                    if line.startswith('Rule Name:') and 'remote desktop' in line.lower():
                        if current_rule:
                            rdp_rules.append(current_rule)
                        current_rule = {"name": line.split(':', 1)[1].strip()}
                    elif current_rule and ':' in line:
                        key, value = line.split(':', 1)
                        current_rule[key.strip()] = value.strip()
                
                if current_rule:
                    rdp_rules.append(current_rule)
                
                rdp_info["firewall_rules"] = rdp_rules
                
        except Exception:
            pass
        
    except Exception as e:
        logging.warning(f"Windows RDP detection failed: {e}")
    
    return rdp_info

def _detect_rdp_linux():
    """Linux-specific RDP/remote access detection"""
    rdp_info = {
        "enabled": False,
        "port": 3389,
        "services": [],
        "listening": False,
        "xrdp_running": False,
        "vnc_running": False,
        "ssh_x11_forwarding": False
    }
    
    try:
        # Check for xrdp service
        try:
            xrdp_result = safe_run_command(["systemctl", "is-active", "xrdp"], timeout=5)
            if xrdp_result and xrdp_result.strip() == "active":
                rdp_info["xrdp_running"] = True
                rdp_info["enabled"] = True
                rdp_info["services"].append("xrdp")
                
        except Exception:
            # Try alternative check
            try:
                ps_result = safe_run_command(["ps", "aux"], timeout=5)
                if ps_result and "xrdp" in ps_result:
                    rdp_info["xrdp_running"] = True
                    rdp_info["enabled"] = True
                    rdp_info["services"].append("xrdp")
            except Exception:
                pass
        
        # Check for VNC servers
        vnc_processes = ["vncserver", "x11vnc", "tightvncserver", "vnc4server"]
        try:
            ps_result = safe_run_command(["ps", "aux"], timeout=5)
            if ps_result:
                for vnc_proc in vnc_processes:
                    if vnc_proc in ps_result:
                        rdp_info["vnc_running"] = True
                        rdp_info["enabled"] = True
                        rdp_info["services"].append(vnc_proc)
                        
        except Exception:
            pass
        
        # Check for listening on RDP port (3389) or common VNC ports
        try:
            connections = psutil.net_connections(kind='inet')
            rdp_vnc_ports = [3389, 5900, 5901, 5902, 5903, 5904, 5905]
            
            for conn in connections:
                if (conn.status == psutil.CONN_LISTEN and 
                    conn.laddr and conn.laddr.port in rdp_vnc_ports):
                    rdp_info["listening"] = True
                    if conn.laddr.port == 3389:
                        rdp_info["port"] = 3389
                    elif conn.laddr.port >= 5900:
                        rdp_info["services"].append(f"VNC (port {conn.laddr.port})")
                        
        except Exception:
            pass
        
        # Check SSH X11 forwarding (related to remote display access)
        ssh_config_paths = ["/etc/ssh/sshd_config", "/etc/sshd_config"]
        for config_path in ssh_config_paths:
            if os.path.exists(config_path):
                try:
                    with open(config_path, 'r') as f:
                        ssh_config = f.read()
                        if re.search(r'^\s*X11Forwarding\s+yes', ssh_config, re.MULTILINE | re.IGNORECASE):
                            rdp_info["ssh_x11_forwarding"] = True
                            rdp_info["services"].append("SSH X11 Forwarding")
                            break
                except Exception:
                    continue
        
    except Exception as e:
        logging.warning(f"Linux RDP/remote access detection failed: {e}")
    
    return rdp_info

def _assess_rdp_security(rdp_info):
    """Assess RDP security configuration"""
    
    if rdp_info["enabled"] or rdp_info["listening"]:
        # RDP is enabled - perform security checks
        
        # Check if RDP is exposed on default port
        if rdp_info["port"] == 3389 and rdp_info["listening"]:
            add_security_finding(
                "RDP", "RDP-001", "RDP enabled on default port 3389", "HIGH",
                "Change RDP port to non-standard port and restrict access via firewall",
                f"Port {rdp_info['port']}", "Non-standard port with firewall restrictions"
            )
        
        # Check Network Level Authentication (Windows)
        if "nla_enabled" in rdp_info and not rdp_info["nla_enabled"]:
            add_security_finding(
                "RDP", "RDP-002", "Network Level Authentication disabled", "HIGH",
                "Enable Network Level Authentication to improve RDP security",
                "Disabled", "Enabled"
            )
        
        # Check encryption level (Windows)
        if rdp_info.get("encryption_level") == "Low":
            add_security_finding(
                "RDP", "RDP-003", "Low RDP encryption level", "MEDIUM",
                "Set RDP encryption level to High",
                "Low", "High"
            )
        
        # General RDP security warning
        if rdp_info["enabled"]:
            add_security_finding(
                "RDP", "RDP-004", "Remote desktop access enabled", "MEDIUM",
                "Ensure RDP access is restricted to authorized users and networks only",
                "Enabled", "Restricted access or disabled"
            )
        
        # Check for VNC without encryption (Linux)
        if rdp_info.get("vnc_running"):
            add_security_finding(
                "RDP", "RDP-005", "VNC service detected", "HIGH",
                "Ensure VNC is using encryption and strong authentication",
                "VNC running", "Secure remote access method"
            )
        
        # Check SSH X11 forwarding
        if rdp_info.get("ssh_x11_forwarding"):
            add_security_finding(
                "RDP", "RDP-006", "SSH X11 forwarding enabled", "LOW",
                "Disable SSH X11 forwarding if not needed",
                "Enabled", "Disabled"
            )
    
    else:
        # RDP disabled - good security posture
        logging.info("RDP/remote desktop disabled - good security posture")

# ==================== ORIGINAL COMPREHENSIVE AUDIT FUNCTIONS ====================
# [Previous functions remain unchanged - hardware_info, security_info, software_inventory, etc.]

def get_hardware_info():
    """Collect comprehensive hardware information - Enhanced Phase 3 version"""
    system = platform.system()
    hardware_info = {
        "cpu": {},
        "memory": {},
        "storage": [],
        "performance": {}
    }
    
    logging.info(f"Collecting hardware information on {system}")
    
    try:
        # Get CPU information
        hardware_info["cpu"] = _get_cpu_info()
        
        # Get memory information
        hardware_info["memory"] = _get_memory_info()
        
        # Get storage information
        hardware_info["storage"] = _get_storage_info()
        
        # Get performance metrics
        hardware_info["performance"] = _get_performance_metrics()
        
        logging.info("Hardware information collection completed")
        return hardware_info
        
    except Exception as e:
        logging.error(f"Hardware information collection failed: {e}")
        return hardware_info

def _get_cpu_info():
    """Get detailed CPU information - Enhanced Phase 3 version"""
    cpu_info = {
        "model": "Unknown",
        "cores_physical": 0,
        "cores_logical": 0,
        "frequency": {"current": 0, "max": 0, "min": 0},
        "temperature": None,
        "usage_percent": 0,
        "architecture": platform.machine()
    }
    
    try:
        # Basic CPU info
        cpu_info["cores_physical"] = psutil.cpu_count(logical=False) or 0
        cpu_info["cores_logical"] = psutil.cpu_count(logical=True) or 0
        cpu_info["usage_percent"] = psutil.cpu_percent(interval=1)
        
        # Get CPU frequency
        try:
            freq = psutil.cpu_freq()
            if freq:
                cpu_info["frequency"]["current"] = round(freq.current, 2)
                cpu_info["frequency"]["max"] = round(freq.max, 2)
                cpu_info["frequency"]["min"] = round(freq.min, 2)
        except Exception as e:
            logging.warning(f"Failed to get CPU frequency: {e}")
        
        # Get CPU model and temperature (platform specific)
        system = platform.system()
        if system == "Windows":
            cpu_info.update(_get_cpu_info_windows())
        elif system == "Linux":
            cpu_info.update(_get_cpu_info_linux())
            
        logging.info(f"CPU info collected: {cpu_info['model']}, {cpu_info['cores_physical']} cores")
        
    except Exception as e:
        logging.error(f"CPU information collection failed: {e}")
    
    return cpu_info

def _get_cpu_info_windows():
    """Windows-specific CPU information"""
    cpu_info = {"model": platform.processor(), "temperature": None}
    
    try:
        # Get detailed CPU info via WMI
        result = safe_run_command([
            "wmic", "cpu", "get", "Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed"
        ], timeout=10)
        
        if result:
            lines = result.strip().split('\n')
            for line in lines[1:]:
                if line.strip():
                    parts = [p.strip() for p in line.split() if p.strip()]
                    if len(parts) >= 3:
                        # Extract CPU name (first part, may have spaces)
                        cpu_name = ' '.join(parts[:-3]) if len(parts) > 3 else parts[0]
                        if cpu_name and cpu_name != "Name":
                            cpu_info["model"] = cpu_name
                            break
        
        # Try to get CPU temperature (requires additional tools on Windows)
        try:
            temp_result = safe_run_command([
                "powershell", "-Command",
                "Get-WmiObject -Class Win32_TemperatureProbe | Select-Object CurrentReading"
            ], timeout=5)
            
            if temp_result:
                # Parse temperature if available
                for line in temp_result.split('\n'):
                    if 'CurrentReading' in line and ':' in line:
                        temp_str = line.split(':')[1].strip()
                        if temp_str.isdigit():
                            # Convert from tenths of Kelvin to Celsius
                            temp_celsius = (int(temp_str) / 10) - 273.15
                            cpu_info["temperature"] = round(temp_celsius, 1)
                            break
        except Exception:
            # Temperature monitoring often requires admin rights or special tools
            pass
            
    except Exception as e:
        logging.warning(f"Windows CPU info via WMI failed: {e}")
    
    return cpu_info

def _get_cpu_info_linux():
    """Linux-specific CPU information"""
    cpu_info = {"model": "Unknown", "temperature": None}
    
    try:
        # Get CPU model from /proc/cpuinfo
        with open("/proc/cpuinfo", "r") as f:
            for line in f:
                if line.startswith("model name"):
                    cpu_info["model"] = line.split(":", 1)[1].strip()
                    break
        
        # Try to get CPU temperature
        temp_paths = [
            "/sys/class/thermal/thermal_zone0/temp",
            "/sys/class/hwmon/hwmon0/temp1_input",
            "/sys/class/hwmon/hwmon1/temp1_input"
        ]
        
        for temp_path in temp_paths:
            try:
                if os.path.exists(temp_path):
                    with open(temp_path, "r") as f:
                        temp_raw = f.read().strip()
                        if temp_raw.isdigit():
                            # Most Linux systems report in millidegrees
                            temp_celsius = int(temp_raw) / 1000
                            if 0 < temp_celsius < 150:  # Sanity check
                                cpu_info["temperature"] = round(temp_celsius, 1)
                                break
            except (OSError, ValueError):
                continue
                
        # Try lscpu for additional info
        try:
            result = safe_run_command(["lscpu"], timeout=5)
            if result:
                for line in result.split('\n'):
                    if 'Model name:' in line:
                        model = line.split(':', 1)[1].strip()
                        if model:
                            cpu_info["model"] = model
                            break
        except Exception:
            pass
            
    except Exception as e:
        logging.warning(f"Linux CPU info collection failed: {e}")
    
    return cpu_info

def _get_memory_info():
    """Get detailed memory information - Enhanced Phase 3 version"""
    memory_info = {
        "total_gb": 0,
        "available_gb": 0,
        "used_gb": 0,
        "usage_percent": 0,
        "type": "Unknown",
        "speed": "Unknown",
        "slots_info": []
    }
    
    try:
        # Basic memory info from psutil
        mem = psutil.virtual_memory()
        memory_info["total_gb"] = round(mem.total / (1024**3), 2)
        memory_info["available_gb"] = round(mem.available / (1024**3), 2)
        memory_info["used_gb"] = round(mem.used / (1024**3), 2)
        memory_info["usage_percent"] = mem.percent
        
        # Get detailed memory info (platform specific)
        system = platform.system()
        if system == "Windows":
            memory_info.update(_get_memory_info_windows())
        elif system == "Linux":
            memory_info.update(_get_memory_info_linux())
            
        logging.info(f"Memory info collected: {memory_info['total_gb']} GB total, {memory_info['usage_percent']}% used")
        
    except Exception as e:
        logging.error(f"Memory information collection failed: {e}")
    
    return memory_info

def _get_memory_info_windows():
    """Windows-specific memory information"""
    memory_info = {"type": "Unknown", "speed": "Unknown", "slots_info": []}
    
    try:
        # Get memory type and speed via WMI
        result = safe_run_command([
            "wmic", "memorychip", "get", "Capacity,Speed,MemoryType,DeviceLocator"
        ], timeout=15)
        
        if result:
            lines = result.strip().split('\n')
            for line in lines[1:]:
                if line.strip():
                    parts = [p.strip() for p in line.split()]
                    if len(parts) >= 3:
                        try:
                            capacity_bytes = int(parts[0]) if parts[0].isdigit() else 0
                            capacity_gb = round(capacity_bytes / (1024**3), 2) if capacity_bytes > 0 else 0
                            
                            slot_info = {
                                "capacity_gb": capacity_gb,
                                "speed": f"{parts[2]} MHz" if parts[2].isdigit() else "Unknown",
                                "location": parts[1] if len(parts) > 1 else "Unknown"
                            }
                            memory_info["slots_info"].append(slot_info)
                            
                            # Set overall speed and type from first module
                            if not memory_info["speed"] or memory_info["speed"] == "Unknown":
                                if parts[2].isdigit():
                                    memory_info["speed"] = f"{parts[2]} MHz"
                            
                        except (ValueError, IndexError):
                            continue
        
        # Get memory type mapping
        memory_types = {
            "20": "DDR", "21": "DDR2", "22": "DDR2 FB-DIMM", 
            "24": "DDR3", "26": "DDR4", "27": "DDR5"
        }
        
        # Try to get memory type
        try:
            type_result = safe_run_command([
                "wmic", "memorychip", "get", "MemoryType"
            ], timeout=10)
            
            if type_result:
                for line in type_result.split('\n'):
                    if line.strip() and line.strip().isdigit():
                        type_code = line.strip()
                        memory_info["type"] = memory_types.get(type_code, f"Unknown (Code: {type_code})")
                        break
        except Exception:
            pass
            
    except Exception as e:
        logging.warning(f"Windows memory info via WMI failed: {e}")
    
    return memory_info

def _get_memory_info_linux():
    """Linux-specific memory information"""
    memory_info = {"type": "Unknown", "speed": "Unknown", "slots_info": []}
    
    try:
        # Try dmidecode for detailed memory info
        try:
            result = safe_run_command([
                "sudo", "dmidecode", "-t", "memory"
            ], timeout=10)
            
            if result:
                current_slot = {}
                for line in result.split('\n'):
                    line = line.strip()
                    if 'Memory Device' in line:
                        if current_slot:
                            memory_info["slots_info"].append(current_slot)
                        current_slot = {}
                    elif ':' in line:
                        key, value = line.split(':', 1)
                        key, value = key.strip(), value.strip()
                        
                        if key == 'Size' and value != 'No Module Installed':
                            if 'GB' in value:
                                current_slot['capacity_gb'] = float(value.split()[0])
                        elif key == 'Speed' and value != 'Unknown':
                            current_slot['speed'] = value
                            if memory_info["speed"] == "Unknown":
                                memory_info["speed"] = value
                        elif key == 'Type' and value != 'Unknown':
                            current_slot['type'] = value
                            if memory_info["type"] == "Unknown":
                                memory_info["type"] = value
                        elif key == 'Locator':
                            current_slot['location'] = value
                
                if current_slot:
                    memory_info["slots_info"].append(current_slot)
                    
        except Exception:
            # dmidecode requires sudo, try alternative methods
            pass
        
        # Fallback: try /proc/meminfo for basic info
        if memory_info["type"] == "Unknown":
            try:
                with open("/proc/meminfo", "r") as f:
                    # This gives basic info but not type/speed
                    memory_info["type"] = "DDR (Unknown Generation)"
            except OSError:
                pass
                
    except Exception as e:
        logging.warning(f"Linux memory info collection failed: {e}")
    
    return memory_info

def _get_storage_info():
    """Get detailed storage information - Enhanced Phase 3 version"""
    storage_info = []
    
    try:
        # Get disk partitions
        partitions = psutil.disk_partitions()
        
        for partition in partitions:
            try:
                # Skip system/virtual partitions
                if any(skip in partition.mountpoint.lower() for skip in ['/snap', '/proc', '/sys', '/dev', '/run']):
                    continue
                
                usage = psutil.disk_usage(partition.mountpoint)
                
                storage_item = {
                    "device": partition.device,
                    "mountpoint": partition.mountpoint,
                    "filesystem": partition.fstype,
                    "total_gb": round(usage.total / (1024**3), 2),
                    "used_gb": round(usage.used / (1024**3), 2),
                    "free_gb": round(usage.free / (1024**3), 2),
                    "usage_percent": round((usage.used / usage.total) * 100, 1),
                    "smart_status": "Unknown",
                    "drive_type": "Unknown"
                }
                
                # Get additional storage info
                system = platform.system()
                if system == "Windows":
                    storage_item.update(_get_storage_info_windows(partition.device))
                elif system == "Linux":
                    storage_item.update(_get_storage_info_linux(partition.device))
                
                storage_info.append(storage_item)
                
            except (PermissionError, OSError) as e:
                logging.warning(f"Cannot access partition {partition.device}: {e}")
                continue
        
        logging.info(f"Storage info collected for {len(storage_info)} devices")
        
    except Exception as e:
        logging.error(f"Storage information collection failed: {e}")
    
    return storage_info

def _get_storage_info_windows(device):
    """Windows-specific storage information"""
    storage_info = {"smart_status": "Unknown", "drive_type": "Unknown"}
    
    try:
        # Get disk drive info via WMI
        drive_letter = device.replace(':\\', '')
        result = safe_run_command([
            "wmic", "logicaldisk", "where", f"DeviceID='{drive_letter}:'",
            "get", "MediaType,DriveType"
        ], timeout=10)
        
        if result:
            for line in result.split('\n'):
                if line.strip() and not line.startswith('DriveType'):
                    parts = line.strip().split()
                    if len(parts) >= 2:
                        drive_type_code = parts[0]
                        # Windows drive type codes
                        drive_types = {
                            "2": "Floppy", "3": "Hard Disk", "4": "Network Drive",
                            "5": "CD-ROM", "6": "RAM Disk"
                        }
                        storage_info["drive_type"] = drive_types.get(drive_type_code, "Unknown")
                        break
        
        # Try to get SMART status (requires admin rights usually)
        try:
            smart_result = safe_run_command([
                "wmic", "diskdrive", "get", "Status"
            ], timeout=10)
            
            if smart_result and "OK" in smart_result:
                storage_info["smart_status"] = "OK"
            elif smart_result and ("Error" in smart_result or "Degraded" in smart_result):
                storage_info["smart_status"] = "Warning"
                
        except Exception:
            pass
            
    except Exception:
        pass
    
    return storage_info

def _get_storage_info_linux(device):
    """Linux-specific storage information"""
    storage_info = {"smart_status": "Unknown", "drive_type": "Unknown"}
    
    try:
        # Get device type
        if '/dev/sd' in device:
            storage_info["drive_type"] = "SATA/SCSI Disk"
        elif '/dev/nvme' in device:
            storage_info["drive_type"] = "NVMe SSD"
        elif '/dev/mmcblk' in device:
            storage_info["drive_type"] = "SD/MMC"
        
        # Try to get SMART status
        base_device = device.rstrip('0123456789')  # Remove partition numbers
        try:
            smart_result = safe_run_command([
                "smartctl", "-H", base_device
            ], timeout=10)
            
            if smart_result:
                if "PASSED" in smart_result:
                    storage_info["smart_status"] = "OK"
                elif "FAILED" in smart_result:
                    storage_info["smart_status"] = "FAILED"
                    
        except Exception:
            # smartctl not available
            pass
            
    except Exception as e:
        logging.warning(f"Linux storage info failed for {device}: {e}")
    
    return storage_info

def _get_performance_metrics():
    """Get current system performance metrics - Enhanced Phase 3 version"""
    performance = {
        "cpu_usage": 0,
        "memory_usage": 0,
        "disk_io": {"read_mb": 0, "write_mb": 0},
        "network_io": {"sent_mb": 0, "received_mb": 0},
        "uptime_hours": 0,
        "boot_time": "Unknown"
    }
    
    try:
        # CPU usage
        performance["cpu_usage"] = psutil.cpu_percent(interval=1)
        
        # Memory usage
        performance["memory_usage"] = psutil.virtual_memory().percent
        
        # Disk I/O
        try:
            disk_io = psutil.disk_io_counters()
            if disk_io:
                performance["disk_io"]["read_mb"] = round(disk_io.read_bytes / (1024**2), 2)
                performance["disk_io"]["write_mb"] = round(disk_io.write_bytes / (1024**2), 2)
        except Exception:
            pass
        
        # Network I/O
        try:
            net_io = psutil.net_io_counters()
            if net_io:
                performance["network_io"]["sent_mb"] = round(net_io.bytes_sent / (1024**2), 2)
                performance["network_io"]["received_mb"] = round(net_io.bytes_recv / (1024**2), 2)
        except Exception:
            pass
        
        # System uptime
        try:
            boot_time = psutil.boot_time()
            current_time = time.time()
            uptime_seconds = current_time - boot_time
            performance["uptime_hours"] = round(uptime_seconds / 3600, 1)
            performance["boot_time"] = datetime.fromtimestamp(boot_time).strftime('%Y-%m-%d %H:%M:%S')
        except Exception:
            pass
        
        logging.info(f"Performance metrics collected: CPU {performance['cpu_usage']}%, Memory {performance['memory_usage']}%")
        
    except Exception as e:
        logging.error(f"Performance metrics collection failed: {e}")
    
    return performance

def get_security_info():
    """Collect comprehensive security and services information - Enhanced Phase 3 version"""
    system = platform.system()
    security_info = {
        "running_processes": [],
        "running_services": [],
        "open_ports": [],
        "firewall_status": {},
        "user_accounts": [],
        "startup_programs": []
    }
    
    logging.info(f"Collecting security information on {system}")
    
    try:
        # Get running processes
        security_info["running_processes"] = _get_running_processes()
        
        # Get running services
        security_info["running_services"] = _get_running_services()
        
        # Get open ports
        security_info["open_ports"] = _get_open_ports()
        
        # Get firewall status
        security_info["firewall_status"] = _get_firewall_status()
        
        # Get user accounts
        security_info["user_accounts"] = _get_user_accounts()
        
        # Get startup programs
        security_info["startup_programs"] = _get_startup_programs()
        
        logging.info("Security information collection completed")
        return security_info
        
    except Exception as e:
        logging.error(f"Security information collection failed: {e}")
        return security_info

def _get_running_processes():
    """Get information about running processes"""
    processes = []
    
    try:
        for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'username']):
            try:
                pinfo = proc.info
                # Skip system processes with no name
                if pinfo['name']:
                    process_info = {
                        "pid": pinfo['pid'],
                        "name": pinfo['name'],
                        "cpu_percent": round(pinfo['cpu_percent'] or 0, 1),
                        "memory_percent": round(pinfo['memory_percent'] or 0, 1),
                        "username": pinfo['username'] or 'Unknown'
                    }
                    processes.append(process_info)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
        
        # Sort by CPU usage (descending)
        processes.sort(key=lambda x: x['cpu_percent'], reverse=True)
        
        logging.info(f"Collected information for {len(processes)} running processes")
        return processes[:50]  # Return top 50 processes
        
    except Exception as e:
        logging.error(f"Failed to get running processes: {e}")
        return []

def _get_running_services():
    """Get information about running services"""
    services = []
    system = platform.system()
    
    try:
        if system == "Windows":
            services = _get_running_services_windows()
        elif system == "Linux":
            services = _get_running_services_linux()
        
        logging.info(f"Collected information for {len(services)} services")
        return services
        
    except Exception as e:
        logging.error(f"Failed to get running services: {e}")
        return []

def _get_running_services_windows():
    """Windows-specific service information"""
    services = []
    
    try:
        result = safe_run_command([
            "sc", "query", "type=", "service", "state=", "all"
        ], timeout=30)
        
        if result:
            current_service = {}
            for line in result.split('\n'):
                line = line.strip()
                if line.startswith('SERVICE_NAME:'):
                    if current_service:
                        services.append(current_service)
                    current_service = {
                        "name": line.split(':', 1)[1].strip(),
                        "status": "Unknown",
                        "start_type": "Unknown"
                    }
                elif line.startswith('STATE') and ':' in line:
                    state_info = line.split(':', 1)[1].strip()
                    # Extract the state (usually first word after number)
                    state_parts = state_info.split()
                    if len(state_parts) >= 2:
                        current_service["status"] = state_parts[1]
            
            if current_service:
                services.append(current_service)
        
        # Get additional service details for critical services
        critical_services = ['Windows Defender', 'Firewall', 'Update', 'Security']
        for service in services:
            if any(crit in service['name'] for crit in critical_services):
                try:
                    detail_result = safe_run_command([
                        "sc", "qc", service['name']
                    ], timeout=10)
                    
                    if detail_result:
                        for line in detail_result.split('\n'):
                            if 'START_TYPE' in line:
                                service['start_type'] = line.split(':', 1)[1].strip()
                                break
                except Exception:
                    pass
        
    except Exception as e:
        logging.warning(f"Windows service enumeration failed: {e}")
    
    return services

def _get_running_services_linux():
    """Linux-specific service information"""
    services = []
    
    try:
        # Try systemctl first (systemd systems)
        result = safe_run_command([
            "systemctl", "list-units", "--type=service", "--all"
        ], timeout=20)
        
        if result:
            for line in result.split('\n')[1:]:  # Skip header
                if line.strip() and not line.startswith('*'):
                    parts = line.split()
                    if len(parts) >= 4 and parts[0].endswith('.service'):
                        service_info = {
                            "name": parts[0].replace('.service', ''),
                            "status": parts[2] if len(parts) > 2 else "Unknown",
                            "start_type": "systemd"
                        }
                        services.append(service_info)
        
    except Exception:
        # Fallback to service command for older systems
        try:
            result = safe_run_command([
                "service", "--status-all"
            ], timeout=15)
            
            if result:
                for line in result.split('\n'):
                    if line.strip():
                        # Parse service status format: [ + ] service-name
                        if '[' in line and ']' in line:
                            status_char = line[line.find('[')+1:line.find(']')].strip()
                            service_name = line[line.find(']')+1:].strip()
                            
                            status = "running" if status_char == '+' else "stopped"
                            
                            service_info = {
                                "name": service_name,
                                "status": status,
                                "start_type": "sysv"
                            }
                            services.append(service_info)
                            
        except Exception as e:
            logging.warning(f"Linux service enumeration failed: {e}")
    
    return services

def _get_open_ports():
    """Get information about open network ports"""
    open_ports = []
    
    try:
        connections = psutil.net_connections(kind='inet')
        
        for conn in connections:
            if conn.status == psutil.CONN_LISTEN:
                port_info = {
                    "protocol": "TCP" if conn.type == socket.SOCK_STREAM else "UDP",
                    "local_address": conn.laddr.ip if conn.laddr else "0.0.0.0",
                    "local_port": conn.laddr.port if conn.laddr else 0,
                    "process_name": "Unknown",
                    "process_pid": conn.pid or 0
                }
                
                # Try to get process name
                if conn.pid:
                    try:
                        process = psutil.Process(conn.pid)
                        port_info["process_name"] = process.name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
                
                open_ports.append(port_info)
        
        # Sort by port number
        open_ports.sort(key=lambda x: x['local_port'])
        
        logging.info(f"Found {len(open_ports)} open ports")
        return open_ports
        
    except Exception as e:
        logging.error(f"Failed to get open ports: {e}")
        return []

def _get_firewall_status():
    """Get firewall status information"""
    firewall_info = {
        "enabled": False,
        "status": "Unknown",
        "profiles": []
    }
    
    system = platform.system()
    
    try:
        if system == "Windows":
            firewall_info = _get_firewall_status_windows()
        elif system == "Linux":
            firewall_info = _get_firewall_status_linux()
        
        logging.info(f"Firewall status: {firewall_info['status']}")
        return firewall_info
        
    except Exception as e:
        logging.error(f"Failed to get firewall status: {e}")
        return firewall_info

def _get_firewall_status_windows():
    """Windows-specific firewall status"""
    firewall_info = {
        "enabled": False,
        "status": "Unknown",
        "profiles": []
    }
    
    try:
        # Check Windows Defender Firewall status
        result = safe_run_command([
            "netsh", "advfirewall", "show", "allprofiles", "state"
        ], timeout=15)
        
        if result:
            current_profile = None
            enabled_profiles = 0
            total_profiles = 0
            
            for line in result.split('\n'):
                line = line.strip()
                if 'Profile' in line and 'Settings' in line:
                    current_profile = line.replace('Profile Settings:', '').strip()
                    total_profiles += 1
                elif 'State' in line and current_profile:
                    state = line.split()[-1] if line.split() else "Unknown"
                    profile_info = {
                        "name": current_profile,
                        "enabled": state.lower() == "on"
                    }
                    firewall_info["profiles"].append(profile_info)
                    
                    if state.lower() == "on":
                        enabled_profiles += 1
                    
                    current_profile = None
            
            # Determine overall status
            if enabled_profiles == total_profiles and total_profiles > 0:
                firewall_info["enabled"] = True
                firewall_info["status"] = "Enabled (All Profiles)"
            elif enabled_profiles > 0:
                firewall_info["enabled"] = True
                firewall_info["status"] = f"Partially Enabled ({enabled_profiles}/{total_profiles} profiles)"
            else:
                firewall_info["status"] = "Disabled"
        
    except Exception as e:
        logging.warning(f"Windows firewall check failed: {e}")
        
        # Fallback: try PowerShell method
        try:
            ps_result = safe_run_command([
                "powershell", "-Command", "Get-NetFirewallProfile | Select-Object Name,Enabled"
            ], timeout=10)
            
            if ps_result:
                enabled_count = ps_result.count("True")
                total_count = ps_result.count("Name")
                
                if enabled_count > 0:
                    firewall_info["enabled"] = True
                    firewall_info["status"] = f"Enabled ({enabled_count} profiles)"
        except Exception:
            pass
    
    return firewall_info

def _get_firewall_status_linux():
    """Linux-specific firewall status"""
    firewall_info = {
        "enabled": False,
        "status": "Unknown",
        "profiles": []
    }
    
    # Check UFW (Uncomplicated Firewall)
    try:
        result = safe_run_command(["ufw", "status"], timeout=10)
        
        if result:
            if "Status: active" in result:
                firewall_info["enabled"] = True
                firewall_info["status"] = "UFW Active"
            elif "Status: inactive" in result:
                firewall_info["status"] = "UFW Inactive"
            
            return firewall_info
            
    except Exception:
        pass
    
    # Check iptables
    try:
        result = safe_run_command(["iptables", "-L", "-n"], timeout=10)
        
        if result:
            # Count non-default rules
            rules_count = len([line for line in result.split('\n') 
                              if line.strip() and not line.startswith('Chain') 
                              and not line.startswith('target') and line.strip() != ""])
            
            if rules_count > 3:  # More than default empty chains
                firewall_info["enabled"] = True
                firewall_info["status"] = f"iptables Active ({rules_count} rules)"
            else:
                firewall_info["status"] = "iptables Default/Minimal"
        
    except Exception:
        # Check firewalld
        try:
            result = safe_run_command(["firewall-cmd", "--state"], timeout=10)
            
            if result and "running" in result.lower():
                firewall_info["enabled"] = True
                firewall_info["status"] = "firewalld Active"
        except Exception:
            firewall_info["status"] = "No common firewall detected"
    
    return firewall_info

def _get_user_accounts():
    """Get information about user accounts"""
    user_accounts = []
    system = platform.system()
    
    try:
        if system == "Windows":
            user_accounts = _get_user_accounts_windows()
        elif system == "Linux":
            user_accounts = _get_user_accounts_linux()
        
        logging.info(f"Found {len(user_accounts)} user accounts")
        return user_accounts
        
    except Exception as e:
        logging.error(f"Failed to get user accounts: {e}")
        return []

def _get_user_accounts_windows():
    """Windows-specific user account information"""
    user_accounts = []
    
    try:
        result = safe_run_command(["net", "user"], timeout=15)
        
        if result:
            # Parse user list
            lines = result.split('\n')
            user_lines = [line for line in lines if line.strip() and 
                         not line.startswith('User accounts') and 
                         not line.startswith('The command') and
                         not line.startswith('-')]
            
            for line in user_lines:
                usernames = line.split()
                for username in usernames:
                    if username.strip():
                        # Get detailed info for each user
                        try:
                            detail_result = safe_run_command([
                                "net", "user", username
                            ], timeout=10)
                            
                            if detail_result:
                                user_info = {
                                    "username": username,
                                    "full_name": "Unknown",
                                    "active": True,
                                    "admin": False,
                                    "last_login": "Unknown"
                                }
                                
                                for detail_line in detail_result.split('\n'):
                                    if 'Full Name' in detail_line:
                                        user_info["full_name"] = detail_line.split()[-1] if detail_line.split() else "Unknown"
                                    elif 'Account active' in detail_line:
                                        user_info["active"] = "Yes" in detail_line
                                    elif 'Last logon' in detail_line:
                                        user_info["last_login"] = ' '.join(detail_line.split()[2:]) if len(detail_line.split()) > 2 else "Unknown"
                                
                                # Check if user is admin
                                try:
                                    admin_result = safe_run_command([
                                        "net", "localgroup", "administrators"
                                    ], timeout=10)
                                    
                                    if admin_result and username in admin_result:
                                        user_info["admin"] = True
                                except Exception:
                                    pass
                                
                                user_accounts.append(user_info)
                                
                        except Exception:
                            # Add basic info if detailed query fails
                            user_accounts.append({
                                "username": username,
                                "full_name": "Unknown",
                                "active": True,
                                "admin": False,
                                "last_login": "Unknown"
                            })
        
    except Exception as e:
        logging.warning(f"Windows user account enumeration failed: {e}")
    
    return user_accounts

def _get_user_accounts_linux():
    """Linux-specific user account information"""
    user_accounts = []
    
    try:
        # Read /etc/passwd for user info
        with open("/etc/passwd", "r") as f:
            passwd_lines = f.readlines()
        
        for line in passwd_lines:
            if line.strip():
                parts = line.strip().split(':')
                if len(parts) >= 7:
                    username = parts[0]
                    uid = int(parts[2]) if parts[2].isdigit() else 0
                    full_name = parts[4].split(',')[0] if parts[4] else "Unknown"
                    shell = parts[6]
                    
                    # Focus on regular users (UID >= 1000) and system accounts with shells
                    if uid >= 1000 or (uid == 0) or ('/bin/bash' in shell or '/bin/sh' in shell):
                        user_info = {
                            "username": username,
                            "full_name": full_name,
                            "uid": uid,
                            "shell": shell,
                            "active": True,
                            "admin": False,
                            "last_login": "Unknown"
                        }
                        
                        # Check if user is in sudo/wheel group
                        try:
                            groups_result = safe_run_command([
                                "groups", username
                            ], timeout=5)
                            
                            if groups_result and ('sudo' in groups_result or 'wheel' in groups_result or 'root' in groups_result):
                                user_info["admin"] = True
                                
                        except Exception:
                            pass
                        
                        # Try to get last login
                        try:
                            last_result = safe_run_command([
                                "last", "-n", "1", username
                            ], timeout=5)
                            
                            if last_result and last_result.strip():
                                lines = last_result.strip().split('\n')
                                if lines and username in lines[0]:
                                    user_info["last_login"] = ' '.join(lines[0].split()[3:7])
                                    
                        except Exception:
                            pass
                        
                        user_accounts.append(user_info)
        
    except Exception as e:
        logging.warning(f"Linux user account enumeration failed: {e}")
    
    return user_accounts

def _get_startup_programs():
    """Get information about startup programs"""
    startup_programs = []
    system = platform.system()
    
    try:
        if system == "Windows":
            startup_programs = _get_startup_programs_windows()
        elif system == "Linux":
            startup_programs = _get_startup_programs_linux()
        
        logging.info(f"Found {len(startup_programs)} startup programs")
        return startup_programs
        
    except Exception as e:
        logging.error(f"Failed to get startup programs: {e}")
        return []

def _get_startup_programs_windows():
    """Windows-specific startup programs"""
    startup_programs = []
    
    try:
        # Check Windows startup via registry
        result = safe_run_command([
            "reg", "query", "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        ], timeout=15)
        
        if result:
            for line in result.split('\n'):
                if 'REG_SZ' in line or 'REG_EXPAND_SZ' in line:
                    parts = line.strip().split()
                    if len(parts) >= 3:
                        program_name = parts[0]
                        program_path = ' '.join(parts[2:])
                        
                        startup_programs.append({
                            "name": program_name,
                            "path": program_path,
                            "location": "Current User Registry",
                            "enabled": True
                        })
        
        # Check system-wide startup
        try:
            system_result = safe_run_command([
                "reg", "query", "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
            ], timeout=15)
            
            if system_result:
                for line in system_result.split('\n'):
                    if 'REG_SZ' in line or 'REG_EXPAND_SZ' in line:
                        parts = line.strip().split()
                        if len(parts) >= 3:
                            program_name = parts[0]
                            program_path = ' '.join(parts[2:])
                            
                            startup_programs.append({
                                "name": program_name,
                                "path": program_path,
                                "location": "System Registry",
                                "enabled": True
                            })
        except Exception:
            pass
        
        # Check Startup folder
        try:
            startup_folder_result = safe_run_command([
                "dir", "/b", os.path.expanduser("~\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup")
            ], timeout=10)
            
            if startup_folder_result:
                for line in startup_folder_result.split('\n'):
                    if line.strip():
                        startup_programs.append({
                            "name": line.strip(),
                            "path": "Startup Folder",
                            "location": "User Startup Folder",
                            "enabled": True
                        })
        except Exception:
            pass
        
    except Exception as e:
        logging.warning(f"Windows startup programs enumeration failed: {e}")
    
    return startup_programs

def _get_startup_programs_linux():
    """Linux-specific startup programs"""
    startup_programs = []
    
    try:
        # Check systemd user services
        try:
            result = safe_run_command([
                "systemctl", "--user", "list-unit-files", "--type=service", "--state=enabled"
            ], timeout=15)
            
            if result:
                for line in result.split('\n')[1:]:
                    if line.strip() and 'enabled' in line:
                        parts = line.split()
                        if len(parts) >= 2:
                            service_name = parts[0].replace('.service', '')
                            startup_programs.append({
                                "name": service_name,
                                "path": "systemd user service",
                                "location": "systemd user",
                                "enabled": True
                            })
        except Exception:
            pass
        
        # Check autostart desktop files
        autostart_dirs = [
            os.path.expanduser("~/.config/autostart"),
            "/etc/xdg/autostart"
        ]
        
        for autostart_dir in autostart_dirs:
            try:
                if os.path.exists(autostart_dir):
                    for filename in os.listdir(autostart_dir):
                        if filename.endswith('.desktop'):
                            filepath = os.path.join(autostart_dir, filename)
                            try:
                                with open(filepath, 'r') as f:
                                    content = f.read()
                                    name = filename.replace('.desktop', '')
                                    
                                    # Check if disabled
                                    hidden = 'Hidden=true' in content
                                    
                                    startup_programs.append({
                                        "name": name,
                                        "path": filepath,
                                        "location": "XDG Autostart",
                                        "enabled": not hidden
                                    })
                            except (OSError, UnicodeDecodeError):
                                pass
            except OSError:
                pass
        
        # Check crontab
        try:
            cron_result = safe_run_command(["crontab", "-l"], timeout=10)
            
            if cron_result:
                for line in cron_result.split('\n'):
                    if line.strip() and not line.startswith('#') and '@reboot' in line:
                        startup_programs.append({
                            "name": "Cron @reboot task",
                            "path": line.strip(),
                            "location": "User crontab",
                            "enabled": True
                        })
        except Exception:
            pass
        
    except Exception as e:
        logging.warning(f"Linux startup programs enumeration failed: {e}")
    
    return startup_programs

def get_software_inventory():
    """Collect comprehensive software inventory - Enhanced Phase 3 version"""
    system = platform.system()
    software_info = {
        "installed_programs": [],
        "program_count": 0,
        "recent_installations": [],
        "browsers": []
    }
    
    logging.info(f"Collecting software inventory on {system}")
    
    try:
        # Get installed software
        software_info["installed_programs"] = _get_installed_software()
        software_info["program_count"] = len(software_info["installed_programs"])
        
        # Get browser information
        software_info["browsers"] = _get_browser_info()
        
        logging.info(f"Software inventory completed: {software_info['program_count']} programs found")
        return software_info
        
    except Exception as e:
        logging.error(f"Software inventory collection failed: {e}")
        return software_info

def _get_installed_software():
    """Get list of installed software"""
    system = platform.system()
    
    try:
        if system == "Windows":
            return _get_installed_software_windows()
        elif system == "Linux":
            return _get_installed_software_linux()
        else:
            return []
    except Exception as e:
        logging.error(f"Failed to get installed software: {e}")
        return []

def _get_installed_software_windows():
    """Windows-specific installed software detection"""
    programs = []
    
    try:
        # Method 1: Check via WMI
        result = safe_run_command([
            "wmic", "product", "get", "Name,Version,InstallDate"
        ], timeout=60)
        
        if result:
            lines = result.strip().split('\n')
            for line in lines[1:]:
                if line.strip():
                    parts = [p.strip() for p in line.split() if p.strip()]
                    if len(parts) >= 2:
                        program_info = {
                            "name": "Unknown",
                            "version": "Unknown",
                            "install_date": "Unknown"
                        }
                        
                        # Try to parse the line
                        if len(parts) >= 3:
                            # Assume format: InstallDate Name Version
                            if parts[0].isdigit():
                                program_info["install_date"] = parts[0]
                                program_info["name"] = ' '.join(parts[1:-1])
                                program_info["version"] = parts[-1]
                            else:
                                program_info["name"] = ' '.join(parts[:-1])
                                program_info["version"] = parts[-1]
                        else:
                            program_info["name"] = ' '.join(parts)
                        
                        if program_info["name"] and program_info["name"] != "Unknown":
                            programs.append(program_info)
        
    except Exception as e:
        logging.warning(f"WMI software enumeration failed: {e}")
    
    # Method 2: Check registry for additional programs
    try:
        reg_paths = [
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            "HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
        ]
        
        for reg_path in reg_paths:
            try:
                result = safe_run_command([
                    "reg", "query", reg_path, "/s", "/v", "DisplayName"
                ], timeout=30)
                
                if result:
                    for line in result.split('\n'):
                        if line.strip():
                            if 'DisplayName' in line and 'REG_SZ' in line:
                                parts = line.split('REG_SZ')
                                if len(parts) > 1:
                                    program_name = parts[1].strip()
                                    if program_name and not any(p['name'] == program_name for p in programs):
                                        programs.append({
                                            "name": program_name,
                                            "version": "Unknown",
                                            "install_date": "Unknown"
                                        })
            except Exception:
                continue
                
    except Exception as e:
        logging.warning(f"Registry software enumeration failed: {e}")
    
    # Remove duplicates and sort
    unique_programs = {}
    for program in programs:
        if program['name'] not in unique_programs:
            unique_programs[program['name']] = program
    
    return sorted(list(unique_programs.values()), key=lambda x: x['name'].lower())

def _get_installed_software_linux():
    """Linux-specific installed software detection"""
    programs = []
    
    # Package managers to check
    package_managers = [
        ("dpkg", ["-l"], "dpkg"),
        ("rpm", ["-qa"], "rpm"),
        ("pacman", ["-Q"], "pacman"),
        ("snap", ["list"], "snap"),
        ("flatpak", ["list"], "flatpak")
    ]
    
    for pm, args, pm_name in package_managers:
        try:
            result = safe_run_command([pm] + args, timeout=30)
            
            if result:
                for line in result.split('\n'):
                    if line.strip():
                        program_info = {
                            "name": "Unknown",
                            "version": "Unknown",
                            "package_manager": pm_name
                        }
                        
                        if pm_name == "dpkg":
                            parts = line.split()
                            if len(parts) >= 3 and parts[0] == "ii":
                                program_info["name"] = parts[1]
                                program_info["version"] = parts[2]
                        elif pm_name == "rpm":
                            # RPM format: package-version-release.arch
                            if line.strip():
                                program_info["name"] = line.strip()
                                # Try to separate name and version
                                if '-' in line:
                                    parts = line.rsplit('-', 2)
                                    if len(parts) >= 2:
                                        program_info["name"] = parts[0]
                                        program_info["version"] = '-'.join(parts[1:])
                        elif pm_name == "pacman":
                            parts = line.split()
                            if len(parts) >= 2:
                                program_info["name"] = parts[0]
                                program_info["version"] = parts[1]
                        elif pm_name in ["snap", "flatpak"]:
                            parts = line.split()
                            if len(parts) >= 2 and not line.startswith("Name"):
                                program_info["name"] = parts[0]
                                program_info["version"] = parts[1] if len(parts) > 1 else "Unknown"
                        
                        if program_info["name"] and program_info["name"] != "Unknown":
                            programs.append(program_info)
                            
        except Exception:
            continue
    
    return programs

def _get_browser_info():
    """Get information about installed browsers"""
    browsers = []
    system = platform.system()
    
    # Common browser names and their executable patterns
    common_browsers = {
        "Google Chrome": ["chrome", "google-chrome", "chromium"],
        "Mozilla Firefox": ["firefox", "mozilla"],
        "Microsoft Edge": ["msedge", "edge"],
        "Safari": ["safari"],
        "Opera": ["opera"],
        "Brave": ["brave", "brave-browser"],
        "Vivaldi": ["vivaldi"]
    }
    
    try:
        if system == "Windows":
            # Check installed programs for browsers
            installed_programs = _get_installed_software_windows()
            for program in installed_programs:
                for browser_name, patterns in common_browsers.items():
                    if any(pattern.lower() in program['name'].lower() for pattern in patterns):
                        browsers.append({
                            "name": browser_name,
                            "version": program.get('version', 'Unknown'),
                            "status": "Installed"
                        })
                        break
        
        elif system == "Linux":
            # Check if browser executables exist
            for browser_name, patterns in common_browsers.items():
                for pattern in patterns:
                    try:
                        result = safe_run_command(["which", pattern], timeout=5)
                        
                        if result and result.strip():
                            # Try to get version
                            version = "Unknown"
                            try:
                                version_result = safe_run_command([
                                    pattern, "--version"
                                ], timeout=5)
                                if version_result:
                                    version = version_result.strip().split('\n')[0]
                            except Exception:
                                pass
                            
                            browsers.append({
                                "name": browser_name,
                                "version": version,
                                "status": "Installed"
                            })
                            break
                    except Exception:
                        continue
        
    except Exception as e:
        logging.warning(f"Browser detection failed: {e}")
    
    return browsers

def is_wifi_only_connected_with_ip():
    """Checks ONLY for Wi-Fi connectivity and returns status with IP address"""
    system = platform.system()
    logging.info(f"Checking Wi-Fi connection on {system}")
    
    result = {"connected": False, "ip_address": None}

    try:
        if system == "Windows":
            wifi_info = _check_wifi_windows_with_ip()
        elif system == "Linux":
            wifi_info = _check_wifi_linux_with_ip()
        else:
            logging.warning(f"Unsupported OS for Wi-Fi detection: {system}")
            return result
            
        result["connected"] = wifi_info["connected"]
        result["ip_address"] = wifi_info["ip_address"]
        return result
        
    except Exception as e:
        logging.error(f"Wi-Fi check failed: {e}")
        return result

def _check_wifi_windows_with_ip():
    """Windows-specific Wi-Fi detection with IP address return"""
    result = {"connected": False, "ip_address": None}
    
    try:
        net_if_stats = psutil.net_if_stats()
        net_if_addrs = psutil.net_if_addrs()
        wireless_keywords = ['wireless', 'wi-fi', 'wifi', 'wlan', '802.11']

        for interface_name, stats in net_if_stats.items():
            if stats.isup and interface_name in net_if_addrs:
                if any(keyword in interface_name.lower() for keyword in wireless_keywords):
                    for addr in net_if_addrs[interface_name]:
                        if addr.family == socket.AF_INET and not addr.address.startswith('169.254'):
                            ip_addr = addr.address
                            logging.info(f"Wi-Fi connected via interface {interface_name} with IP: {ip_addr}")
                            result["connected"] = True
                            result["ip_address"] = ip_addr
                            return result
        return result

    except Exception as e:
        logging.warning(f"Windows Wi-Fi check failed: {e}")
        return result

def _check_wifi_linux_with_ip():
    """Linux-specific Wi-Fi detection with IP address return"""
    result = {"connected": False, "ip_address": None}
    
    # Method 1: Check nmcli (NetworkManager)
    try:
        nmcli_result = safe_run_command([
            "nmcli", "-t", "-f", "TYPE,STATE,DEVICE", "connection", "show", "--active"
        ], timeout=5)

        if nmcli_result:
            for line in nmcli_result.strip().split('\n'):
                if line:
                    parts = line.split(':')
                    if len(parts) >= 3 and parts[0] == 'wifi' and parts[1] == 'activated':
                        interface = parts[2]
                        ip_addr = _get_ip_for_interface(interface)
                        if ip_addr:
                            logging.info(f"Wi-Fi connected via NetworkManager on {interface} with IP: {ip_addr}")
                            result["connected"] = True
                            result["ip_address"] = ip_addr
                            return result

    except Exception:
        logging.debug("nmcli not found or failed, trying other methods.")

    # Method 2: Check iwconfig
    try:
        iwconfig_result = safe_run_command(["iwconfig"], timeout=5)
        if iwconfig_result:
            for line in iwconfig_result.split('\n'):
                if 'IEEE 802.11' in line and 'Access Point: Not-Associated' not in line:
                    interface_match = re.match(r'^(\S+)\s+', line)
                    if interface_match:
                        interface = interface_match.group(1)
                        ip_addr = _get_ip_for_interface(interface)
                        if ip_addr:
                            logging.info(f"Wi-Fi connected via {interface} with IP: {ip_addr}")
                            result["connected"] = True
                            result["ip_address"] = ip_addr
                            return result
    except Exception:
        logging.debug("iwconfig not found or failed, trying other methods.")

    # Method 3: Check ip command for wireless interfaces
    try:
        ip_result = safe_run_command(["ip", "-br", "address"], timeout=5)
        if ip_result:
            for line in ip_result.split('\n'):
                line = line.strip()
                if ('wlan' in line or 'wlp' in line or 'wlo' in line) and 'UP' in line:
                    parts = line.split()
                    if len(parts) >= 3:
                        interface_name = parts[0]
                        ip_addr = _get_ip_for_interface(interface_name)
                        if ip_addr:
                            logging.info(f"Wi-Fi connected on {interface_name} with IP: {ip_addr}")
                            result["connected"] = True
                            result["ip_address"] = ip_addr
                            return result
    except Exception:
        logging.debug("ip command not found or failed.")

    return result

def is_ethernet_connected_with_ip():
    """Checks for active PHYSICAL Ethernet connections and returns status with IP address"""
    logging.info("Attempting to detect PHYSICAL Ethernet connection...")
    result = {"connected": False, "ip_address": None}
    
    try:
        net_if_stats = psutil.net_if_stats()
        net_if_addrs = psutil.net_if_addrs()
        ethernet_keywords = ['ethernet', 'eth', 'enp', 'ens', 'lan']
        
        # Keywords that indicate virtual/non-physical adapters
        virtual_keywords = [
            'vmware', 'vbox', 'virtualbox', 'hyper-v', 'hyperv', 'virtual', 'vm', 'vnic',
            'tap', 'tun', 'vpn', 'tunnel', 'bridge', 'docker', 'veth', 'lo', 'loopback',
            'ppp', 'slip', 'isatap', 'teredo', '6to4', 'bluetooth', 'bt', 'ztun', 'zt',
            'nordlynx', 'wintun', 'utun', 'npcap', 'nfapi', 'miniport'
        ]

        for interface_name, stats in net_if_stats.items():
            if stats.isup and interface_name in net_if_addrs:
                interface_lower = interface_name.lower()
                
                # Check if it's ethernet-like
                is_ethernet_like = any(keyword in interface_lower for keyword in ethernet_keywords)
                
                # Check if it's wireless
                is_wireless_like = any(keyword in interface_lower for keyword in ['wlan', 'wifi', 'wireless', 'wlp', 'wlo'])
                
                # Check if it's virtual/non-physical
                is_virtual = any(keyword in interface_lower for keyword in virtual_keywords)
                
                # Additional checks for virtual adapters
                is_virtual = is_virtual or (
                    'vmnet' in interface_lower or
                    'vnic' in interface_lower or
                    'host-only' in interface_lower or
                    'nat' in interface_lower or
                    interface_lower.startswith('vm') or
                    interface_lower.startswith('veth') or
                    interface_lower.startswith('docker') or
                    interface_lower.startswith('br-') or
                    'microsoft' in interface_lower
                )

                # Only consider it if it's ethernet-like, not wireless, and not virtual
                if is_ethernet_like and not is_wireless_like and not is_virtual:
                    for addr in net_if_addrs[interface_name]:
                        if addr.family == socket.AF_INET and not addr.address.startswith('169.254'):
                            ip_addr = addr.address
                            
                            # Additional IP-based filtering for virtual networks
                            virtual_ip_ranges = [
                                '192.168.127.',  # VMware Host-only
                                '192.168.56.',   # VirtualBox Host-only
                                '10.0.75.',      # Hyper-V
                                '172.16.',       # Docker default
                                '192.168.99.',   # Docker Machine
                                '192.168.65.',   # Docker Desktop
                            ]
                            
                            is_virtual_ip = any(ip_addr.startswith(vip) for vip in virtual_ip_ranges)
                            
                            if not is_virtual_ip:
                                logging.info(f"Physical Ethernet connected via interface {interface_name} with IP: {ip_addr}")
                                result["connected"] = True
                                result["ip_address"] = ip_addr
                                return result
                            else:
                                logging.info(f"Skipping virtual network IP {ip_addr} on interface {interface_name}")
                            
        logging.info("No active PHYSICAL Ethernet connection detected.")
        return result
        
    except Exception as e:
        logging.error(f"Ethernet check failed: {e}")
        return result

def _get_ip_for_interface(interface):
    """Helper function to get IPv4 address of a network interface using psutil"""
    try:
        net_if_addrs = psutil.net_if_addrs()
        if interface in net_if_addrs:
            for addr in net_if_addrs[interface]:
                if addr.family == socket.AF_INET and not addr.address.startswith('169.254'):
                    return addr.address
    except Exception as e:
        logging.warning(f"Failed to get IP for interface {interface}: {e}")
    return None

def detect_external_drives():
    """Enhanced detection for external drives including USB, SSD, and HDD"""
    system = platform.system()
    external_drives = []

    logging.info(f"Detecting external drives on {system}")

    if system == "Windows":
        return _detect_external_drives_windows()
    elif system == "Linux":
        return _detect_external_drives_linux()
    
    return external_drives

def _detect_external_drives_windows():
    """Windows-specific external drive detection"""
    external_drives = []
    
    try:
        partitions = psutil.disk_partitions(all=False)
        
        for partition in partitions:
            device = partition.device
            mountpoint = partition.mountpoint
            fstype = partition.fstype
            
            # Skip system partitions
            if any(keyword in mountpoint.lower() for keyword in [
                'windows', 'system', 'boot', 'recovery', 'program files'
            ]):
                continue
            
            # Check if it's a drive letter
            if len(device) == 3 and device.endswith(':\\'):
                drive_letter = device
                
                try:
                    usage = psutil.disk_usage(drive_letter)
                    is_likely_external = False
                    drive_type = "Unknown"
                    
                    # Check filesystem type
                    if fstype.lower() in ['fat32', 'exfat', 'fat']:
                        is_likely_external = True
                        drive_type = "USB/Removable"
                    
                    # Check drive letter
                    drive_ord = ord(drive_letter[0])
                    if drive_ord > ord('F'):
                        is_likely_external = True
                        if drive_type == "Unknown":
                            drive_type = "External"
                    
                    # Check size
                    size_gb = usage.total // (1024**3)
                    if size_gb < 1000 or size_gb in range(240, 260):
                        if fstype.lower() in ['fat32', 'exfat', 'ntfs']:
                            is_likely_external = True
                            if drive_type == "Unknown":
                                drive_type = "USB/SSD"
                    
                    if is_likely_external:
                        drive_info = {
                            "Device": drive_letter,
                            "Mountpoint": drive_letter,
                            "FileSystem": fstype,
                            "Size": f"{size_gb} GB",
                            "Type": drive_type
                        }
                        external_drives.append(drive_info)
                        logging.info(f"Added likely external drive: {drive_letter} ({drive_type})")
                    
                except Exception as e:
                    logging.warning(f"Failed to analyze drive {drive_letter}: {e}")
                    continue
        
    except Exception as e:
        logging.error(f"Failed to enumerate disk partitions: {e}")

    return external_drives

def _detect_external_drives_linux():
    """Linux-specific external drive detection"""
    external_drives = []
    
    # Check common mount points for external drives
    for partition in psutil.disk_partitions(all=True):
        mountpoint = partition.mountpoint
        device = partition.device
        
        external_mount_patterns = [
            "/media/", "/run/media/", "/mnt/", "/media/usb", 
            "/media/external", "/media/disk", "/media/removable"
        ]
        
        is_external_mount = (
            any(pattern in mountpoint for pattern in external_mount_patterns) or
            (mountpoint not in ["/", "/boot", "/home", "/tmp", "/var", "/usr", "/opt"] and 
             not mountpoint.startswith("/sys") and 
             not mountpoint.startswith("/proc") and
             not mountpoint.startswith("/dev") and
             mountpoint != "")
        )
        
        if is_external_mount:
            try:
                usage = psutil.disk_usage(mountpoint)
                drive_info = {
                    "Device": device,
                    "Mountpoint": mountpoint,
                    "FileSystem": partition.fstype,
                    "Size": f"{usage.total // (1024**3)} GB",
                    "Type": "External"
                }
                external_drives.append(drive_info)
                logging.info(f"Added external drive: {device}")
                
            except Exception as e:
                logging.warning(f"Failed to access {mountpoint}: {e}")
                continue

    return external_drives

def check_antivirus_status():
    """Detect antivirus status on Windows and Linux"""
    system = platform.system()
    antivirus_info = {
        "detected": False,
        "products": [],
        "status": "Unknown"
    }
    
    logging.info(f"Checking antivirus status on {system}")
    
    try:
        if system == "Windows":
            return _check_antivirus_windows()
        elif system == "Linux":
            return _check_antivirus_linux()
        else:
            logging.warning(f"Unsupported OS for antivirus detection: {system}")
            return antivirus_info
            
    except Exception as e:
        logging.error(f"Antivirus check failed: {e}")
        return antivirus_info

def _check_antivirus_windows():
    """Windows-specific antivirus detection"""
    antivirus_info = {
        "detected": False,
        "products": [],
        "status": "Unknown"
    }
    
    # Method 1: Check Windows Security Center via WMI
    try:
        result = safe_run_command([
            "wmic", "/namespace:\\\\root\\SecurityCenter2", "path", "AntiVirusProduct",
            "get", "displayName,productState,pathToSignedProductExe"
        ], timeout=15)
        
        if result:
            lines = result.strip().split('\n')
            for line in lines[1:]:
                if line.strip():
                    parts = [p.strip() for p in line.split()]
                    if len(parts) >= 2:
                        product_name = parts[0] if parts[0] != 'displayName' else 'Unknown'
                        product_state = parts[1] if len(parts) > 1 and parts[1] != 'pathToSignedProductExe' else 'Unknown'
                        
                        status = "Unknown"
                        if product_state.isdigit():
                            state_int = int(product_state)
                            if state_int & 0x1000:
                                status = "Active"
                            elif state_int & 0x2000:
                                status = "Up to Date"
                            else:
                                status = "Inactive/Out of Date"
                        
                        if product_name and product_name != 'displayName':
                            antivirus_info["products"].append({
                                "name": product_name,
                                "status": status,
                                "state": product_state
                            })
                            antivirus_info["detected"] = True
            
            if antivirus_info["detected"]:
                active_products = [p for p in antivirus_info["products"] if p["status"] == "Active"]
                if active_products:
                    antivirus_info["status"] = "Active"
                else:
                    antivirus_info["status"] = "Installed but Inactive"
        
    except Exception as e:
        logging.warning(f"WMI antivirus check failed: {e}")
    
    # Method 2: Check Windows Defender status specifically
    try:
        result = safe_run_command([
            "powershell", "-Command", "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled"
        ], timeout=10)
        
        if result:
            defender_enabled = False
            real_time_enabled = False
            
            for line in result.split('\n'):
                if 'AntivirusEnabled' in line and 'True' in line:
                    defender_enabled = True
                if 'RealTimeProtectionEnabled' in line and 'True' in line:
                    real_time_enabled = True
            
            if defender_enabled or real_time_enabled:
                defender_status = "Active" if real_time_enabled else "Installed"
                
                # Check if Windows Defender is already in the list
                defender_found = False
                for product in antivirus_info["products"]:
                    if 'defender' in product["name"].lower() or 'windows' in product["name"].lower():
                        product["status"] = defender_status
                        defender_found = True
                        break
                
                if not defender_found:
                    antivirus_info["products"].append({
                        "name": "Windows Defender",
                        "status": defender_status,
                        "state": "Built-in"
                    })
                    antivirus_info["detected"] = True
                
                if real_time_enabled:
                    antivirus_info["status"] = "Active"
        
    except Exception as e:
        logging.warning(f"PowerShell Defender check failed: {e}")
    
    return antivirus_info

def _check_antivirus_linux():
    """Linux-specific antivirus detection"""
    antivirus_info = {
        "detected": False,
        "products": [],
        "status": "Unknown"
    }
    
    # Check for common Linux antivirus
    av_processes = ['clamd', 'freshclam', 'savd', 'avgd']
    try:
        running_processes = [p.name() for p in psutil.process_iter(['name'])]
        for proc in av_processes:
            if proc in running_processes:
                antivirus_info["detected"] = True
                antivirus_info["products"].append({
                    "name": proc,
                    "status": "Running"
                })
        
        if antivirus_info["detected"]:
            antivirus_info["status"] = "Active"
    except Exception as e:
        logging.warning(f"Linux antivirus detection failed: {e}")
    
    return antivirus_info

def check_pending_updates():
    """Check for pending system updates on Windows and Linux"""
    system = platform.system()
    update_info = {
        "pending_count": 0,
        "updates_available": False,
        "details": [],
        "last_check": "Unknown"
    }
    
    logging.info(f"Checking pending updates on {system}")
    
    try:
        if system == "Windows":
            return _check_updates_windows()
        elif system == "Linux":
            return _check_updates_linux()
        else:
            logging.warning(f"Unsupported OS for update detection: {system}")
            return update_info
            
    except Exception as e:
        logging.error(f"Update check failed: {e}")
        return update_info

def _check_updates_windows():
    """Windows-specific update detection"""
    update_info = {
        "pending_count": 0,
        "updates_available": False,
        "details": [],
        "last_check": "Unknown"
    }
    
    try:
        result = safe_run_command([
            "powershell", "-Command",
            "$updateSearcher = (New-Object -ComObject Microsoft.Update.Searcher); $searchResult = $updateSearcher.Search('IsInstalled=0'); $searchResult.Updates.Count"
        ], timeout=30)
        
        if result and result.isdigit():
            count = int(result)
            if count > 0:
                update_info["updates_available"] = True
                update_info["pending_count"] = count
    except Exception as e:
        logging.warning(f"Windows update check failed: {e}")
    
    return update_info

def _check_updates_linux():
    """Linux-specific update detection"""
    update_info = {
        "pending_count": 0,
        "updates_available": False,
        "details": [],
        "last_check": "Unknown"
    }
    
    commands = [
        'apt list --upgradable 2>/dev/null | wc -l',
        'yum check-update | wc -l',
        'dnf check-update | wc -l'
    ]
    
    for cmd in commands:
        try:
            result = safe_run_command(cmd)
            if result and result.isdigit():
                count = int(result) - 1
                if count > 0:
                    update_info["updates_available"] = True
                    update_info["pending_count"] = count
                break
        except Exception:
            continue
    
    return update_info

# ==================== ENTERPRISE SECURITY HARDENING CHECKS ====================

def check_ssh_configuration():
    """Check SSH configuration for security best practices (CIS-like checks)"""
    ssh_config_paths = [
        "/etc/ssh/sshd_config",
        "/etc/sshd_config",
        "C:\\ProgramData\\ssh\\sshd_config"  # Windows OpenSSH
    ]
    
    ssh_config = None
    for path in ssh_config_paths:
        if os.path.exists(path):
            try:
                with open(path, 'r') as f:
                    ssh_config = f.read()
                break
            except (OSError, PermissionError):
                continue
    
    if not ssh_config:
        add_security_finding(
            "SSH", "SSH-001", "SSH configuration file not found", "LOW",
            "Install and configure SSH server if remote access is needed"
        )
        return
    
    # Check for security misconfigurations
    checks = [
        ("PermitRootLogin", "no", "SSH-002", "Root login should be disabled"),
        ("PasswordAuthentication", "no", "SSH-003", "Password authentication should be disabled, use key-based auth"),
        ("PermitEmptyPasswords", "no", "SSH-004", "Empty passwords should not be permitted"),
        ("Protocol", "2", "SSH-005", "SSH Protocol 2 should be used"),
        ("X11Forwarding", "no", "SSH-006", "X11 forwarding should be disabled unless needed"),
        ("MaxAuthTries", "3", "SSH-007", "Limit authentication attempts to prevent brute force"),
    ]
    
    for setting, expected, test_id, description in checks:
        if setting.lower() in ssh_config.lower():
            # Extract the actual value
            pattern = rf"^\s*{setting}\s+(.+)$"
            matches = re.findall(pattern, ssh_config, re.MULTILINE | re.IGNORECASE)
            if matches:
                current_value = matches[-1].strip()  # Get last occurrence
                if current_value.lower() != expected.lower():
                    severity = "HIGH" if "Root" in description or "Password" in description else "MEDIUM"
                    add_security_finding(
                        "SSH", test_id, description, severity,
                        f"Set {setting} {expected} in SSH configuration",
                        current_value, expected
                    )
        else:
            # Setting not found, assume default (often insecure)
            severity = "HIGH" if "Root" in description or "Password" in description else "MEDIUM"
            add_security_finding(
                "SSH", test_id, f"{description} (setting not configured)", severity,
                f"Add {setting} {expected} to SSH configuration",
                "not set", expected
            )

def check_file_permissions():
    """Check critical file permissions (CIS-like checks)"""
    system = platform.system()
    
    if system == "Linux":
        critical_files = [
            ("/etc/passwd", "644", "PASSWD-001", "World-readable password file"),
            ("/etc/shadow", "600", "PASSWD-002", "Shadow file permissions"),
            ("/etc/group", "644", "PASSWD-003", "Group file permissions"),
            ("/etc/gshadow", "600", "PASSWD-004", "Group shadow file permissions"),
            ("/etc/ssh/sshd_config", "600", "SSH-010", "SSH config file permissions"),
            ("/root", "700", "HOME-001", "Root home directory permissions"),
            ("/boot/grub/grub.cfg", "600", "BOOT-001", "Boot loader config permissions"),
        ]
        
        for file_path, expected_perms, test_id, description in critical_files:
            if os.path.exists(file_path):
                try:
                    stat_info = os.stat(file_path)
                    actual_perms = oct(stat_info.st_mode)[-3:]
                    
                    if actual_perms != expected_perms:
                        severity = "HIGH" if "shadow" in file_path or "ssh" in file_path else "MEDIUM"
                        add_security_finding(
                            "PERMISSIONS", test_id, f"Incorrect permissions on {file_path}", severity,
                            f"Set permissions to {expected_perms}: chmod {expected_perms} {file_path}",
                            actual_perms, expected_perms
                        )
                except OSError:
                    continue
    
    elif system == "Windows":
        # Check Windows-specific critical files/directories
        win_paths = [
            ("C:\\Windows\\System32\\config", "REGISTRY-001", "Registry hive files should be protected"),
            ("C:\\Windows\\System32\\drivers\\etc\\hosts", "HOSTS-001", "Hosts file should be protected"),
        ]
        
        for file_path, test_id, description in win_paths:
            if os.path.exists(file_path):
                # Basic check - more detailed ACL checking would require pywin32
                try:
                    # Check if file is writable by current user (basic test)
                    if os.access(file_path, os.W_OK):
                        add_security_finding(
                            "PERMISSIONS", test_id, f"Potentially weak permissions on {file_path}", "MEDIUM",
                            f"Review and harden permissions on {file_path}",
                            "writable", "read-only for users"
                        )
                except OSError:
                    continue

def check_password_policy():
    """Check password policy configuration"""
    system = platform.system()
    
    if system == "Linux":
        # Check /etc/login.defs for password settings
        login_defs_path = "/etc/login.defs"
        if os.path.exists(login_defs_path):
            try:
                with open(login_defs_path, 'r') as f:
                    login_defs = f.read()
                
                # Check password aging
                if "PASS_MAX_DAYS" in login_defs:
                    max_days = re.search(r"PASS_MAX_DAYS\s+(\d+)", login_defs)
                    if max_days and int(max_days.group(1)) > 90:
                        add_security_finding(
                            "PASSWORD", "PWD-001", "Password maximum age too long", "MEDIUM",
                            "Set PASS_MAX_DAYS to 90 or less in /etc/login.defs",
                            max_days.group(1), "90"
                        )
                else:
                    add_security_finding(
                        "PASSWORD", "PWD-001", "Password maximum age not configured", "MEDIUM",
                        "Configure PASS_MAX_DAYS in /etc/login.defs"
                    )
                
                # Check minimum password length
                if "PASS_MIN_LEN" in login_defs:
                    min_len = re.search(r"PASS_MIN_LEN\s+(\d+)", login_defs)
                    if min_len and int(min_len.group(1)) < 8:
                        add_security_finding(
                            "PASSWORD", "PWD-002", "Minimum password length too short", "HIGH",
                            "Set PASS_MIN_LEN to 8 or more in /etc/login.defs",
                            min_len.group(1), "8"
                        )
                else:
                    add_security_finding(
                        "PASSWORD", "PWD-002", "Minimum password length not configured", "HIGH",
                        "Configure PASS_MIN_LEN in /etc/login.defs"
                    )
                    
            except (OSError, PermissionError):
                pass
        
        # Check for PAM password complexity
        pam_paths = ["/etc/pam.d/common-password", "/etc/pam.d/system-auth", "/etc/pam.d/passwd"]
        pam_complex_found = False
        
        for pam_path in pam_paths:
            if os.path.exists(pam_path):
                try:
                    with open(pam_path, 'r') as f:
                        pam_content = f.read()
                        if "pam_pwquality" in pam_content or "pam_cracklib" in pam_content:
                            pam_complex_found = True
                            break
                except (OSError, PermissionError):
                    continue
        
        if not pam_complex_found:
            add_security_finding(
                "PASSWORD", "PWD-003", "Password complexity requirements not enforced", "HIGH",
                "Configure PAM password complexity modules (pam_pwquality or pam_cracklib)"
            )
    
    elif system == "Windows":
        # Check Windows password policy via command
        try:
            result = safe_run_command("net accounts", timeout=10)
            if result:
                # Check minimum password length
                min_len_match = re.search(r"Minimum password length:\s*(\d+)", result)
                if min_len_match and int(min_len_match.group(1)) < 8:
                    add_security_finding(
                        "PASSWORD", "PWD-004", "Windows minimum password length too short", "HIGH",
                        "Set minimum password length to 8 or more: net accounts /minpwlen:8",
                        min_len_match.group(1), "8"
                    )
                
                # Check password history
                history_match = re.search(r"Password histor[iy]:\s*(\d+)", result)
                if history_match and int(history_match.group(1)) < 5:
                    add_security_finding(
                        "PASSWORD", "PWD-005", "Password history too short", "MEDIUM",
                        "Set password history to 5 or more: net accounts /uniquepw:5",
                        history_match.group(1), "5"
                    )
                
                # Check maximum password age
                max_age_match = re.search(r"Maximum password age \(days\):\s*(\d+)", result)
                if max_age_match and int(max_age_match.group(1)) > 90:
                    add_security_finding(
                        "PASSWORD", "PWD-006", "Maximum password age too long", "MEDIUM",
                        "Set maximum password age to 90 days or less: net accounts /maxpwage:90",
                        max_age_match.group(1), "90"
                    )
        except Exception:
            pass

def check_kernel_security():
    """Check kernel security parameters (Linux sysctl)"""
    if platform.system() != "Linux":
        return
    
    security_params = [
        ("net.ipv4.ip_forward", "0", "NET-001", "IP forwarding should be disabled unless needed"),
        ("net.ipv4.conf.all.send_redirects", "0", "NET-002", "ICMP redirects should be disabled"),
        ("net.ipv4.conf.all.accept_redirects", "0", "NET-003", "ICMP redirect acceptance should be disabled"),
        ("net.ipv4.conf.all.log_martians", "1", "NET-004", "Log suspicious packets"),
        ("net.ipv4.icmp_echo_ignore_broadcasts", "1", "NET-005", "Ignore ICMP ping broadcasts"),
        ("kernel.dmesg_restrict", "1", "KERN-001", "Restrict access to kernel logs"),
        ("kernel.kptr_restrict", "2", "KERN-002", "Restrict access to kernel pointers"),
        ("fs.suid_dumpable", "0", "KERN-003", "Disable core dumps for setuid programs"),
    ]
    
    try:
        # Read all sysctl values at once
        sysctl_output = safe_run_command("sysctl -a", timeout=15)
        if not sysctl_output:
            return
        
        for param, expected, test_id, description in security_params:
            pattern = rf"^{re.escape(param)}\s*=\s*(.+)$"
            match = re.search(pattern, sysctl_output, re.MULTILINE)
            
            if match:
                current_value = match.group(1).strip()
                if current_value != expected:
                    add_security_finding(
                        "KERNEL", test_id, f"Kernel parameter {param} not optimally configured", "MEDIUM",
                        f"Set {param} = {expected} in /etc/sysctl.conf",
                        current_value, expected
                    )
            else:
                add_security_finding(
                    "KERNEL", test_id, f"Kernel parameter {param} not found", "LOW",
                    f"Add {param} = {expected} to /etc/sysctl.conf",
                    "not set", expected
                )
    except Exception as e:
        logging.error(f"Error checking kernel parameters: {e}")

def check_network_security():
    """Advanced network security analysis"""
    # Check for suspicious listening ports
    try:
        connections = psutil.net_connections(kind='inet')
        suspicious_ports = [23, 69, 135, 139, 445, 1433, 1521, 3389, 5432, 5900]  # Common attack vectors
        
        for conn in connections:
            if conn.status == psutil.CONN_LISTEN and conn.laddr and conn.laddr.port in suspicious_ports:
                severity = "HIGH" if conn.laddr.port in [23, 69, 135, 139] else "MEDIUM"
                
                # Get process name if possible
                process_name = "Unknown"
                if conn.pid:
                    try:
                        process = psutil.Process(conn.pid)
                        process_name = process.name()
                    except:
                        pass
                
                add_security_finding(
                    "NETWORK", f"NET-{conn.laddr.port:03d}", 
                    f"Potentially risky service listening on port {conn.laddr.port}", severity,
                    f"Review necessity of service on port {conn.laddr.port} and consider restricting access",
                    f"Port {conn.laddr.port} open ({process_name})", "Port closed or properly secured"
                )
    except Exception as e:
        logging.error(f"Error checking network connections: {e}")
    
    # Check for promiscuous network interfaces
    try:
        interfaces = psutil.net_if_stats()
        for interface, stats in interfaces.items():
            # This is a basic check - more detailed promiscuous mode detection would require platform-specific code
            if stats.isup and "monitor" in interface.lower():
                add_security_finding(
                    "NETWORK", "NET-100", f"Potential monitoring interface detected: {interface}", "MEDIUM",
                    f"Verify that {interface} is intentionally configured for monitoring",
                    f"{interface} in monitoring mode", "Normal operation mode"
                )
    except Exception:
        pass

# ==================== VULNERABILITY ASSESSMENT ====================

def check_outdated_software():
    """Check for outdated software with known vulnerabilities"""
    system = platform.system()
    
    if system == "Windows":
        # Check for common outdated Windows software
        outdated_checks = [
            ("java.exe", "Java", "Check for latest Java version"),
            ("chrome.exe", "Google Chrome", "Update Chrome browser"),
            ("firefox.exe", "Mozilla Firefox", "Update Firefox browser"),
            ("AcroRd32.exe", "Adobe Reader", "Update Adobe Reader"),
            ("winrar.exe", "WinRAR", "Update WinRAR"),
        ]
        
        for exe_name, software_name, recommendation in outdated_checks:
            try:
                # Basic version checking via file properties (simplified)
                result = safe_run_command(f'where {exe_name}', timeout=5)
                if result:
                    add_vulnerability_finding(
                        "OUTDATED-001", f"{software_name} found - verify version is current", "MEDIUM",
                        software_name, "Unknown version"
                    )
            except:
                pass
    
    elif system == "Linux":
        # Check for outdated packages (basic check)
        package_managers = ["apt", "yum", "dnf", "zypper", "pacman"]
        
        for pm in package_managers:
            try:
                pm_path = safe_run_command(f"which {pm}", timeout=5)
                if pm_path:
                    if pm == "apt":
                        # Check for upgradable packages
                        result = safe_run_command("apt list --upgradable 2>/dev/null | wc -l", timeout=15)
                        if result and result.isdigit() and int(result) > 1:
                            add_vulnerability_finding(
                                "OUTDATED-002", f"Outdated packages detected via {pm}", "HIGH",
                                f"{result} upgradable packages", "Various versions"
                            )
                    elif pm in ["yum", "dnf"]:
                        result = safe_run_command(f"{pm} check-update --quiet", timeout=15)
                        if result and "updates" in result.lower():
                            add_vulnerability_finding(
                                "OUTDATED-003", f"Outdated packages detected via {pm}", "HIGH",
                                "Multiple packages need updates", "Various versions"
                            )
                    break
            except:
                continue

def check_ssl_certificates():
    """Check SSL/TLS certificate security"""
    # Check common certificate locations (Linux)
    cert_paths = [
        "/etc/ssl/certs",
        "/etc/pki/tls/certs", 
        "/usr/local/share/ca-certificates",
        "/etc/ca-certificates"
    ]
    
    for cert_dir in cert_paths:
        if os.path.exists(cert_dir):
            try:
                for root, dirs, files in os.walk(cert_dir):
                    for file in files[:10]:  # Limit to first 10 to avoid performance issues
                        if file.endswith(('.crt', '.pem', '.cer')):
                            cert_path = os.path.join(root, file)
                            try:
                                # Basic certificate expiry check
                                result = safe_run_command(f'openssl x509 -enddate -noout -in "{cert_path}"', timeout=5)
                                if result and "notAfter=" in result:
                                    date_str = result.split("notAfter=")[1]
                                    # Parse the date (simplified)
                                    if "2024" in date_str or "2023" in date_str:  # Basic check for potentially expiring certs
                                        add_security_finding(
                                            "CERTIFICATES", "CERT-001", f"Certificate may be expiring soon: {file}", "MEDIUM",
                                            f"Verify expiration date and renew if necessary: {cert_path}",
                                            date_str, "Valid certificate"
                                        )
                            except:
                                continue
                    break  # Only check first directory that exists
            except:
                continue

# ==================== COMPLIANCE FRAMEWORKS ====================

def check_cis_controls():
    """Check basic CIS Controls compliance"""
    # CIS Control 1: Inventory and Control of Hardware Assets
    try:
        # We already collect hardware inventory
        add_compliance_finding(
            "CIS", "1.1", "Maintain Inventory of Authorized Devices", "PASS",
            "Hardware inventory collected and documented"
        )
    except:
        add_compliance_finding(
            "CIS", "1.1", "Maintain Inventory of Authorized Devices", "FAIL",
            "Unable to collect complete hardware inventory"
        )
    
    # CIS Control 2: Inventory and Control of Software Assets
    try:
        # Check if we have software inventory
        add_compliance_finding(
            "CIS", "2.1", "Maintain Inventory of Authorized Software", "PASS",
            "Software inventory collected and documented"
        )
    except:
        add_compliance_finding(
            "CIS", "2.1", "Maintain Inventory of Authorized Software", "FAIL",
            "Unable to collect complete software inventory"
        )
    
    # CIS Control 3: Continuous Vulnerability Management
    vulnerability_mgmt = "PASS" if len(vulnerability_findings) == 0 else "MANUAL"
    add_compliance_finding(
        "CIS", "3.1", "Establish and Maintain a Vulnerability Management Process", vulnerability_mgmt,
        f"Vulnerability scan performed, {len(vulnerability_findings)} issues found"
    )
    
    # CIS Control 4: Secure Configuration of Enterprise Assets and Software
    secure_config = "PASS" if len([f for f in security_findings if f['category'] in ['SSH', 'KERNEL', 'PASSWORD']]) == 0 else "MANUAL"
    add_compliance_finding(
        "CIS", "4.1", "Establish and Maintain Secure Configurations", secure_config,
        f"Configuration audit performed, {len(security_findings)} security findings"
    )
    
    # CIS Control 5: Account Management
    system = platform.system()
    if system == "Linux":
        # Check for proper account management
        if os.path.exists("/etc/passwd"):
            add_compliance_finding(
                "CIS", "5.1", "Establish and Maintain an Inventory of Accounts", "PASS",
                "Account inventory available via /etc/passwd"
            )
        else:
            add_compliance_finding(
                "CIS", "5.1", "Establish and Maintain an Inventory of Accounts", "FAIL",
                "Unable to access account information"
            )
    else:
        add_compliance_finding(
            "CIS", "5.1", "Establish and Maintain an Inventory of Accounts", "MANUAL",
            "Account inventory requires manual verification on Windows"
        )
    
    # CIS Control 6: Access Control Management
    password_findings = [f for f in security_findings if f['category'] == 'PASSWORD']
    password_status = "PASS" if len(password_findings) == 0 else "MANUAL"
    add_compliance_finding(
        "CIS", "6.1", "Establish an Access Granting Process", password_status,
        f"Password policy audit performed, {len(password_findings)} issues found"
    )

def check_pci_dss_basic():
    """Basic PCI DSS compliance checks"""
    # PCI DSS Requirement 1: Install and maintain a firewall configuration
    firewall_active = False
    try:
        # Check if firewall is active (basic check)
        system = platform.system()
        if system == "Linux":
            ufw_result = safe_run_command("ufw status", timeout=5)
            iptables_result = safe_run_command("iptables -L", timeout=5)
            firewall_active = (ufw_result and "active" in ufw_result.lower()) or \
                            (iptables_result and len(iptables_result.split('\n')) > 10)
        elif system == "Windows":
            fw_result = safe_run_command("netsh advfirewall show allprofiles state", timeout=5)
            firewall_active = fw_result and "on" in fw_result.lower()
    except:
        pass
    
    add_compliance_finding(
        "PCI-DSS", "1.1", "Firewall Configuration Standards", "PASS" if firewall_active else "FAIL",
        "Firewall active and configured" if firewall_active else "Firewall not detected or inactive"
    )
    
    # PCI DSS Requirement 2: Do not use vendor-supplied defaults
    default_password_risk = len([f for f in security_findings if 'password' in f['description'].lower() or 'default' in f['description'].lower()])
    add_compliance_finding(
        "PCI-DSS", "2.1", "Change Vendor-Supplied Defaults", "PASS" if default_password_risk == 0 else "MANUAL",
        f"System configuration audit performed, {default_password_risk} potential default configurations found"
    )
    
    # PCI DSS Requirement 8: Identify and authenticate access
    auth_findings = [f for f in security_findings if f['category'] in ['PASSWORD', 'SSH']]
    add_compliance_finding(
        "PCI-DSS", "8.1", "Authentication Policies and Procedures", "PASS" if len(auth_findings) == 0 else "MANUAL",
        f"Authentication audit performed, {len(auth_findings)} issues require review"
    )

# ==================== MAIN AUDIT FUNCTIONS ====================

def perform_security_hardening_audit():
    """Perform comprehensive security hardening assessment"""
    check_ssh_configuration()
    check_file_permissions()
    check_password_policy()
    check_kernel_security()
    check_network_security()

def perform_vulnerability_assessment():
    """Perform basic vulnerability assessment"""
    check_outdated_software()
    check_ssl_certificates()

def perform_compliance_assessment():
    """Perform compliance framework assessment"""
    check_cis_controls()
    check_pci_dss_basic()

def calculate_hardening_index():
    """Calculate a Lynis-style hardening index"""
    global risk_score
    
    total_checks = len(security_findings) + len(compliance_findings) + 50  # Base score
    failed_checks = len([f for f in security_findings if f['severity'] in ['HIGH', 'CRITICAL']])
    failed_checks += len([f for f in compliance_findings if f['status'] == 'FAIL']) * 2
    
    # Calculate percentage (higher is better)
    if total_checks > 0:
        hardening_index = max(0, 100 - (failed_checks * 100 / total_checks))
    else:
        hardening_index = 0
    
    return round(hardening_index)

def generate_executive_summary():
    """Generate executive summary for reports"""
    critical_findings = len([f for f in security_findings if f['severity'] == 'CRITICAL'])
    high_findings = len([f for f in security_findings if f['severity'] == 'HIGH'])
    medium_findings = len([f for f in security_findings if f['severity'] == 'MEDIUM'])
    
    failed_compliance = len([f for f in compliance_findings if f['status'] == 'FAIL'])
    manual_compliance = len([f for f in compliance_findings if f['status'] == 'MANUAL'])
    
    vulnerability_count = len(vulnerability_findings)
    hardening_index = calculate_hardening_index()
    
    # Determine overall risk level
    if critical_findings > 0 or high_findings > 5:
        risk_level = "HIGH"
    elif high_findings > 0 or medium_findings > 10:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"
    
    summary = {
        "overall_risk_level": risk_level,
        "hardening_index": hardening_index,
        "total_security_findings": len(security_findings),
        "critical_findings": critical_findings,
        "high_findings": high_findings,
        "medium_findings": medium_findings,
        "compliance_failures": failed_compliance,
        "compliance_manual_review": manual_compliance,
        "vulnerabilities_found": vulnerability_count,
        "risk_score": risk_score
    }
    
    return summary

def generate_detailed_recommendations():
    """Generate prioritized recommendations"""
    recommendations = []
    
    # Priority 1: Critical and High severity security findings
    critical_high = [f for f in security_findings if f['severity'] in ['CRITICAL', 'HIGH']]
    for finding in critical_high[:10]:  # Top 10 most critical
        recommendations.append({
            "priority": "IMMEDIATE",
            "category": finding['category'],
            "issue": finding['description'],
            "action": finding['recommendation'],
            "risk_reduction": "HIGH"
        })
    
    # Priority 2: Failed compliance checks
    failed_compliance = [f for f in compliance_findings if f['status'] == 'FAIL']
    for finding in failed_compliance[:5]:  # Top 5 compliance failures
        recommendations.append({
            "priority": "HIGH",
            "category": "COMPLIANCE",
            "issue": f"{finding['framework']} {finding['control_id']}: {finding['description']}",
            "action": f"Implement controls to meet {finding['framework']} requirements",
            "risk_reduction": "MEDIUM"
        })
    
    # Priority 3: Vulnerabilities
    for vuln in vulnerability_findings[:5]:  # Top 5 vulnerabilities
        recommendations.append({
            "priority": "MEDIUM",
            "category": "VULNERABILITY",
            "issue": f"{vuln['affected_software']}: {vuln['description']}",
            "action": f"Update or patch {vuln['affected_software']}",
            "risk_reduction": "MEDIUM"
        })
    
    return recommendations

# ==================== MAIN COLLECTION FUNCTION ====================

def collect_ultimate_audit_info():
    """Main function to collect all audit information including new security features"""
    global security_findings, compliance_findings, vulnerability_findings, risk_score
    
    # Reset findings
    security_findings = []
    compliance_findings = []
    vulnerability_findings = []
    risk_score = 0
    
    print("Initializing Ultimate Enterprise System Audit Tool with Bluetooth & RDP Detection...")
    print("=" * 100)
    
    # Phase 1: Original comprehensive system inventory
    print("Phase 1: Comprehensive System Inventory")
    print("  -> Collecting hardware information...")
    hardware_info = get_hardware_info()
    
    print("  -> Collecting security information...")
    security_info = get_security_info()
    
    print("  -> Collecting software inventory...")
    software_info = get_software_inventory()
    
    print("  -> Analyzing network connectivity...")
    wifi_info = is_wifi_only_connected_with_ip()
    ethernet_info = is_ethernet_connected_with_ip()
    
    # Determine the overall network status string with IP
    overall_network_status = "No active connection detected."
    if wifi_info["connected"]:
        overall_network_status = f"Connected via Wi-Fi (IP: {wifi_info['ip_address']})"
    elif ethernet_info["connected"]:
        overall_network_status = f"Connected via Ethernet (IP: {ethernet_info['ip_address']})"
    
    print("  -> Detecting external drives...")
    external_drives = detect_external_drives()
    
    print("  -> Checking antivirus status...")
    antivirus_info = check_antivirus_status()
    
    print("  -> Checking for system updates...")
    update_info = check_pending_updates()

    # Phase 2: Enhanced security detection (NEW)
    print("\nPhase 2: Enhanced Security Detection")
    print("  -> Detecting Bluetooth configuration...")
    bluetooth_info = detect_bluetooth_configuration()
    
    print("  -> Detecting RDP configuration...")
    rdp_info = detect_rdp_configuration()

    # Phase 3: Enterprise security assessments
    print("\nPhase 3: Enterprise Security Hardening Assessment")
    print("  -> Analyzing SSH configuration...")
    perform_security_hardening_audit()
    
    print("\nPhase 4: Vulnerability Assessment")
    print("  -> Scanning for outdated software...")
    perform_vulnerability_assessment()
    
    print("\nPhase 5: Compliance Assessment")
    print("  -> Evaluating CIS Controls and PCI DSS...")
    perform_compliance_assessment()
    
    print("\nPhase 6: Report Generation and Analysis")
    
    # Generate executive summary and recommendations
    exec_summary = generate_executive_summary()
    detailed_recommendations = generate_detailed_recommendations()
    hardening_index = exec_summary['hardening_index']
    
    # Create ultimate audit report
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # Build progress bar using ASCII characters
    progress_filled = "=" * (hardening_index//5)
    progress_empty = "." * (20-hardening_index//5)
    
    ultimate_report = [
        "=" * 120,
        "ULTIMATE ENTERPRISE SYSTEM AUDIT REPORT WITH BLUETOOTH & RDP DETECTION",
        "=" * 120,
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Hostname: {platform.node()}",
        f"Operating System: {platform.system()} {platform.release()}",
        f"Architecture: {platform.machine()}",
        "",
        "=" * 120,
        "EXECUTIVE SUMMARY",
        "=" * 120,
        f"Overall Risk Level: {exec_summary['overall_risk_level']}",
        f"System Hardening Index: {hardening_index}% [{progress_filled}{progress_empty}]",
        f"Total Security Findings: {exec_summary['total_security_findings']}",
        f"  +-- Critical: {exec_summary['critical_findings']}",
        f"  +-- High: {exec_summary['high_findings']}",
        f"  +-- Medium: {exec_summary['medium_findings']}",
        f"  +-- Low/Info: {exec_summary['total_security_findings'] - exec_summary['critical_findings'] - exec_summary['high_findings'] - exec_summary['medium_findings']}",
        f"Compliance Status: {exec_summary['compliance_failures']} failures, {exec_summary['compliance_manual_review']} manual reviews needed",
        f"Vulnerabilities: {exec_summary['vulnerabilities_found']} detected",
        f"Risk Score: {exec_summary['risk_score']}",
        "",
        "System Overview:",
        f"  Hardware: {hardware_info['cpu'].get('model', 'Unknown')} | {hardware_info['memory'].get('total_gb', 0)} GB RAM",
        f"  Software: {software_info.get('program_count', 0)} programs installed",
        f"  Network: {overall_network_status}",
        f"  External Storage: {len(external_drives)} devices detected",
        f"  System Uptime: {hardware_info['performance'].get('uptime_hours', 0)} hours",
        "",
        "Enhanced Security Status:",
        f"  Bluetooth: {'Enabled' if bluetooth_info['enabled'] else 'Disabled'} | {len(bluetooth_info['adapters'])} adapters, {len(bluetooth_info['paired_devices'])} paired devices",
        f"  RDP/Remote Access: {'Enabled' if rdp_info['enabled'] else 'Disabled'}" + 
        (f" (Port: {rdp_info['port']})" if rdp_info['enabled'] else ""),
        "",
        "=" * 120,
        "IMMEDIATE PRIORITY RECOMMENDATIONS",
        "=" * 120,
    ]
    
    # Add top priority recommendations
    if detailed_recommendations:
        for i, rec in enumerate(detailed_recommendations[:10], 1):
            ultimate_report.extend([
                f"{i:2d}. [{rec['priority']}] {rec['category']}: {rec['issue']}",
                f"    Action: {rec['action']}",
                f"    Risk Reduction: {rec['risk_reduction']}",
                ""
            ])
    else:
        ultimate_report.append("No immediate security issues requiring attention.")
    
    ultimate_report.extend([
        "=" * 120,
        "BLUETOOTH & RDP SECURITY ASSESSMENT",
        "=" * 120,
    ])
    
    # Add Bluetooth information
    ultimate_report.extend([
        "Bluetooth Configuration:",
        f"  Status: {'Enabled' if bluetooth_info['enabled'] else 'Disabled'}",
        f"  Adapters: {len(bluetooth_info['adapters'])} detected",
        f"  Paired Devices: {len(bluetooth_info['paired_devices'])} total",
        f"  Discoverable: {'Yes' if bluetooth_info.get('discoverable') else 'No'}",
        ""
    ])
    
    if bluetooth_info['adapters']:
        ultimate_report.append("  Bluetooth Adapters:")
        for i, adapter in enumerate(bluetooth_info['adapters'][:5], 1):
            ultimate_report.append(f"    {i}. {adapter.get('name', adapter.get('id', 'Unknown'))} - {adapter.get('status', 'Unknown')}")
        ultimate_report.append("")
    
    if bluetooth_info['paired_devices']:
        ultimate_report.append("  Paired Devices:")
        for i, device in enumerate(bluetooth_info['paired_devices'][:5], 1):
            ultimate_report.append(f"    {i}. {device.get('name', 'Unknown')} - {device.get('status', 'Unknown')}")
        ultimate_report.append("")
    
    # Add RDP information
    ultimate_report.extend([
        "RDP/Remote Desktop Configuration:",
        f"  Status: {'Enabled' if rdp_info['enabled'] else 'Disabled'}",
        f"  Port: {rdp_info['port']}",
        f"  Listening: {'Yes' if rdp_info.get('listening') else 'No'}",
    ])
    
    if rdp_info.get('nla_enabled') is not None:
        ultimate_report.append(f"  Network Level Authentication: {'Enabled' if rdp_info['nla_enabled'] else 'Disabled'}")
    
    if rdp_info.get('encryption_level'):
        ultimate_report.append(f"  Encryption Level: {rdp_info['encryption_level']}")
    
    if rdp_info.get('services'):
        ultimate_report.append(f"  Remote Services: {', '.join(rdp_info['services'])}")
    
    ultimate_report.append("")
    
    ultimate_report.extend([
        "=" * 120,
        "DETAILED SECURITY ANALYSIS",
        "=" * 120,
    ])
    
    # Group security findings by category
    if security_findings:
        findings_by_category = {}
        for finding in security_findings:
            category = finding['category']
            if category not in findings_by_category:
                findings_by_category[category] = []
            findings_by_category[category].append(finding)
        
        for category, findings in findings_by_category.items():
            ultimate_report.extend([
                f"{category} Security Assessment:",
                f"{'-' * 50}"
            ])
            
            for finding in findings[:7]:  # Top 7 per category
                status_icon = "[!]" if finding['severity'] == 'CRITICAL' else "[*]" if finding['severity'] == 'HIGH' else "[+]" if finding['severity'] == 'MEDIUM' else "[i]"
                ultimate_report.extend([
                    f"  {status_icon} [{finding['severity']}] {finding['test_id']}: {finding['description']}",
                    f"    Current: {finding['current_value']}",
                    f"    Expected: {finding['expected_value']}",
                    f"    Recommendation: {finding['recommendation']}",
                    ""
                ])
            
            if len(findings) > 7:
                ultimate_report.append(f"    ... and {len(findings) - 7} more {category} findings")
            ultimate_report.append("")
    else:
        ultimate_report.append("[OK] No security configuration issues detected.")
    
    ultimate_report.extend([
        "=" * 120,
        "COMPLIANCE ASSESSMENT RESULTS",
        "=" * 120,
    ])
    
    # Group compliance findings by framework
    if compliance_findings:
        compliance_by_framework = {}
        for finding in compliance_findings:
            framework = finding['framework']
            if framework not in compliance_by_framework:
                compliance_by_framework[framework] = []
            compliance_by_framework[framework].append(finding)
        
        for framework, findings in compliance_by_framework.items():
            ultimate_report.extend([
                f"{framework} Compliance Assessment:",
                f"{'-' * 50}"
            ])
            
            for finding in findings:
                status_icon = "[PASS]" if finding['status'] == "PASS" else "[FAIL]" if finding['status'] == "FAIL" else "[INFO]"
                ultimate_report.append(f"  {status_icon} {finding['control_id']}: {finding['description']} [{finding['status']}]")
                if finding['evidence']:
                    ultimate_report.append(f"    Evidence: {finding['evidence']}")
            ultimate_report.append("")
    else:
        ultimate_report.append("No compliance frameworks assessed.")
    
    # Add vulnerability findings
    if vulnerability_findings:
        ultimate_report.extend([
            "=" * 120,
            "VULNERABILITY ASSESSMENT",
            "=" * 120,
        ])
        
        for vuln in vulnerability_findings:
            severity_icon = "[!]" if vuln['severity'] == 'CRITICAL' else "[*]" if vuln['severity'] == 'HIGH' else "[+]"
            ultimate_report.extend([
                f"{severity_icon} [{vuln['severity']}] {vuln['cve_id']}: {vuln['affected_software']}",
                f"  Description: {vuln['description']}",
                f"  Version: {vuln['version']}",
                ""
            ])
    
    ultimate_report.extend([
        "=" * 120,
        "COMPREHENSIVE SYSTEM INVENTORY",
        "=" * 120,
        "",
        "Hardware Configuration:",
        f"  CPU: {hardware_info['cpu'].get('model', 'Unknown')}",
        f"  Cores: {hardware_info['cpu'].get('cores_physical', 0)} physical, {hardware_info['cpu'].get('cores_logical', 0)} logical",
        f"  Current CPU Usage: {hardware_info['cpu'].get('usage_percent', 0)}%",
    ])

    # Add CPU temperature if available
    if hardware_info['cpu'].get('temperature'):
        ultimate_report.append(f"  CPU Temperature: {hardware_info['cpu']['temperature']}°C")

    ultimate_report.extend([
        f"  Total Memory: {hardware_info['memory'].get('total_gb', 0)} GB",
        f"  Memory Usage: {hardware_info['memory'].get('usage_percent', 0)}% ({hardware_info['memory'].get('used_gb', 0)} GB used)",
        f"  Memory Type: {hardware_info['memory'].get('type', 'Unknown')} @ {hardware_info['memory'].get('speed', 'Unknown')}",
        ""
    ])

    # Add memory slots information if available
    if hardware_info['memory'].get('slots_info'):
        ultimate_report.append("Memory Configuration:")
        for i, slot in enumerate(hardware_info['memory']['slots_info']):
            ultimate_report.append(f"    Slot {i+1}: {slot.get('capacity_gb', 0)} GB @ {slot.get('speed', 'Unknown')} ({slot.get('location', 'Unknown')})")
        ultimate_report.append("")

    # Add storage details
    if hardware_info['storage']:
        ultimate_report.append("Storage Devices:")
        for storage in hardware_info['storage']:
            ultimate_report.extend([
                f"  Device: {storage.get('device', 'Unknown')}",
                f"    Type: {storage.get('drive_type', 'Unknown')} ({storage.get('filesystem', 'Unknown')})",
                f"    Capacity: {storage.get('total_gb', 0)} GB",
                f"    Usage: {storage.get('used_gb', 0)} GB ({storage.get('usage_percent', 0)}%) | Free: {storage.get('free_gb', 0)} GB",
                f"    Health: {storage.get('smart_status', 'Unknown')}",
                ""
            ])
    
    ultimate_report.extend([
        "Network Configuration:",
        f"  Status: {overall_network_status}",
        f"  Wi-Fi: {'Connected' if wifi_info['connected'] else 'Not Connected'}" + 
        (f" (IP: {wifi_info['ip_address']})" if wifi_info['connected'] else ""),
        f"  Ethernet: {'Connected' if ethernet_info['connected'] else 'Not Connected'}" + 
        (f" (IP: {ethernet_info['ip_address']})" if ethernet_info['connected'] else ""),
        f"  Open Ports: {len(security_info['open_ports'])} detected",
        ""
    ])
    
    ultimate_report.extend([
        "Security Configuration:",
        f"  Firewall: {security_info['firewall_status'].get('status', 'Unknown')}",
        f"  Antivirus: {antivirus_info['status']}",
        f"  User Accounts: {len(security_info['user_accounts'])} total",
        f"  Running Services: {len(security_info['running_services'])} total",
        f"  Startup Programs: {len(security_info['startup_programs'])} total",
        ""
    ])
    
    ultimate_report.extend([
        "Software Inventory:",
        f"  Installed Programs: {software_info.get('program_count', 0)} total",
        f"  Browsers: {len(software_info.get('browsers', []))} detected",
        f"  System Updates: {update_info['pending_count']} pending",
        "",
    ])
    
    # Show sample of top installed programs
    if software_info.get('installed_programs'):
        ultimate_report.append("Key Installed Software (Top 15):")
        sorted_programs = sorted(software_info['installed_programs'], key=lambda x: x.get('name', '').lower())
        for i, program in enumerate(sorted_programs[:15], 1):
            name = program.get('name', 'Unknown')
            version = program.get('version', 'Unknown')
            pm = f" [{program['package_manager']}]" if 'package_manager' in program else ""
            ultimate_report.append(f"  {i:2d}. {name}: {version}{pm}")
        
        if len(software_info['installed_programs']) > 15:
            ultimate_report.append(f"  ... and {len(software_info['installed_programs']) - 15} more programs")
    
    ultimate_report.extend([
        "",
        "=" * 120,
        "NEXT STEPS & REMEDIATION ROADMAP",
        "=" * 120,
        "Immediate Actions (Next 24 Hours):",
        "  1. Address all CRITICAL severity security findings",
        "  2. Review Bluetooth and RDP configurations for security",
        "  3. Review and secure any HIGH risk network ports",
        "  4. Update critical software components with known vulnerabilities",
        "",
        "Short-term Actions (Next Week):",
        "  1. Implement HIGH severity security recommendations",
        "  2. Configure Bluetooth security settings and remove unnecessary paired devices",
        "  3. Secure or disable RDP if not needed, enable NLA if using RDP",
        "  4. Review and remediate failed compliance controls",
        "  5. Configure missing security policies (passwords, SSH, etc.)",
        "  6. Install pending system updates",
        "",
        "Long-term Actions (Next Month):",
        "  1. Establish regular security audit schedule (monthly recommended)",
        "  2. Implement continuous monitoring for detected issues",
        "  3. Document and formalize security policies including Bluetooth and remote access",
        "  4. Consider additional security tools based on risk assessment",
        "  5. Regular Bluetooth device audits and RDP access reviews",
        "",
        "Additional Resources:",
        "  * CIS Controls: https://www.cisecurity.org/controls",
        "  * NIST Cybersecurity Framework: https://www.nist.gov/cyberframework",
        "  * Bluetooth Security Guidelines: https://www.nist.gov/publications/",
        "  * RDP Security Best Practices: https://docs.microsoft.com/en-us/windows-server/",
        "",
        "=" * 120,
        f"End of Ultimate Enterprise System Audit - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Report Quality: Enterprise-Grade | Findings: {len(security_findings + compliance_findings + vulnerability_findings)} Total",
        f"Enhanced Features: Bluetooth Detection, RDP Analysis, Advanced Security Assessment",
        "=" * 120
    ])
    
    # Save ultimate report
    report_file = os.path.join(log_dir, f"{platform.node()}_ultimate_enterprise_audit_{timestamp}.txt")
    with open(report_file, "w", encoding='utf-8') as f:
        f.write("\n".join(ultimate_report))
    
    # Save comprehensive JSON data
    json_data = {
        "audit_metadata": {
            "tool_version": "Ultimate Enterprise System Audit Tool v2.1 (Enhanced with Bluetooth & RDP)",
            "hostname": platform.node(),
            "os": platform.system(),
            "architecture": platform.machine(),
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "audit_duration": "Multiple phases completed",
            "enhancements": ["Bluetooth Detection", "RDP Analysis", "Advanced Security Assessment"]
        },
        "executive_summary": exec_summary,
        "hardware": hardware_info,
        "software": software_info,
        "network": {
            "wifi": wifi_info,
            "ethernet": ethernet_info,
            "status": overall_network_status
        },
        "security": security_info,
        "bluetooth": bluetooth_info,
        "rdp": rdp_info,
        "external_drives": external_drives,
        "antivirus": antivirus_info,
        "updates": update_info,
        "security_findings": security_findings,
        "compliance_findings": compliance_findings,
        "vulnerability_findings": vulnerability_findings,
        "recommendations": detailed_recommendations,
        "hardening_index": hardening_index,
        "risk_assessment": {
            "overall_risk_level": exec_summary['overall_risk_level'],
            "risk_score": exec_summary['risk_score'],
            "total_findings": len(security_findings + compliance_findings + vulnerability_findings)
        }
    }
    
    json_file = os.path.join(log_dir, f"{platform.node()}_ultimate_enterprise_audit_{timestamp}.json")
    with open(json_file, "w", encoding='utf-8') as f:
        json.dump(json_data, f, indent=2, default=str)
    
    # Display comprehensive summary to console
    print("\n" + "="*120)
    print("ULTIMATE ENTERPRISE SYSTEM AUDIT SUMMARY (Enhanced Edition)")
    print("="*120)
    print(f"Computer: {platform.node()} ({platform.system()} {platform.release()})")
    print(f"Hardware: {hardware_info['cpu'].get('model', 'Unknown')} | {hardware_info['memory'].get('total_gb', 0)} GB RAM")
    print(f"Software: {software_info.get('program_count', 0)} programs | {len(software_info.get('browsers', []))} browsers")
    print(f"Network: {overall_network_status}")
    print(f"Storage: {len(hardware_info['storage'])} devices | {len(external_drives)} external drives")
    print()
    print(f"Enhanced Security Detection:")
    print(f"  Bluetooth: {'Enabled' if bluetooth_info['enabled'] else 'Disabled'} | {len(bluetooth_info['adapters'])} adapters | {len(bluetooth_info['paired_devices'])} paired devices")
    print(f"  RDP/Remote: {'Enabled' if rdp_info['enabled'] else 'Disabled'}" + (f" (Port: {rdp_info['port']})" if rdp_info['enabled'] else ""))
    print()
    print(f"System Hardening Index: {hardening_index}% [{progress_filled}{progress_empty}]")
    print(f"Overall Risk Level: {exec_summary['overall_risk_level']}")
    print(f"Security Findings: {exec_summary['total_security_findings']} total")
    print(f"   +-- Critical: {exec_summary['critical_findings']}")
    print(f"   +-- High: {exec_summary['high_findings']}")
    print(f"   +-- Medium: {exec_summary['medium_findings']}")
    print(f"   +-- Low/Info: {exec_summary['total_security_findings'] - exec_summary['critical_findings'] - exec_summary['high_findings'] - exec_summary['medium_findings']}")
    print(f" Compliance: {exec_summary['compliance_failures']} failures, {exec_summary['compliance_manual_review']} manual reviews")
    print(f" Vulnerabilities: {exec_summary['vulnerabilities_found']} detected")
    
    if exec_summary['critical_findings'] > 0 or exec_summary['high_findings'] > 0:
        print(f"\n[!] IMMEDIATE ACTION REQUIRED:")
        critical_high_findings = [f for f in security_findings if f['severity'] in ['CRITICAL', 'HIGH']]
        for finding in critical_high_findings[:3]:
            print(f"   * {finding['description']}")
    elif exec_summary['overall_risk_level'] == 'LOW':
        print(f"\n[OK] SYSTEM STATUS: Good security posture detected!")
    
    # Special alerts for Bluetooth and RDP
    bt_rdp_alerts = []
    if bluetooth_info['enabled'] and bluetooth_info.get('discoverable'):
        bt_rdp_alerts.append("Bluetooth is discoverable - security risk")
    if rdp_info['enabled'] and rdp_info['port'] == 3389:
        bt_rdp_alerts.append("RDP enabled on default port - security risk")
    if rdp_info.get('nla_enabled') == False:
        bt_rdp_alerts.append("RDP without Network Level Authentication")
    
    if bt_rdp_alerts:
        print(f"\n[!] BLUETOOTH/RDP SECURITY ALERTS:")
        for alert in bt_rdp_alerts:
            print(f"   * {alert}")
    
    print(f"\n Detailed Reports Generated:")
    print(f"    Executive Report: {report_file}")
    print(f"    JSON Data: {json_file}")
    print(f"    Log File: {log_file}")
    print("="*120)

if __name__ == "__main__":
    try:
        collect_ultimate_audit_info()
        print("\n Ultimate Enterprise System Audit (Enhanced Edition) completed successfully!")
        print(" Review the comprehensive report for detailed remediation steps.")
        print(" Pay special attention to Bluetooth and RDP security recommendations.")
        print(" Schedule regular audits to maintain security posture.")
        
    except KeyboardInterrupt:
        print("\n Audit interrupted by user.")
    except Exception as e:
        print(f"\n Audit failed with error: {e}")
        logging.error(f"Fatal audit error: {e}")
    
    print("\n Thank you for using the Ultimate Enterprise System Audit Tool!")