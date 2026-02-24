#!/usr/bin/env python3
"""
Integrated Enterprise Network Audit System - Enhanced with Bluetooth & RDP Detection
====================================================================================
Combines comprehensive system audit engine with enterprise network deployment capabilities
and professional PDF reporting including advanced Bluetooth and RDP security analysis

Features:
1. Complete audit engine with enhanced Bluetooth & RDP detection
2. Network listener service (for target PCs) 
3. Central dashboard (for admin PC) with PDF export
4. Mass audit collection from enterprise networks
5. Advanced reporting and analysis with PDF generation
6. Database storage and management
7. Auto self-audit when no agents found
8. Enhanced Bluetooth security assessment
9. Comprehensive RDP/Remote access analysis

Usage:
- Standalone audit: python deploy.py --audit
- Network agent: python deploy.py --agent
- Admin dashboard: python deploy.py --dashboard
- Network discovery: python deploy.py --discover <network_range>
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
import threading
import sqlite3
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse
import signal
import csv

# Try to import tkinter for dashboard (only needed on admin PC)
try:
    import tkinter as tk
    from tkinter import ttk, scrolledtext, messagebox, filedialog
    GUI_AVAILABLE = True
except ImportError:
    GUI_AVAILABLE = False

# PDF Export functionality imports
try:
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

# ==================== CONFIGURATION ====================

CONFIG = {
    "AGENT_PORT": 9999,
    "MAX_CONCURRENT_REQUESTS": 50,
    "TIMEOUT_SECONDS": 30,
    "AUDIT_RETENTION_DAYS": 30,
    "LOG_DIR": "audit_logs",
    "DB_FILE": "network_audit.db",
    "NETWORK_SCAN_TIMEOUT": 2,
}

# ==================== LOGGING SETUP ====================

# Setup logging - FILE ONLY (no console output for clean operation)
log_dir = CONFIG["LOG_DIR"]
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

# ==================== UTILITY FUNCTIONS ====================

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
                    # Get all Bluetooth devices with detailed status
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

# ==================== HARDWARE INFORMATION COLLECTION ====================

def get_hardware_info():
    """Collect comprehensive hardware information"""
    system = platform.system()
    hardware_info = {
        "cpu": {},
        "memory": {},
        "storage": [],
        "performance": {}
    }
    
    logging.info(f"Collecting hardware information on {system}")
    
    try:
        hardware_info["cpu"] = _get_cpu_info()
        hardware_info["memory"] = _get_memory_info()
        hardware_info["storage"] = _get_storage_info()
        hardware_info["performance"] = _get_performance_metrics()
        
        logging.info("Hardware information collection completed")
        return hardware_info
        
    except Exception as e:
        logging.error(f"Hardware information collection failed: {e}")
        return hardware_info

def _get_cpu_info():
    """Get detailed CPU information"""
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
        result = safe_run_command([
            "wmic", "cpu", "get", "Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed"
        ], timeout=10)
        
        if result:
            lines = result.strip().split('\n')
            for line in lines[1:]:
                if line.strip():
                    parts = [p.strip() for p in line.split() if p.strip()]
                    if len(parts) >= 3:
                        cpu_name = ' '.join(parts[:-3]) if len(parts) > 3 else parts[0]
                        if cpu_name and cpu_name != "Name":
                            cpu_info["model"] = cpu_name
                            break
        
        # Try to get CPU temperature
        try:
            temp_result = safe_run_command([
                "powershell", "-Command",
                "Get-WmiObject -Class Win32_TemperatureProbe | Select-Object CurrentReading"
            ], timeout=5)
            
            if temp_result:
                for line in temp_result.split('\n'):
                    if 'CurrentReading' in line and ':' in line:
                        temp_str = line.split(':')[1].strip()
                        if temp_str.isdigit():
                            temp_celsius = (int(temp_str) / 10) - 273.15
                            cpu_info["temperature"] = round(temp_celsius, 1)
                            break
        except Exception:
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
                            temp_celsius = int(temp_raw) / 1000
                            if 0 < temp_celsius < 150:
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
    """Get detailed memory information"""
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
            pass
        
        if memory_info["type"] == "Unknown":
            try:
                with open("/proc/meminfo", "r") as f:
                    memory_info["type"] = "DDR (Unknown Generation)"
            except OSError:
                pass
                
    except Exception as e:
        logging.warning(f"Linux memory info collection failed: {e}")
    
    return memory_info

def _get_storage_info():
    """Get detailed storage information"""
    storage_info = []
    
    try:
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
                        drive_types = {
                            "2": "Floppy", "3": "Hard Disk", "4": "Network Drive",
                            "5": "CD-ROM", "6": "RAM Disk"
                        }
                        storage_info["drive_type"] = drive_types.get(drive_type_code, "Unknown")
                        break
        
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
        if '/dev/sd' in device:
            storage_info["drive_type"] = "SATA/SCSI Disk"
        elif '/dev/nvme' in device:
            storage_info["drive_type"] = "NVMe SSD"
        elif '/dev/mmcblk' in device:
            storage_info["drive_type"] = "SD/MMC"
        
        base_device = device.rstrip('0123456789')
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
            pass
            
    except Exception as e:
        logging.warning(f"Linux storage info failed for {device}: {e}")
    
    return storage_info

def _get_performance_metrics():
    """Get current system performance metrics"""
    performance = {
        "cpu_usage": 0,
        "memory_usage": 0,
        "disk_io": {"read_mb": 0, "write_mb": 0},
        "network_io": {"sent_mb": 0, "received_mb": 0},
        "uptime_hours": 0,
        "boot_time": "Unknown"
    }
    
    try:
        performance["cpu_usage"] = psutil.cpu_percent(interval=1)
        performance["memory_usage"] = psutil.virtual_memory().percent
        
        try:
            disk_io = psutil.disk_io_counters()
            if disk_io:
                performance["disk_io"]["read_mb"] = round(disk_io.read_bytes / (1024**2), 2)
                performance["disk_io"]["write_mb"] = round(disk_io.write_bytes / (1024**2), 2)
        except Exception:
            pass
        
        try:
            net_io = psutil.net_io_counters()
            if net_io:
                performance["network_io"]["sent_mb"] = round(net_io.bytes_sent / (1024**2), 2)
                performance["network_io"]["received_mb"] = round(net_io.bytes_recv / (1024**2), 2)
        except Exception:
            pass
        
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

# ==================== SECURITY INFORMATION COLLECTION ====================

def get_security_info():
    """Collect comprehensive security and services information with enhanced Bluetooth & RDP detection"""
    system = platform.system()
    security_info = {
        "running_processes": [],
        "running_services": [],
        "open_ports": [],
        "firewall_status": {},
        "user_accounts": [],
        "startup_programs": [],
        "network": {
            "wifi": is_wifi_only_connected_with_ip(),
            "ethernet": is_ethernet_connected_with_ip()
        },
        "external_drives": detect_external_drives(),
        "antivirus": check_antivirus_status(),
        "updates": check_pending_updates(),
        "bluetooth": detect_bluetooth_configuration(),  # Enhanced Bluetooth detection
        "rdp": detect_rdp_configuration()              # Enhanced RDP detection
    }
    
    logging.info(f"Collecting enhanced security information on {system}")
    
    try:
        security_info["running_processes"] = _get_running_processes()
        security_info["running_services"] = _get_running_services()
        security_info["open_ports"] = _get_open_ports()
        security_info["firewall_status"] = _get_firewall_status()
        security_info["user_accounts"] = _get_user_accounts()
        security_info["startup_programs"] = _get_startup_programs()
        
        logging.info("Enhanced security information collection completed")
        return security_info
        
    except Exception as e:
        logging.error(f"Security information collection failed: {e}")
        return security_info

# [Rest of the original functions remain the same - I'll add the key missing ones for brevity]

def _get_running_processes():
    """Get information about running processes"""
    processes = []
    
    try:
        for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'username']):
            try:
                pinfo = proc.info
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
        
        processes.sort(key=lambda x: x['cpu_percent'], reverse=True)
        
        logging.info(f"Collected information for {len(processes)} running processes")
        return processes[:50]
        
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
                    state_parts = state_info.split()
                    if len(state_parts) >= 2:
                        current_service["status"] = state_parts[1]
            
            if current_service:
                services.append(current_service)
        
    except Exception as e:
        logging.warning(f"Windows service enumeration failed: {e}")
    
    return services

def _get_running_services_linux():
    """Linux-specific service information"""
    services = []
    
    try:
        result = safe_run_command([
            "systemctl", "list-units", "--type=service", "--all"
        ], timeout=20)
        
        if result:
            for line in result.split('\n')[1:]:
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
        try:
            result = safe_run_command([
                "service", "--status-all"
            ], timeout=15)
            
            if result:
                for line in result.split('\n'):
                    if line.strip():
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
                
                if conn.pid:
                    try:
                        process = psutil.Process(conn.pid)
                        port_info["process_name"] = process.name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
                
                open_ports.append(port_info)
        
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
    
    return firewall_info

def _get_firewall_status_linux():
    """Linux-specific firewall status"""
    firewall_info = {
        "enabled": False,
        "status": "Unknown",
        "profiles": []
    }
    
    # Check UFW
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
            rules_count = len([line for line in result.split('\n') 
                              if line.strip() and not line.startswith('Chain') 
                              and not line.startswith('target') and line.strip() != ""])
            
            if rules_count > 3:
                firewall_info["enabled"] = True
                firewall_info["status"] = f"iptables Active ({rules_count} rules)"
            else:
                firewall_info["status"] = "iptables Default/Minimal"
        
    except Exception:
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
            lines = result.split('\n')
            user_lines = [line for line in lines if line.strip() and 
                         not line.startswith('User accounts') and 
                         not line.startswith('The command') and
                         not line.startswith('-')]
            
            for line in user_lines:
                usernames = line.split()
                for username in usernames:
                    if username.strip():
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
                        
                        try:
                            groups_result = safe_run_command([
                                "groups", username
                            ], timeout=5)
                            
                            if groups_result and ('sudo' in groups_result or 'wheel' in groups_result or 'root' in groups_result):
                                user_info["admin"] = True
                                
                        except Exception:
                            pass
                        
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
        
    except Exception as e:
        logging.warning(f"Windows startup programs enumeration failed: {e}")
    
    return startup_programs

def _get_startup_programs_linux():
    """Linux-specific startup programs"""
    startup_programs = []
    
    try:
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
        
    except Exception as e:
        logging.warning(f"Linux startup programs enumeration failed: {e}")
    
    return startup_programs

# ==================== SOFTWARE INVENTORY ====================

def get_software_inventory():
    """Collect comprehensive software inventory"""
    system = platform.system()
    software_info = {
        "installed_programs": [],
        "program_count": 0,
        "recent_installations": [],
        "browsers": []
    }
    
    logging.info(f"Collecting software inventory on {system}")
    
    try:
        software_info["installed_programs"] = _get_installed_software()
        software_info["program_count"] = len(software_info["installed_programs"])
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
                        
                        if len(parts) >= 3:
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
    
    unique_programs = {}
    for program in programs:
        if program['name'] not in unique_programs:
            unique_programs[program['name']] = program
    
    return sorted(list(unique_programs.values()), key=lambda x: x['name'].lower())

def _get_installed_software_linux():
    """Linux-specific installed software detection"""
    programs = []
    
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
                            if line.strip():
                                program_info["name"] = line.strip()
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
            for browser_name, patterns in common_browsers.items():
                for pattern in patterns:
                    try:
                        result = safe_run_command(["which", pattern], timeout=5)
                        
                        if result and result.strip():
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

# ==================== NETWORK CONNECTIVITY CHECKS ====================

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
        
        virtual_keywords = [
            'vmware', 'vbox', 'virtualbox', 'hyper-v', 'hyperv', 'virtual', 'vm', 'vnic',
            'tap', 'tun', 'vpn', 'tunnel', 'bridge', 'docker', 'veth', 'lo', 'loopback',
            'ppp', 'slip', 'isatap', 'teredo', '6to4', 'bluetooth', 'bt', 'ztun', 'zt',
            'nordlynx', 'wintun', 'utun', 'npcap', 'nfapi', 'miniport'
        ]

        for interface_name, stats in net_if_stats.items():
            if stats.isup and interface_name in net_if_addrs:
                interface_lower = interface_name.lower()
                
                is_ethernet_like = any(keyword in interface_lower for keyword in ethernet_keywords)
                is_wireless_like = any(keyword in interface_lower for keyword in ['wlan', 'wifi', 'wireless', 'wlp', 'wlo'])
                is_virtual = any(keyword in interface_lower for keyword in virtual_keywords)
                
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

                if is_ethernet_like and not is_wireless_like and not is_virtual:
                    for addr in net_if_addrs[interface_name]:
                        if addr.family == socket.AF_INET and not addr.address.startswith('169.254'):
                            ip_addr = addr.address
                            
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

# ==================== ADDITIONAL SYSTEM CHECKS ====================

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
            
            if any(keyword in mountpoint.lower() for keyword in [
                'windows', 'system', 'boot', 'recovery', 'program files'
            ]):
                continue
            
            if len(device) == 3 and device.endswith(':\\'):
                drive_letter = device
                
                try:
                    usage = psutil.disk_usage(drive_letter)
                    is_likely_external = False
                    drive_type = "Unknown"
                    
                    if fstype.lower() in ['fat32', 'exfat', 'fat']:
                        is_likely_external = True
                        drive_type = "USB/Removable"
                    
                    drive_ord = ord(drive_letter[0])
                    if drive_ord > ord('F'):
                        is_likely_external = True
                        if drive_type == "Unknown":
                            drive_type = "External"
                    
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
                        
                except (PermissionError, OSError) as e:
                    logging.warning(f"Cannot access drive {drive_letter}: {e}")
                    continue
        
        # Additional check using WMI for removable drives
        try:
            result = safe_run_command([
                "wmic", "logicaldisk", "where", "DriveType=2", "get", "DeviceID,Size,VolumeName,FileSystem"
            ], timeout=15)
            
            if result:
                for line in result.split('\n')[1:]:
                    if line.strip():
                        parts = line.strip().split()
                        if len(parts) >= 2:
                            device_id = parts[0]
                            if device_id.endswith(':'):
                                size_bytes = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
                                size_gb = size_bytes // (1024**3) if size_bytes > 0 else 0
                                
                                # Check if not already added
                                if not any(drive['Device'] == f"{device_id}\\" for drive in external_drives):
                                    drive_info = {
                                        "Device": f"{device_id}\\",
                                        "Mountpoint": f"{device_id}\\",
                                        "FileSystem": parts[2] if len(parts) > 2 else "Unknown",
                                        "Size": f"{size_gb} GB",
                                        "Type": "Removable (WMI)"
                                    }
                                    external_drives.append(drive_info)
                                    
        except Exception as e:
            logging.warning(f"WMI removable drive check failed: {e}")
        
    except Exception as e:
        logging.error(f"Windows external drive detection failed: {e}")
    
    return external_drives

def _detect_external_drives_linux():
    """Linux-specific external drive detection"""
    external_drives = []
    
    try:
        # Check mounted filesystems
        try:
            with open('/proc/mounts', 'r') as f:
                mounts = f.readlines()
            
            for mount in mounts:
                parts = mount.strip().split()
                if len(parts) >= 3:
                    device, mountpoint, fstype = parts[0], parts[1], parts[2]
                    
                    # Skip system mounts
                    if any(skip in mountpoint for skip in [
                        '/proc', '/sys', '/dev', '/run', '/boot', '/snap', '/tmp'
                    ]):
                        continue
                    
                    # Look for external-like mounts
                    is_external = False
                    drive_type = "Unknown"
                    
                    if '/media' in mountpoint or '/mnt' in mountpoint:
                        is_external = True
                        drive_type = "External Mount"
                    
                    if device.startswith('/dev/sd') and mountpoint not in ['/', '/home', '/var', '/usr']:
                        is_external = True
                        drive_type = "USB/SATA"
                    
                    if fstype.lower() in ['vfat', 'exfat', 'fat32', 'fat']:
                        is_external = True
                        if drive_type == "Unknown":
                            drive_type = "USB/Removable"
                    
                    if is_external:
                        try:
                            usage = psutil.disk_usage(mountpoint)
                            size_gb = usage.total // (1024**3)
                            
                            drive_info = {
                                "Device": device,
                                "Mountpoint": mountpoint,
                                "FileSystem": fstype,
                                "Size": f"{size_gb} GB",
                                "Type": drive_type
                            }
                            external_drives.append(drive_info)
                            
                        except (PermissionError, OSError):
                            continue
                        
        except OSError:
            pass
        
        # Check for USB devices
        try:
            result = safe_run_command(["lsblk", "-o", "NAME,SIZE,TYPE,MOUNTPOINT,FSTYPE"], timeout=10)
            
            if result:
                for line in result.split('\n')[1:]:
                    if line.strip():
                        parts = line.split()
                        if len(parts) >= 3:
                            name, size, device_type = parts[0], parts[1], parts[2]
                            mountpoint = parts[3] if len(parts) > 3 else ""
                            fstype = parts[4] if len(parts) > 4 else ""
                            
                            if device_type == "disk" and name.startswith('sd') and mountpoint:
                                if not any(drive['Device'] == f"/dev/{name}" for drive in external_drives):
                                    drive_info = {
                                        "Device": f"/dev/{name}",
                                        "Mountpoint": mountpoint,
                                        "FileSystem": fstype,
                                        "Size": size,
                                        "Type": "Block Device"
                                    }
                                    external_drives.append(drive_info)
                                    
        except Exception:
            pass
        
    except Exception as e:
        logging.error(f"Linux external drive detection failed: {e}")
    
    return external_drives

def check_antivirus_status():
    """Check for antivirus software status"""
    system = platform.system()
    antivirus_info = {
        "installed": False,
        "running": False,
        "products": [],
        "status": "Unknown"
    }
    
    logging.info(f"Checking antivirus status on {system}")
    
    try:
        if system == "Windows":
            antivirus_info = _check_antivirus_windows()
        elif system == "Linux":
            antivirus_info = _check_antivirus_linux()
        
        # Security assessment
        if not antivirus_info["installed"]:
            add_security_finding(
                "ANTIVIRUS", "AV-001", "No antivirus software detected", "HIGH",
                "Install and configure antivirus software for malware protection",
                "Not installed", "Active antivirus protection"
            )
        elif not antivirus_info["running"]:
            add_security_finding(
                "ANTIVIRUS", "AV-002", "Antivirus software not running", "MEDIUM",
                "Ensure antivirus software is running and up to date",
                "Installed but not running", "Active and running"
            )
        
        logging.info(f"Antivirus check completed: Installed={antivirus_info['installed']}, Running={antivirus_info['running']}")
        return antivirus_info
        
    except Exception as e:
        logging.error(f"Antivirus check failed: {e}")
        return antivirus_info

def _check_antivirus_windows():
    """Windows-specific antivirus detection"""
    antivirus_info = {
        "installed": False,
        "running": False,
        "products": [],
        "status": "Unknown"
    }
    
    try:
        # Check Windows Defender
        try:
            defender_result = safe_run_command([
                "powershell", "-Command",
                "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled"
            ], timeout=15)
            
            if defender_result:
                if "True" in defender_result:
                    antivirus_info["installed"] = True
                    antivirus_info["running"] = True
                    antivirus_info["products"].append({
                        "name": "Windows Defender",
                        "status": "Active"
                    })
                    antivirus_info["status"] = "Windows Defender Active"
                    
        except Exception:
            pass
        
        # Check for other antivirus via WMI
        try:
            av_result = safe_run_command([
                "wmic", "/namespace:\\\\root\\SecurityCenter2", "path", "AntiVirusProduct",
                "get", "displayName,productState"
            ], timeout=20)
            
            if av_result:
                for line in av_result.split('\n')[1:]:
                    if line.strip():
                        parts = line.strip().split()
                        if len(parts) >= 2:
                            product_name = ' '.join(parts[:-1])
                            product_state = parts[-1]
                            
                            if product_name and product_name != "displayName":
                                antivirus_info["installed"] = True
                                
                                # Parse product state (rough interpretation)
                                if product_state.isdigit():
                                    state_int = int(product_state)
                                    # Common patterns for active state
                                    is_active = (state_int in [266240, 266256, 393216, 393232, 393472])
                                    
                                    if is_active:
                                        antivirus_info["running"] = True
                                    
                                    antivirus_info["products"].append({
                                        "name": product_name,
                                        "status": "Active" if is_active else "Inactive",
                                        "state_code": product_state
                                    })
                                    
        except Exception as e:
            logging.warning(f"WMI antivirus check failed: {e}")
        
        # Check common antivirus processes
        common_av_processes = [
            "avguard.exe", "avgnt.exe", "avp.exe", "bdagent.exe", "ekrn.exe",
            "mcshield.exe", "rtvscan.exe", "savservice.exe", "vsserv.exe",
            "windefend.exe", "msmpeng.exe", "nissrv.exe"
        ]
        
        try:
            processes = [p.name().lower() for p in psutil.process_iter(['name'])]
            
            for av_process in common_av_processes:
                if av_process.lower() in processes:
                    antivirus_info["installed"] = True
                    antivirus_info["running"] = True
                    if not any(p['name'] == av_process for p in antivirus_info["products"]):
                        antivirus_info["products"].append({
                            "name": av_process,
                            "status": "Running Process"
                        })
                        
        except Exception:
            pass
        
    except Exception as e:
        logging.warning(f"Windows antivirus detection failed: {e}")
    
    return antivirus_info

def _check_antivirus_linux():
    """Linux-specific antivirus detection"""
    antivirus_info = {
        "installed": False,
        "running": False,
        "products": [],
        "status": "Unknown"
    }
    
    try:
        # Check for common Linux antivirus software
        linux_av_software = [
            ("clamav", "clamdscan --version"),
            ("sophos", "which savscan"),
            ("avast", "which avast"),
            ("avg", "which avgd"),
            ("bitdefender", "which bdscan"),
            ("eset", "which esets_scan"),
            ("kaspersky", "which kesl-control")
        ]
        
        for av_name, check_command in linux_av_software:
            try:
                result = safe_run_command(check_command.split(), timeout=5)
                
                if result and result.strip():
                    antivirus_info["installed"] = True
                    antivirus_info["products"].append({
                        "name": av_name.title(),
                        "status": "Installed"
                    })
                    
                    # Check if service is running
                    try:
                        service_result = safe_run_command([
                            "systemctl", "is-active", av_name
                        ], timeout=5)
                        
                        if service_result and service_result.strip() == "active":
                            antivirus_info["running"] = True
                            antivirus_info["products"][-1]["status"] = "Active"
                            
                    except Exception:
                        pass
                        
            except Exception:
                continue
        
        # Check for rkhunter/chkrootkit (security scanners)
        security_tools = ["rkhunter", "chkrootkit", "lynis"]
        for tool in security_tools:
            try:
                result = safe_run_command(["which", tool], timeout=5)
                if result and result.strip():
                    antivirus_info["products"].append({
                        "name": tool.title(),
                        "status": "Security Tool Installed"
                    })
            except Exception:
                continue
        
    except Exception as e:
        logging.warning(f"Linux antivirus detection failed: {e}")
    
    return antivirus_info

def check_pending_updates():
    """Check for pending system updates"""
    system = platform.system()
    update_info = {
        "available": False,
        "count": 0,
        "critical_count": 0,
        "updates": [],
        "last_check": "Unknown"
    }
    
    logging.info(f"Checking for pending updates on {system}")
    
    try:
        if system == "Windows":
            update_info = _check_pending_updates_windows()
        elif system == "Linux":
            update_info = _check_pending_updates_linux()
        
        # Security assessment
        if update_info["count"] > 0:
            severity = "HIGH" if update_info["critical_count"] > 0 else "MEDIUM"
            add_security_finding(
                "UPDATES", "UP-001", f"{update_info['count']} pending system updates", severity,
                "Install pending security and system updates",
                f"{update_info['count']} updates pending", "All updates installed"
            )
        
        logging.info(f"Update check completed: {update_info['count']} updates available")
        return update_info
        
    except Exception as e:
        logging.error(f"Update check failed: {e}")
        return update_info

def _check_pending_updates_windows():
    """Windows-specific update checking"""
    update_info = {
        "available": False,
        "count": 0,
        "critical_count": 0,
        "updates": [],
        "last_check": "Unknown"
    }
    
    try:
        # Check Windows Update via PowerShell
        ps_script = """
        try {
            $Session = New-Object -ComObject Microsoft.Update.Session
            $Searcher = $Session.CreateUpdateSearcher()
            $SearchResult = $Searcher.Search('IsInstalled=0')
            
            Write-Host "UpdateCount:$($SearchResult.Updates.Count)"
            
            foreach ($Update in $SearchResult.Updates) {
                $Importance = if ($Update.MsrcSeverity -eq 'Critical' -or $Update.MsrcSeverity -eq 'Important') { 'Critical' } else { 'Normal' }
                Write-Host "Update:$($Update.Title)|$Importance"
            }
        } catch {
            Write-Host "Error:$($_.Exception.Message)"
        }
        """
        
        result = safe_run_command([
            "powershell", "-Command", ps_script
        ], timeout=30)
        
        if result:
            for line in result.split('\n'):
                line = line.strip()
                if line.startswith('UpdateCount:'):
                    count = line.split(':')[1]
                    if count.isdigit():
                        update_info["count"] = int(count)
                        update_info["available"] = int(count) > 0
                        
                elif line.startswith('Update:'):
                    update_data = line[7:]  # Remove 'Update:' prefix
                    if '|' in update_data:
                        title, importance = update_data.split('|', 1)
                        update_info["updates"].append({
                            "title": title,
                            "importance": importance
                        })
                        
                        if importance == "Critical":
                            update_info["critical_count"] += 1
        
    except Exception as e:
        logging.warning(f"Windows update check via PowerShell failed: {e}")
        
        # Fallback: Try Windows Update service status
        try:
            service_result = safe_run_command([
                "sc", "query", "wuauserv"
            ], timeout=10)
            
            if service_result and "RUNNING" in service_result:
                update_info["last_check"] = "Windows Update service is running"
            else:
                update_info["last_check"] = "Windows Update service not running"
                
        except Exception:
            pass
    
    return update_info

def _check_pending_updates_linux():
    """Linux-specific update checking"""
    update_info = {
        "available": False,
        "count": 0,
        "critical_count": 0,
        "updates": [],
        "last_check": "Unknown"
    }
    
    try:
        # Try different package managers
        package_managers = [
            ("apt", ["apt", "list", "--upgradable"]),
            ("yum", ["yum", "check-update"]),
            ("dnf", ["dnf", "check-update"]),
            ("pacman", ["pacman", "-Qu"]),
            ("zypper", ["zypper", "list-updates"])
        ]
        
        for pm_name, command in package_managers:
            try:
                result = safe_run_command(command, timeout=30)
                
                if result:
                    if pm_name == "apt":
                        lines = result.split('\n')
                        upgradable_count = 0
                        
                        for line in lines:
                            if '/' in line and 'upgradable' in line:
                                upgradable_count += 1
                                package_info = line.split()[0] if line.split() else "Unknown"
                                update_info["updates"].append({
                                    "package": package_info,
                                    "type": "Package Update"
                                })
                        
                        update_info["count"] = upgradable_count
                        update_info["available"] = upgradable_count > 0
                        
                    elif pm_name in ["yum", "dnf"]:
                        lines = result.split('\n')
                        update_count = 0
                        
                        for line in lines:
                            if line.strip() and not line.startswith('Loading') and '.' in line:
                                parts = line.split()
                                if len(parts) >= 2:
                                    package_name = parts[0]
                                    update_info["updates"].append({
                                        "package": package_name,
                                        "type": "Package Update"
                                    })
                                    update_count += 1
                        
                        update_info["count"] = update_count
                        update_info["available"] = update_count > 0
                        
                    elif pm_name == "pacman":
                        lines = [line for line in result.split('\n') if line.strip()]
                        update_info["count"] = len(lines)
                        update_info["available"] = len(lines) > 0
                        
                        for line in lines:
                            package_name = line.split()[0] if line.split() else line
                            update_info["updates"].append({
                                "package": package_name,
                                "type": "Package Update"
                            })
                    
                    if update_info["count"] > 0:
                        break
                        
            except Exception:
                continue
        
        # Check for security updates specifically
        try:
            if update_info["count"] > 0:
                security_result = safe_run_command([
                    "apt", "list", "--upgradable"
                ], timeout=15)
                
                if security_result:
                    security_count = 0
                    for line in security_result.split('\n'):
                        if 'security' in line.lower():
                            security_count += 1
                    
                    update_info["critical_count"] = security_count
                    
        except Exception:
            pass
        
    except Exception as e:
        logging.warning(f"Linux update check failed: {e}")
    
    return update_info

# ==================== COMPLETE SYSTEM AUDIT ====================

def perform_complete_audit():
    """Perform a comprehensive system audit"""
    global security_findings, compliance_findings, vulnerability_findings, risk_score
    
    # Reset global findings
    security_findings = []
    compliance_findings = []
    vulnerability_findings = []
    risk_score = 0
    
    logging.info("Starting comprehensive system audit")
    print(" Starting Enhanced System Audit with Bluetooth & RDP Analysis...")
    
    audit_results = {
        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "hostname": platform.node(),
        "os_info": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "architecture": platform.architecture()[0]
        },
        "hardware": {},
        "security": {},
        "software": {},
        "findings": {
            "security": [],
            "compliance": [],
            "vulnerabilities": [],
            "risk_score": 0
        }
    }
    
    try:
        # Hardware Information
        print(" Collecting hardware information...")
        audit_results["hardware"] = get_hardware_info()
        
        # Security Information (includes enhanced Bluetooth & RDP detection)
        print(" Collecting security information...")
        audit_results["security"] = get_security_info()
        
        # Software Inventory
        print(" Collecting software inventory...")
        audit_results["software"] = get_software_inventory()
        
        # Compile findings
        audit_results["findings"]["security"] = security_findings
        audit_results["findings"]["compliance"] = compliance_findings
        audit_results["findings"]["vulnerabilities"] = vulnerability_findings
        audit_results["findings"]["risk_score"] = risk_score
        
        # Generate summary
        print(f"\n Audit completed successfully!")
        print(f" Risk Score: {risk_score}")
        print(f" Security Findings: {len(security_findings)}")
        print(f" Compliance Checks: {len(compliance_findings)}")
        print(f"  Vulnerabilities: {len(vulnerability_findings)}")
        
        # Enhanced reporting for Bluetooth and RDP
        if audit_results["security"]["bluetooth"]["enabled"]:
            print(f" Bluetooth: Enabled ({len(audit_results['security']['bluetooth']['paired_devices'])} paired devices)")
        else:
            print(" Bluetooth: Disabled")
            
        if audit_results["security"]["rdp"]["enabled"]:
            print(f"  RDP: Enabled on port {audit_results['security']['rdp']['port']}")
        else:
            print("  RDP: Disabled")
        
        logging.info("Comprehensive system audit completed successfully")
        return audit_results
        
    except Exception as e:
        logging.error(f"System audit failed: {e}")
        print(f" Audit failed: {e}")
        return None

# ==================== DATABASE FUNCTIONS ====================

def init_database():
    """Initialize SQLite database for storing audit results"""
    try:
        conn = sqlite3.connect(CONFIG["DB_FILE"])
        cursor = conn.cursor()
        
        # Create audit results table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hostname TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                os_system TEXT,
                risk_score INTEGER,
                findings_count INTEGER,
                audit_data TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Create findings table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id INTEGER,
                category TEXT,
                test_id TEXT,
                description TEXT,
                severity TEXT,
                recommendation TEXT,
                current_value TEXT,
                expected_value TEXT,
                timestamp TEXT,
                FOREIGN KEY (audit_id) REFERENCES audit_results (id)
            )
        ''')
        
        conn.commit()
        conn.close()
        
        logging.info("Database initialized successfully")
        return True
        
    except Exception as e:
        logging.error(f"Database initialization failed: {e}")
        return False

def save_audit_to_db(audit_results):
    """Save audit results to database"""
    try:
        conn = sqlite3.connect(CONFIG["DB_FILE"])
        cursor = conn.cursor()
        
        # Insert main audit record
        cursor.execute('''
            INSERT INTO audit_results 
            (hostname, timestamp, os_system, risk_score, findings_count, audit_data)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (
            audit_results["hostname"],
            audit_results["timestamp"],
            audit_results["os_info"]["system"],
            audit_results["findings"]["risk_score"],
            len(audit_results["findings"]["security"]),
            json.dumps(audit_results)
        ))
        
        audit_id = cursor.lastrowid
        
        # Insert security findings
        for finding in audit_results["findings"]["security"]:
            cursor.execute('''
                INSERT INTO security_findings 
                (audit_id, category, test_id, description, severity, recommendation, 
                 current_value, expected_value, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                audit_id,
                finding["category"],
                finding["test_id"],
                finding["description"],
                finding["severity"],
                finding["recommendation"],
                finding["current_value"],
                finding["expected_value"],
                finding["timestamp"]
            ))
        
        conn.commit()
        conn.close()
        
        logging.info(f"Audit results saved to database with ID: {audit_id}")
        return audit_id
        
    except Exception as e:
        logging.error(f"Failed to save audit to database: {e}")
        return None

def get_audit_history(limit=10):
    """Get recent audit history from database"""
    try:
        conn = sqlite3.connect(CONFIG["DB_FILE"])
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT id, hostname, timestamp, os_system, risk_score, findings_count
            FROM audit_results
            ORDER BY created_at DESC
            LIMIT ?
        ''', (limit,))
        
        results = cursor.fetchall()
        conn.close()
        
        history = []
        for row in results:
            history.append({
                "id": row[0],
                "hostname": row[1],
                "timestamp": row[2],
                "os_system": row[3],
                "risk_score": row[4],
                "findings_count": row[5]
            })
        
        return history
        
    except Exception as e:
        logging.error(f"Failed to get audit history: {e}")
        return []

# ==================== NETWORK AGENT FUNCTIONALITY ====================

def start_network_agent():
    """Start network agent to listen for audit requests"""
    logging.info(f"Starting network agent on port {CONFIG['AGENT_PORT']}")
    print(f" Starting network agent on port {CONFIG['AGENT_PORT']}...")
    
    try:
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind(('0.0.0.0', CONFIG['AGENT_PORT']))
        server_socket.listen(5)
        
        print(f" Network agent listening on port {CONFIG['AGENT_PORT']}")
        print("Press Ctrl+C to stop the agent")
        
        while True:
            try:
                client_socket, client_address = server_socket.accept()
                logging.info(f"Connection from {client_address}")
                
                # Handle client in a separate thread
                client_thread = threading.Thread(
                    target=handle_audit_request,
                    args=(client_socket, client_address)
                )
                client_thread.daemon = True
                client_thread.start()
                
            except socket.error as e:
                logging.error(f"Socket error: {e}")
                break
                
    except KeyboardInterrupt:
        print("\n Stopping network agent...")
        logging.info("Network agent stopped by user")
    except Exception as e:
        logging.error(f"Network agent failed: {e}")
        print(f" Network agent failed: {e}")
    finally:
        try:
            server_socket.close()
        except:
            pass

def handle_audit_request(client_socket, client_address):
    """Handle individual audit request from network client"""
    try:
        logging.info(f"Handling audit request from {client_address}")
        
        # Send acknowledgment
        response = {"status": "accepted", "message": "Starting audit"}
        client_socket.send(json.dumps(response).encode() + b'\n')
        
        # Perform audit
        audit_results = perform_complete_audit()
        
        if audit_results:
            # Save to database
            audit_id = save_audit_to_db(audit_results)
            
            # Send results
            response = {
                "status": "completed",
                "audit_id": audit_id,
                "results": audit_results
            }
        else:
            response = {
                "status": "failed",
                "message": "Audit failed to complete"
            }
        
        # Send response
        response_data = json.dumps(response).encode()
        client_socket.send(response_data + b'\n')
        
        logging.info(f"Audit request completed for {client_address}")
        
    except Exception as e:
        logging.error(f"Error handling audit request from {client_address}: {e}")
        try:
            error_response = {
                "status": "error",
                "message": str(e)
            }
            client_socket.send(json.dumps(error_response).encode() + b'\n')
        except:
            pass
    finally:
        try:
            client_socket.close()
        except:
            pass

# ==================== NETWORK DISCOVERY ====================

def discover_network_hosts(network_range):
    """Discover hosts on the network that might be running audit agents"""
    logging.info(f"Starting network discovery for {network_range}")
    print(f" Discovering hosts on {network_range}...")
    
    discovered_hosts = []
    
    try:
        network = ipaddress.IPv4Network(network_range, strict=False)
        
        with ThreadPoolExecutor(max_workers=CONFIG["MAX_CONCURRENT_REQUESTS"]) as executor:
            futures = {}
            
            for ip in network.hosts():
                future = executor.submit(check_host_agent, str(ip))
                futures[future] = str(ip)
            
            for future in as_completed(futures):
                ip = futures[future]
                try:
                    result = future.result()
                    if result:
                        discovered_hosts.append(result)
                        print(f" Found agent at {ip}")
                except Exception as e:
                    logging.debug(f"Host check failed for {ip}: {e}")
        
        print(f" Discovery completed: {len(discovered_hosts)} agents found")
        return discovered_hosts
        
    except Exception as e:
        logging.error(f"Network discovery failed: {e}")
        print(f" Network discovery failed: {e}")
        return []

def check_host_agent(ip):
    """Check if a host is running an audit agent"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(CONFIG["NETWORK_SCAN_TIMEOUT"])
        
        result = sock.connect_ex((ip, CONFIG["AGENT_PORT"]))
        sock.close()
        
        if result == 0:
            # Port is open, try to verify it's our agent
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except:
                hostname = ip
            
            return {
                "ip": ip,
                "hostname": hostname,
                "port": CONFIG["AGENT_PORT"],
                "status": "agent_detected"
            }
        
        return None
        
    except Exception:
        return None

def request_audit_from_host(host_info):
    """Request audit from a remote host"""
    try:
        logging.info(f"Requesting audit from {host_info['ip']}")
        
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(CONFIG["TIMEOUT_SECONDS"])
        sock.connect((host_info["ip"], host_info["port"]))
        
        # Send audit request
        request = {"action": "audit", "timestamp": datetime.now().isoformat()}
        sock.send(json.dumps(request).encode() + b'\n')
        
        # Receive response
        response_data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response_data += chunk
            if b'\n' in response_data:
                break
        
        sock.close()
        
        if response_data:
            response = json.loads(response_data.decode().strip())
            return response
        
        return None
        
    except Exception as e:
        logging.error(f"Failed to request audit from {host_info['ip']}: {e}")
        return None

# ==================== PDF REPORTING ====================

def generate_pdf_report(audit_results, filename=None):
    """Generate comprehensive PDF report from audit results"""
    if not PDF_AVAILABLE:
        print(" PDF generation not available. Install reportlab: pip install reportlab")
        return None
    
    try:
        if not filename:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"audit_report_{audit_results['hostname']}_{timestamp}.pdf"
        
        # Create PDF document
        doc = SimpleDocTemplate(filename, pagesize=letter)
        styles = getSampleStyleSheet()
        story = []
        
        # Title
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            alignment=TA_CENTER
        )
        
        story.append(Paragraph("System Security Audit Report", title_style))
        story.append(Spacer(1, 20))
        
        # Executive Summary
        story.append(Paragraph("Executive Summary", styles['Heading2']))
        
        summary_data = [
            ["Hostname", audit_results["hostname"]],
            ["Audit Date", audit_results["timestamp"]],
            ["Operating System", f"{audit_results['os_info']['system']} {audit_results['os_info']['release']}"],
            ["Risk Score", str(audit_results["findings"]["risk_score"])],
            ["Security Findings", str(len(audit_results["findings"]["security"]))],
            ["Critical Issues", str(len([f for f in audit_results["findings"]["security"] if f["severity"] == "CRITICAL"]))],
        ]
        
        summary_table = Table(summary_data, colWidths=[2*inch, 4*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(summary_table)
        story.append(Spacer(1, 20))
        
        # Enhanced Security Sections
        
        # Bluetooth Security Assessment
        story.append(Paragraph("Bluetooth Security Assessment", styles['Heading2']))
        bluetooth_info = audit_results["security"]["bluetooth"]
        
        if bluetooth_info["enabled"]:
            bluetooth_status = f"Enabled ({len(bluetooth_info['paired_devices'])} paired devices)"
            if bluetooth_info["discoverable"]:
                bluetooth_status += " - DISCOVERABLE MODE ACTIVE"
        else:
            bluetooth_status = "Disabled"
        
        bluetooth_data = [
            ["Status", bluetooth_status],
            ["Adapters", str(len(bluetooth_info["adapters"]))],
            ["Paired Devices", str(len(bluetooth_info["paired_devices"]))],
            ["Discoverable", "Yes" if bluetooth_info["discoverable"] else "No"],
        ]
        
        if bluetooth_info["paired_devices"]:
            story.append(Paragraph("Paired Bluetooth Devices:", styles['Heading4']))
            device_data = [["Device Name", "Status", "Type"]]
            for device in bluetooth_info["paired_devices"][:10]:  # Limit to 10 devices
                device_data.append([
                    device.get("name", "Unknown"),
                    device.get("status", "Unknown"),
                    device.get("type", "Unknown")
                ])
            
            device_table = Table(device_data, colWidths=[2.5*inch, 1.5*inch, 1.5*inch])
            device_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 10),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            story.append(device_table)
        
        story.append(Spacer(1, 20))
        
        # RDP Security Assessment
        story.append(Paragraph("Remote Desktop Protocol (RDP) Assessment", styles['Heading2']))
        rdp_info = audit_results["security"]["rdp"]
        
        rdp_status = "Enabled" if rdp_info["enabled"] else "Disabled"
        if rdp_info["enabled"]:
            rdp_status += f" (Port {rdp_info['port']})"
        
        rdp_data = [
            ["Status", rdp_status],
            ["Port", str(rdp_info.get("port", "N/A"))],
            ["Listening", "Yes" if rdp_info.get("listening", False) else "No"],
            ["NLA Enabled", "Yes" if rdp_info.get("nla_enabled", False) else "No"],
            ["Encryption Level", rdp_info.get("encryption_level", "Unknown")],
        ]
        
        rdp_table = Table(rdp_data, colWidths=[2*inch, 4*inch])
        rdp_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(rdp_table)
        story.append(Spacer(1, 20))
        
        # Security Findings
        if audit_results["findings"]["security"]:
            story.append(Paragraph("Security Findings", styles['Heading2']))
            
            # Group findings by severity
            severity_groups = {}
            for finding in audit_results["findings"]["security"]:
                severity = finding["severity"]
                if severity not in severity_groups:
                    severity_groups[severity] = []
                severity_groups[severity].append(finding)
            
            for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                if severity in severity_groups:
                    story.append(Paragraph(f"{severity} Severity Issues", styles['Heading3']))
                    
                    findings_data = [["Test ID", "Category", "Description", "Recommendation"]]
                    
                    for finding in severity_groups[severity][:10]:  # Limit to 10 per severity
                        findings_data.append([
                            finding["test_id"],
                            finding["category"],
                            finding["description"][:50] + "..." if len(finding["description"]) > 50 else finding["description"],
                            finding["recommendation"][:50] + "..." if len(finding["recommendation"]) > 50 else finding["recommendation"]
                        ])
                    
                    findings_table = Table(findings_data, colWidths=[1*inch, 1*inch, 2*inch, 2*inch])
                    findings_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, 0), 8),
                        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                        ('GRID', (0, 0), (-1, -1), 1, colors.black),
                        ('FONTSIZE', (0, 1), (-1, -1), 8),
                    ]))
                    
                    story.append(findings_table)
                    story.append(Spacer(1, 12))
        
        # Hardware Information
        story.append(PageBreak())
        story.append(Paragraph("Hardware Information", styles['Heading2']))
        
        hardware_data = [
            ["Component", "Details"],
            ["CPU Model", audit_results["hardware"]["cpu"].get("model", "Unknown")],
            ["CPU Cores", f"{audit_results['hardware']['cpu'].get('cores_physical', 0)} physical / {audit_results['hardware']['cpu'].get('cores_logical', 0)} logical"],
            ["CPU Usage", f"{audit_results['hardware']['cpu'].get('usage_percent', 0)}%"],
            ["Total Memory", f"{audit_results['hardware']['memory'].get('total_gb', 0)} GB"],
            ["Memory Usage", f"{audit_results['hardware']['memory'].get('usage_percent', 0)}%"],
            ["Memory Type", audit_results["hardware"]["memory"].get("type", "Unknown")],
        ]
        
        hardware_table = Table(hardware_data, colWidths=[2*inch, 4*inch])
        hardware_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(hardware_table)
        story.append(Spacer(1, 20))
        
        # Network Information
        story.append(Paragraph("Network Configuration", styles['Heading2']))
        
        wifi_status = "Connected" if audit_results["security"]["network"]["wifi"]["connected"] else "Disconnected"
        if audit_results["security"]["network"]["wifi"]["connected"]:
            wifi_status += f" ({audit_results['security']['network']['wifi']['ip_address']})"
        
        ethernet_status = "Connected" if audit_results["security"]["network"]["ethernet"]["connected"] else "Disconnected"
        if audit_results["security"]["network"]["ethernet"]["connected"]:
            ethernet_status += f" ({audit_results['security']['network']['ethernet']['ip_address']})"
        
        network_data = [
            ["Connection Type", "Status"],
            ["Wi-Fi", wifi_status],
            ["Ethernet", ethernet_status],
            ["Firewall", audit_results["security"]["firewall_status"].get("status", "Unknown")],
            ["Open Ports", str(len(audit_results["security"]["open_ports"]))],
        ]
        
        network_table = Table(network_data, colWidths=[2*inch, 4*inch])
        network_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(network_table)
        
        # Build PDF
        doc.build(story)
        
        print(f" PDF report generated: {filename}")
        logging.info(f"PDF report generated: {filename}")
        return filename
        
    except Exception as e:
        logging.error(f"PDF generation failed: {e}")
        print(f" PDF generation failed: {e}")
        return None

# ==================== DASHBOARD FUNCTIONALITY ====================

# ==================== ENHANCED GUI DASHBOARD WITH MATCHING INTERFACE ====================

class DatabaseManager:
    """Manages SQLite database for audit results"""
    
    def __init__(self, db_file=CONFIG["DB_FILE"]):
        self.db_file = db_file
        self.init_database()
    
    def init_database(self):
        """Initialize database tables"""
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audit_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hostname TEXT NOT NULL,
                    ip_address TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    hardware_info TEXT,
                    security_info TEXT,
                    software_info TEXT,
                    security_findings TEXT,
                    compliance_findings TEXT,
                    vulnerability_findings TEXT,
                    risk_score INTEGER,
                    status TEXT DEFAULT 'completed'
                )
            """)
            
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS network_hosts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE,
                    hostname TEXT,
                    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
                    agent_running BOOLEAN DEFAULT FALSE,
                    last_audit DATETIME,
                    status TEXT DEFAULT 'discovered'
                )
            """)
            
            conn.commit()
    
    def store_audit_result(self, hostname, ip_address, hardware_info, security_info, 
                          software_info, security_findings, compliance_findings, 
                          vulnerability_findings, risk_score):
        """Store complete audit result"""
        try:
            with sqlite3.connect(self.db_file) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO audit_results 
                    (hostname, ip_address, hardware_info, security_info, software_info,
                     security_findings, compliance_findings, vulnerability_findings, risk_score)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    hostname, 
                    ip_address, 
                    json.dumps(hardware_info, default=str),
                    json.dumps(security_info, default=str),
                    json.dumps(software_info, default=str),
                    json.dumps(security_findings, default=str),
                    json.dumps(compliance_findings, default=str),
                    json.dumps(vulnerability_findings, default=str),
                    risk_score
                ))
                conn.commit()
                logging.info(f"Stored audit result for {hostname} ({ip_address})")
        except Exception as e:
            logging.error(f"Failed to store audit result: {e}")
            raise
    
    def get_audit_results(self, limit=100):
        """Get recent audit results"""
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM audit_results 
                ORDER BY timestamp DESC 
                LIMIT ?
            """, (limit,))
            return cursor.fetchall()
    
    def get_network_summary(self):
        """Get network summary statistics"""
        with sqlite3.connect(self.db_file) as conn:
            cursor = conn.cursor()
            
            cursor.execute("SELECT COUNT(*) FROM audit_results")
            total_audited = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM audit_results WHERE risk_score > 50")
            high_risk = cursor.fetchone()[0]
            
            cursor.execute("""
                SELECT COUNT(*) FROM audit_results 
                WHERE timestamp > datetime('now', '-1 day')
            """)
            recent_audits = cursor.fetchone()[0]
            
            return {
                "total_audited": total_audited,
                "high_risk": high_risk,
                "recent_audits": recent_audits
            }

class NetworkScanner:
    """Discovers and manages network hosts"""
    
    def __init__(self):
        self.db = DatabaseManager()
    
    def discover_network(self, network_range=None):
        """Discover hosts on the network"""
        if not network_range:
            network_range = self.get_local_network_range()
        
        hosts = []
        print(f"Scanning network: {network_range}")
        
        try:
            network = ipaddress.ip_network(network_range, strict=False)
            
            with ThreadPoolExecutor(max_workers=50) as executor:
                futures = {
                    executor.submit(self.ping_host, str(ip)): str(ip) 
                    for ip in network.hosts()
                }
                
                for future in as_completed(futures):
                    ip = futures[future]
                    try:
                        if future.result():
                            hostname = self.get_hostname(ip)
                            hosts.append({"ip": ip, "hostname": hostname})
                            print(f"Found host: {ip} ({hostname})")
                    except Exception as e:
                        logging.warning(f"Error checking {ip}: {e}")
        
        except Exception as e:
            print(f"Network discovery failed: {e}")
            logging.error(f"Network discovery failed: {e}")
        
        return hosts
    
    def get_local_network_range(self):
        """Auto-detect local network range"""
        try:
            if platform.system() == "Windows":
                result = safe_run_command("ipconfig", timeout=10)
                if result:
                    for line in result.split('\n'):
                        if 'IPv4 Address' in line and ':' in line:
                            ip = line.split(':')[1].strip()
                            if not ip.startswith('169.254'):
                                network = '.'.join(ip.split('.')[:-1]) + '.0/24'
                                return network
            else:
                result = safe_run_command("ip route show default", timeout=10)
                if result:
                    pass
            
            return "192.168.1.0/24"
            
        except Exception:
            return "192.168.1.0/24"
    
    def ping_host(self, ip):
        """Check if host is reachable"""
        try:
            if platform.system() == "Windows":
                result = safe_run_command(f"ping -n 1 -w 1000 {ip}", timeout=3)
                return result and "TTL=" in result
            else:
                result = safe_run_command(f"ping -c 1 -W 1 {ip}", timeout=3)
                return result and "1 received" in result
        except Exception:
            return False
    
    def get_hostname(self, ip):
        """Get hostname for IP address"""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except Exception:
            return "Unknown"
    
    def check_agent_running(self, ip, port=CONFIG["AGENT_PORT"]):
        """Check if agent is running on host"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(CONFIG["NETWORK_SCAN_TIMEOUT"])
            result = sock.connect_ex((ip, port))
            sock.close()
            
            if result == 0:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(CONFIG["NETWORK_SCAN_TIMEOUT"])
                sock.connect((ip, port))
                sock.send(b"PING")
                response = sock.recv(1024).decode('utf-8')
                sock.close()
                return response == "PONG"
            
            return False
            
        except Exception:
            return False
    
    def request_audit(self, ip, port=CONFIG["AGENT_PORT"]):
        """Request audit from remote agent"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(CONFIG["TIMEOUT_SECONDS"])
            sock.connect((ip, port))
            sock.send(b"AUDIT")
            
            data = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                
            sock.close()
            
            audit_data = json.loads(data.decode('utf-8'))
            return audit_data
            
        except Exception as e:
            logging.error(f"Failed to request audit from {ip}: {e}")
            return None

class AuditDashboard:
    """Enhanced GUI Dashboard with matching interface from first code"""
    
    def __init__(self):
        if not GUI_AVAILABLE:
            raise RuntimeError("Tkinter not available - cannot create dashboard")
        
        self.root = tk.Tk()
        self.root.title("Enterprise Network Audit Dashboard")
        self.root.geometry("1400x900")
        
        self.db = DatabaseManager()
        self.scanner = NetworkScanner()
        self.discovered_hosts = []
        
        self.setup_gui()
    
    def setup_gui(self):
        """Setup GUI components with enhanced PDF functionality"""
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Network Discovery Tab
        self.discovery_frame = ttk.Frame(notebook)
        notebook.add(self.discovery_frame, text="Network Discovery")
        self.setup_discovery_tab()
        
        # Audit Results Tab
        self.results_frame = ttk.Frame(notebook)
        notebook.add(self.results_frame, text="Audit Results")
        self.setup_results_tab()
        
        # Security Overview Tab
        self.security_frame = ttk.Frame(notebook)
        notebook.add(self.security_frame, text="Security Overview")
        self.setup_security_tab()
        
        # Reports Tab (Enhanced)
        self.reports_frame = ttk.Frame(notebook)
        notebook.add(self.reports_frame, text="Reports & Export")
        self.setup_enhanced_reports_tab()
    
    def setup_discovery_tab(self):
        """Setup network discovery tab"""
        control_frame = ttk.LabelFrame(self.discovery_frame, text="Network Discovery")
        control_frame.pack(fill=tk.X, padx=5, pady=5)
        
        ttk.Label(control_frame, text="Network Range:").pack(side=tk.LEFT, padx=5)
        self.network_entry = ttk.Entry(control_frame, width=20)
        self.network_entry.pack(side=tk.LEFT, padx=5)
        self.network_entry.insert(0, "192.168.1.0/24")
        
        ttk.Button(control_frame, text="Discover Hosts", 
                  command=self.discover_hosts).pack(side=tk.LEFT, padx=5)
        ttk.Button(control_frame, text="Check Agents", 
                  command=self.check_agents).pack(side=tk.LEFT, padx=5)
        ttk.Button(control_frame, text="Audit Selected", 
                  command=self.audit_selected).pack(side=tk.LEFT, padx=5)
        ttk.Button(control_frame, text="Self Audit", 
                  command=self.perform_self_audit).pack(side=tk.LEFT, padx=5)
        
        list_frame = ttk.LabelFrame(self.discovery_frame, text="Discovered Hosts")
        list_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        columns = ("IP", "Hostname", "Agent Status", "Last Audit", "Risk Score")
        self.host_tree = ttk.Treeview(list_frame, columns=columns, show="headings")
        
        for col in columns:
            self.host_tree.heading(col, text=col)
            self.host_tree.column(col, width=120)
        
        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.host_tree.yview)
        self.host_tree.configure(yscrollcommand=scrollbar.set)
        
        self.host_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
    
    def setup_results_tab(self):
        """Setup audit results tab with PDF download button"""
        # Control buttons frame
        control_frame = ttk.Frame(self.results_frame)
        control_frame.pack(fill=tk.X, padx=5, pady=5)
        
        ttk.Button(control_frame, text="Refresh Results", 
                  command=self.refresh_data).pack(side=tk.LEFT, padx=5)
        ttk.Button(control_frame, text="📄 Download All as PDF", 
                  command=self.download_comprehensive_pdf).pack(side=tk.RIGHT, padx=5)
        
        # Create main paned window for resizable panels
        main_paned = ttk.PanedWindow(self.results_frame, orient=tk.VERTICAL)
        main_paned.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Results list frame
        list_frame = ttk.LabelFrame(main_paned, text="Recent Audit Results")
        main_paned.add(list_frame, weight=3)
        
        columns = ("Hostname", "IP", "Timestamp", "Risk Score", "Findings")
        self.results_tree = ttk.Treeview(list_frame, columns=columns, show="headings")
        
        for col in columns:
            self.results_tree.heading(col, text=col)
            self.results_tree.column(col, width=120)
        
        scrollbar2 = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.results_tree.yview)
        self.results_tree.configure(yscrollcommand=scrollbar2.set)
        
        self.results_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar2.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Details frame with expand/collapse functionality
        self.details_container = ttk.Frame(main_paned)
        main_paned.add(self.details_container, weight=2)
        
        # Details header with expand/collapse button
        details_header = ttk.Frame(self.details_container)
        details_header.pack(fill=tk.X, padx=2, pady=2)
        
        self.details_expanded = tk.BooleanVar(value=True)
        self.expand_button = ttk.Button(details_header, text="🔽", width=3, 
                                       command=self.toggle_details_panel)
        self.expand_button.pack(side=tk.RIGHT, padx=5)
        
        ttk.Label(details_header, text="Comprehensive Audit Details (Click host to view)", 
                 font=("Arial", 10, "bold")).pack(side=tk.LEFT, padx=5)
        
        # Details text area
        self.detail_text = scrolledtext.ScrolledText(self.details_container, height=12, wrap=tk.WORD)
        self.detail_text.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        # Keep existing click functionality
        self.results_tree.bind("<<TreeviewSelect>>", self.show_audit_details)
    
    def setup_security_tab(self):
        """Setup security overview tab"""
        summary_frame = ttk.LabelFrame(self.security_frame, text="Security Summary")
        summary_frame.pack(fill=tk.X, padx=5, pady=5)
        
        self.summary_labels = {}
        row = 0
        for metric in ["Total Hosts", "High Risk Hosts", "Recent Audits", "Critical Findings"]:
            ttk.Label(summary_frame, text=f"{metric}:").grid(row=row, column=0, sticky=tk.W, padx=5)
            label = ttk.Label(summary_frame, text="0", font=("Arial", 12, "bold"))
            label.grid(row=row, column=1, sticky=tk.W, padx=5)
            self.summary_labels[metric] = label
            row += 1
        
        findings_frame = ttk.LabelFrame(self.security_frame, text="Top Security Findings")
        findings_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        columns = ("Severity", "Category", "Description", "Affected Hosts")
        self.findings_tree = ttk.Treeview(findings_frame, columns=columns, show="headings")
        
        for col in columns:
            self.findings_tree.heading(col, text=col)
            self.findings_tree.column(col, width=150)
        
        scrollbar3 = ttk.Scrollbar(findings_frame, orient=tk.VERTICAL, command=self.findings_tree.yview)
        self.findings_tree.configure(yscrollcommand=scrollbar3.set)
        
        self.findings_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar3.pack(side=tk.RIGHT, fill=tk.Y)
    
    def toggle_details_panel(self):
        """Toggle the details panel between expanded and collapsed states"""
        if self.details_expanded.get():
            # Collapse
            self.detail_text.pack_forget()
            self.expand_button.config(text="🔼")
            self.details_expanded.set(False)
        else:
            # Expand
            self.detail_text.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
            self.expand_button.config(text="🔽")
            self.details_expanded.set(True)
    
    def setup_enhanced_reports_tab(self):
        """Setup enhanced reports tab with PDF functionality"""
        # PDF Status Frame
        status_frame = ttk.LabelFrame(self.reports_frame, text="PDF Export Status")
        status_frame.pack(fill=tk.X, padx=5, pady=5)
        
        if PDF_AVAILABLE:
            ttk.Label(status_frame, text="✅ PDF Export Available", 
                     foreground="green").pack(side=tk.LEFT, padx=5)
        else:
            ttk.Label(status_frame, text="❌ PDF Export Unavailable (pip install reportlab)", 
                     foreground="red").pack(side=tk.LEFT, padx=5)
        
        # Export Controls Frame
        export_frame = ttk.LabelFrame(self.reports_frame, text="Export Options")
        export_frame.pack(fill=tk.X, padx=5, pady=5)
        
        # Export type selection
        self.export_type = tk.StringVar(value="comprehensive")
        ttk.Radiobutton(export_frame, text="Comprehensive Report (All Hosts)", 
                       variable=self.export_type, value="comprehensive").pack(anchor=tk.W, padx=5)
        ttk.Radiobutton(export_frame, text="Executive Summary", 
                       variable=self.export_type, value="executive").pack(anchor=tk.W, padx=5)
        ttk.Radiobutton(export_frame, text="Technical Details", 
                       variable=self.export_type, value="technical").pack(anchor=tk.W, padx=5)
        
        # Export buttons
        button_frame = ttk.Frame(export_frame)
        button_frame.pack(fill=tk.X, pady=10)
        
        ttk.Button(button_frame, text="📄 Generate PDF Report", 
                  command=self.download_comprehensive_pdf).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="📊 Export CSV Data", 
                  command=self.export_csv).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="📋 Generate Text Report", 
                  command=self.generate_text_report).pack(side=tk.LEFT, padx=5)
        
        # Report Preview Frame
        preview_frame = ttk.LabelFrame(self.reports_frame, text="Report Preview")
        preview_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        self.report_text = scrolledtext.ScrolledText(preview_frame)
        self.report_text.pack(fill=tk.BOTH, expand=True)
    
    def download_comprehensive_pdf(self):
        """Generate and download comprehensive PDF report merging all host data"""
        if not PDF_AVAILABLE:
            messagebox.showerror("PDF Error", 
                "PDF generation requires reportlab library.\nInstall with: pip install reportlab")
            return
        
        try:
            # Get file location
            filename = filedialog.asksaveasfilename(
                defaultextension=".pdf",
                filetypes=[("PDF files", "*.pdf")],
                initialfile=f"enterprise_audit_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
            )
            
            if not filename:
                return
            
            # Show progress
            progress_window = self.show_progress_window("Generating PDF Report...")
            
            # Generate PDF based on selected type
            export_type = self.export_type.get()
            if export_type == "comprehensive":
                success = self.generate_comprehensive_pdf(filename, progress_window)
            elif export_type == "executive":
                success = self.generate_executive_pdf(filename, progress_window)
            else:
                success = self.generate_technical_pdf(filename, progress_window)
            
            progress_window.destroy()
            
            if success:
                messagebox.showinfo("PDF Generated", 
                    f"Report successfully generated!\n\nLocation: {filename}")
                
                # Ask if user wants to open the file
                if messagebox.askyesno("Open PDF", "Would you like to open the generated PDF?"):
                    self.open_file(filename)
            else:
                messagebox.showerror("PDF Error", "Failed to generate PDF report.")
                
        except Exception as e:
            messagebox.showerror("PDF Error", f"Error generating PDF: {str(e)}")
    
    def generate_comprehensive_pdf(self, filename, progress_window):
        """Generate comprehensive PDF with enhanced Bluetooth & RDP analysis"""
        try:
            # Create PDF document
            doc = SimpleDocTemplate(filename, pagesize=A4, topMargin=0.5*inch, bottomMargin=0.5*inch)
            styles = getSampleStyleSheet()
            story = []
            
            # Custom styles
            title_style = ParagraphStyle(
                'ReportTitle',
                parent=styles['Heading1'],
                fontSize=18,
                spaceAfter=20,
                alignment=TA_CENTER,
                textColor=colors.black,
                fontName='Helvetica-Bold'
            )
            
            section_style = ParagraphStyle(
                'SectionHeader',
                parent=styles['Heading2'],
                fontSize=14,
                spaceAfter=10,
                spaceBefore=15,
                textColor=colors.black,
                fontName='Helvetica-Bold'
            )
            
            content_style = ParagraphStyle(
                'ContentText',
                parent=styles['Normal'],
                fontSize=10,
                spaceAfter=5,
                textColor=colors.black,
                fontName='Helvetica'
            )
            
            # Update progress
            self.update_progress(progress_window, "Collecting audit data...")
            
            # Get audit data
            try:
                results = self.db.get_audit_results(100)
            except Exception as e:
                print(f"Database error: {e}")
                results = []
            
            # Get latest result for formatting
            latest_result = results[0] if results else None
            
            # Initialize data with safe defaults
            hardware_info = {}
            security_info = {}
            security_findings = []
            compliance_findings = []
            vulnerability_findings = []
            risk_score = 0
            
            # Parse data safely with comprehensive error handling
            if latest_result and len(latest_result) > 6:
                # Parse hardware info
                try:
                    if len(latest_result) > 4 and latest_result[4]:
                        hardware_data = latest_result[4]
                        if isinstance(hardware_data, str):
                            try:
                                hardware_info = json.loads(hardware_data)
                                if not isinstance(hardware_info, dict):
                                    hardware_info = {}
                            except json.JSONDecodeError:
                                hardware_info = {}
                        elif isinstance(hardware_data, dict):
                            hardware_info = hardware_data
                        else:
                            hardware_info = {}
                    else:
                        hardware_info = {}
                except Exception as e:
                    print(f"Error parsing hardware_info: {e}")
                    hardware_info = {}
                
                # Parse security info
                try:
                    if len(latest_result) > 5 and latest_result[5]:
                        security_data = latest_result[5]
                        if isinstance(security_data, str):
                            try:
                                security_info = json.loads(security_data)
                                if not isinstance(security_info, dict):
                                    security_info = {}
                            except json.JSONDecodeError:
                                security_info = {}
                        elif isinstance(security_data, dict):
                            security_info = security_data
                        else:
                            security_info = {}
                    else:
                        security_info = {}
                except Exception as e:
                    print(f"Error parsing security_info: {e}")
                    security_info = {}
                
                # Parse security findings
                try:
                    if len(latest_result) > 6 and latest_result[6]:
                        findings_data = latest_result[6]
                        if isinstance(findings_data, str):
                            try:
                                parsed_findings = json.loads(findings_data)
                                if isinstance(parsed_findings, list):
                                    security_findings = parsed_findings
                                else:
                                    security_findings = []
                            except json.JSONDecodeError:
                                security_findings = []
                        elif isinstance(findings_data, list):
                            security_findings = findings_data
                        else:
                            security_findings = []
                        
                        # Validate each finding is a dict
                        validated_findings = []
                        if isinstance(security_findings, list):
                            for item in security_findings:
                                if isinstance(item, dict):
                                    validated_findings.append(item)
                                elif isinstance(item, str):
                                    try:
                                        parsed_item = json.loads(item)
                                        if isinstance(parsed_item, dict):
                                            validated_findings.append(parsed_item)
                                    except:
                                        pass
                        security_findings = validated_findings
                    else:
                        security_findings = []
                except Exception as e:
                    print(f"Error parsing security_findings: {e}")
                    security_findings = []
                
                # Parse risk score
                try:
                    if len(latest_result) > 10 and latest_result[10] is not None:
                        if isinstance(latest_result[10], (int, float)):
                            risk_score = int(latest_result[10])
                        elif isinstance(latest_result[10], str) and latest_result[10].isdigit():
                            risk_score = int(latest_result[10])
                        else:
                            risk_score = 0
                    else:
                        risk_score = 0
                except Exception as e:
                    print(f"Error parsing risk_score: {e}")
                    risk_score = 0
            
            if not results:
                # Generate sample data structure when no data is available
                story.append(Paragraph("Enhanced Enterprise Network Audit Report", title_style))
                story.append(Spacer(1, 0.2*inch))
                story.append(Paragraph("No audit data available. Please run an audit first.", content_style))
                story.append(Spacer(1, 0.2*inch))
                story.append(Paragraph("To perform an audit:", content_style))
                story.append(Paragraph("1. Run: python deploy.py --audit (for standalone audit)", content_style))
                story.append(Paragraph("2. Or click 'Self Audit' button in the dashboard", content_style))
                story.append(Paragraph("3. Or discover and audit network hosts", content_style))
                doc.build(story)
                return True
            
            # PAGE 1: Enhanced System Overview
            story.append(Paragraph("ENHANCED ENTERPRISE SYSTEM AUDIT REPORT", title_style))
            story.append(Paragraph("Advanced Bluetooth & RDP Security Analysis", content_style))
            story.append(Spacer(1, 0.3*inch))
            
            # Header border
            story.append(Paragraph("=" * 120, content_style))
            
            # System metadata
            hostname = latest_result[1] if latest_result and len(latest_result) > 1 else platform.node()
            story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", content_style))
            story.append(Paragraph(f"Hostname: {hostname}", content_style))
            story.append(Paragraph(f"Operating System: {platform.system()} {platform.release()}", content_style))
            story.append(Paragraph(f"Architecture: {platform.machine()}", content_style))
            story.append(Spacer(1, 0.2*inch))
            
            # Enhanced Security Overview
            story.append(Paragraph("Enhanced Security Overview:", section_style))
            
            # Bluetooth Analysis
            bluetooth_info = security_info.get('bluetooth', {})
            if bluetooth_info.get('enabled'):
                bluetooth_status = f"ENABLED ({len(bluetooth_info.get('paired_devices', []))} paired devices)"
                if bluetooth_info.get('discoverable'):
                    bluetooth_status += " - ⚠️ DISCOVERABLE MODE ACTIVE"
                story.append(Paragraph(f"Bluetooth: {bluetooth_status}", content_style))
            else:
                story.append(Paragraph("Bluetooth: DISABLED ✓", content_style))
            
            # RDP Analysis
            rdp_info = security_info.get('rdp', {})
            if rdp_info.get('enabled'):
                rdp_status = f"ENABLED (Port {rdp_info.get('port', 3389)})"
                if rdp_info.get('port') == 3389:
                    rdp_status += " - ⚠️ DEFAULT PORT"
                if not rdp_info.get('nla_enabled'):
                    rdp_status += " - ⚠️ NO NLA"
                story.append(Paragraph(f"RDP: {rdp_status}", content_style))
            else:
                story.append(Paragraph("RDP: DISABLED ✓", content_style))
            
            # Hardware info with safe access
            cpu_model = "Unknown CPU"
            memory_gb = 0
            if isinstance(hardware_info, dict) and hardware_info.get('cpu') and isinstance(hardware_info['cpu'], dict):
                cpu_model = hardware_info['cpu'].get('model', 'Unknown CPU')
            if isinstance(hardware_info, dict) and hardware_info.get('memory') and isinstance(hardware_info['memory'], dict):
                memory_gb = hardware_info['memory'].get('total_gb', 0)
            
            story.append(Paragraph(f"Hardware: {cpu_model} | {memory_gb} GB RAM", content_style))
            
            # Network status with safe access
            network_info = {}
            wifi_info = {}
            ethernet_info = {}
            
            if isinstance(security_info, dict) and security_info.get('network') and isinstance(security_info['network'], dict):
                network_info = security_info['network']
                if network_info.get('wifi') and isinstance(network_info['wifi'], dict):
                    wifi_info = network_info['wifi']
                if network_info.get('ethernet') and isinstance(network_info['ethernet'], dict):
                    ethernet_info = network_info['ethernet']
            
            if wifi_info.get('connected'):
                ip_addr = wifi_info.get('ip_address', 'Unknown')
                story.append(Paragraph(f"Network: Connected via Wi-Fi (IP: {ip_addr})", content_style))
            elif ethernet_info.get('connected'):
                ip_addr = ethernet_info.get('ip_address', 'Unknown')
                story.append(Paragraph(f"Network: Connected via Ethernet (IP: {ip_addr})", content_style))
            else:
                story.append(Paragraph("Network: No active connection detected", content_style))
            
            story.append(Spacer(1, 0.2*inch))
            
            # Enhanced Bluetooth & RDP Details
            story.append(PageBreak())
            story.append(Paragraph("ENHANCED BLUETOOTH & RDP SECURITY ANALYSIS", section_style))
            story.append(Paragraph("=" * 120, content_style))
            
            # Bluetooth Security Details
            story.append(Paragraph("Bluetooth Security Assessment:", section_style))
            if bluetooth_info.get('enabled'):
                story.append(Paragraph(f"Status: ENABLED", content_style))
                story.append(Paragraph(f"Adapters Found: {len(bluetooth_info.get('adapters', []))}", content_style))
                story.append(Paragraph(f"Paired Devices: {len(bluetooth_info.get('paired_devices', []))}", content_style))
                story.append(Paragraph(f"Discoverable Mode: {'YES - SECURITY RISK' if bluetooth_info.get('discoverable') else 'NO'}", content_style))
                
                if bluetooth_info.get('paired_devices'):
                    story.append(Paragraph("Paired Device Details:", content_style))
                    for i, device in enumerate(bluetooth_info['paired_devices'][:5], 1):
                        device_name = device.get('name', 'Unknown Device')
                        device_status = device.get('status', 'Unknown')
                        story.append(Paragraph(f"  {i}. {device_name} - Status: {device_status}", content_style))
            else:
                story.append(Paragraph("Status: DISABLED (Recommended for security)", content_style))
            
            story.append(Spacer(1, 0.2*inch))
            
            # RDP Security Details
            story.append(Paragraph("RDP Security Assessment:", section_style))
            if rdp_info.get('enabled'):
                story.append(Paragraph(f"Status: ENABLED", content_style))
                story.append(Paragraph(f"Port: {rdp_info.get('port', 3389)}", content_style))
                story.append(Paragraph(f"Network Level Authentication: {'ENABLED' if rdp_info.get('nla_enabled') else 'DISABLED - SECURITY RISK'}", content_style))
                story.append(Paragraph(f"Encryption Level: {rdp_info.get('encryption_level', 'Unknown')}", content_style))
                story.append(Paragraph(f"Terminal Services: {'RUNNING' if rdp_info.get('terminal_services_running') else 'STOPPED'}", content_style))
                
                # RDP Services (Linux)
                if rdp_info.get('services'):
                    story.append(Paragraph("Remote Access Services:", content_style))
                    for service in rdp_info['services']:
                        story.append(Paragraph(f"  • {service}", content_style))
            else:
                story.append(Paragraph("Status: DISABLED (Recommended for security)", content_style))
            
            # Calculate security metrics
            try:
                critical_findings = 0
                high_findings = 0
                medium_findings = 0
                
                if isinstance(security_findings, list):
                    for f in security_findings:
                        if isinstance(f, dict):
                            severity = f.get('severity') if isinstance(f, dict) else None
                            if severity == 'CRITICAL':
                                critical_findings += 1
                            elif severity == 'HIGH':
                                high_findings += 1
                            elif severity == 'MEDIUM':
                                medium_findings += 1
                                
            except Exception as e:
                print(f"Error calculating metrics: {e}")
                critical_findings = high_findings = medium_findings = 0
            
            # Security Summary
            story.append(PageBreak())
            story.append(Paragraph("SECURITY FINDINGS SUMMARY", section_style))
            story.append(Paragraph("=" * 120, content_style))
            
            story.append(Paragraph(f"Total Security Findings: {len(security_findings)}", content_style))
            story.append(Paragraph(f"  +-- Critical: {critical_findings}", content_style))
            story.append(Paragraph(f"  +-- High: {high_findings}", content_style))
            story.append(Paragraph(f"  +-- Medium: {medium_findings}", content_style))
            story.append(Paragraph(f"Risk Score: {risk_score}", content_style))
            
            # Top Bluetooth/RDP findings
            bluetooth_rdp_findings = [f for f in security_findings if isinstance(f, dict) and f.get('category') in ['BLUETOOTH', 'RDP']]
            if bluetooth_rdp_findings:
                story.append(Paragraph("Critical Bluetooth & RDP Security Issues:", section_style))
                for i, finding in enumerate(bluetooth_rdp_findings[:5], 1):
                    severity = finding.get('severity', 'UNKNOWN')
                    description = finding.get('description', 'Unknown')
                    recommendation = finding.get('recommendation', 'Review and remediate')
                    
                    story.append(Paragraph(f"{i}. [{severity}] {description}", content_style))
                    story.append(Paragraph(f"   Recommendation: {recommendation}", content_style))
                    story.append(Spacer(1, 0.05*inch))
            
            # Update progress
            self.update_progress(progress_window, "Finalizing PDF...")
            
            # Build PDF
            doc.build(story)
            return True
            
        except Exception as e:
            print(f"Error generating comprehensive PDF: {e}")
            import traceback
            traceback.print_exc()
            return False
    
    def generate_executive_pdf(self, filename, progress_window):
        """Generate executive summary PDF"""
        try:
            doc = SimpleDocTemplate(filename, pagesize=A4)
            styles = getSampleStyleSheet()
            story = []
            
            # Title
            story.append(Paragraph("Enterprise Security Audit - Executive Summary", styles['Title']))
            story.append(Spacer(1, 0.3*inch))
            
            # Get summary data
            summary = self.db.get_network_summary()
            results = self.db.get_audit_results(50)
            
            # Executive metrics
            if results:
                avg_risk = sum(r[10] or 0 for r in results) / len(results)
                high_risk_count = len([r for r in results if (r[10] or 0) > 50])
                
                exec_data = [
                    ['Metric', 'Value', 'Status'],
                    ['Total Hosts Audited', str(summary['total_audited']), '✓'],
                    ['Average Risk Score', f"{avg_risk:.1f}", '⚠️' if avg_risk > 30 else '✓'],
                    ['High Risk Hosts', str(high_risk_count), '❌' if high_risk_count > 0 else '✓'],
                    ['Recent Audits', str(summary['recent_audits']), '✓']
                ]
                
                exec_table = Table(exec_data)
                exec_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.darkblue),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold')
                ]))
                
                story.append(exec_table)
            
            # Recommendations
            story.append(Spacer(1, 0.3*inch))
            story.append(Paragraph("Key Recommendations", styles['Heading2']))
            story.append(Paragraph("1. Address high-risk hosts immediately", styles['Normal']))
            story.append(Paragraph("2. Review Bluetooth and RDP configurations", styles['Normal']))
            story.append(Paragraph("3. Implement regular security audits", styles['Normal']))
            
            doc.build(story)
            return True
            
        except Exception as e:
            print(f"Error generating executive PDF: {e}")
            return False
    
    def generate_technical_pdf(self, filename, progress_window):
        """Generate technical details PDF"""
        try:
            doc = SimpleDocTemplate(filename, pagesize=A4)
            styles = getSampleStyleSheet()
            story = []
            
            # Title
            story.append(Paragraph("Enterprise Security Audit - Technical Report", styles['Title']))
            story.append(Spacer(1, 0.3*inch))
            
            # Get all findings across all hosts
            results = self.db.get_audit_results(100)
            all_findings = []
            
            for result in results:
                try:
                    findings = json.loads(result[6] or "[]")
                    for finding in findings:
                        finding['hostname'] = result[1]
                        all_findings.append(finding)
                except json.JSONDecodeError:
                    continue
            
            # Group findings by severity
            severity_groups = {}
            for finding in all_findings:
                severity = finding.get('severity', 'Unknown')
                if severity not in severity_groups:
                    severity_groups[severity] = []
                severity_groups[severity].append(finding)
            
            # Add findings by severity
            for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
                if severity in severity_groups:
                    story.append(Paragraph(f"{severity} Severity Findings", styles['Heading2']))
                    
                    findings_data = [['Host', 'Category', 'Description']]
                    for finding in severity_groups[severity][:20]:  # Limit per severity
                        findings_data.append([
                            finding.get('hostname', 'Unknown'),
                            finding.get('category', 'Unknown'),
                            finding.get('description', 'Unknown')[:60] + '...' if len(finding.get('description', '')) > 60 else finding.get('description', 'Unknown')
                        ])
                    
                    findings_table = Table(findings_data, colWidths=[1.5*inch, 1.5*inch, 3.5*inch])
                    findings_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey),
                        ('GRID', (0, 0), (-1, -1), 1, colors.black),
                        ('FONTSIZE', (0, 0), (-1, -1), 9),
                        ('VALIGN', (0, 0), (-1, -1), 'TOP')
                    ]))
                    
                    story.append(findings_table)
                    story.append(Spacer(1, 0.2*inch))
            
            doc.build(story)
            return True
            
        except Exception as e:
            print(f"Error generating technical PDF: {e}")
            return False
    
    def show_progress_window(self, message):
        """Show progress window during PDF generation"""
        progress_window = tk.Toplevel(self.root)
        progress_window.title("Generating Report")
        progress_window.geometry("400x100")
        progress_window.transient(self.root)
        progress_window.grab_set()
        
        # Center the window
        progress_window.update_idletasks()
        x = (progress_window.winfo_screenwidth() // 2) - (400 // 2)
        y = (progress_window.winfo_screenheight() // 2) - (100 // 2)
        progress_window.geometry(f"400x100+{x}+{y}")
        
        progress_label = ttk.Label(progress_window, text=message)
        progress_label.pack(pady=20)
        
        progress_bar = ttk.Progressbar(progress_window, mode='indeterminate')
        progress_bar.pack(pady=10, padx=20, fill=tk.X)
        progress_bar.start()
        
        progress_window.progress_label = progress_label
        progress_window.update()
        
        return progress_window
    
    def update_progress(self, progress_window, message):
        """Update progress window message"""
        if progress_window and hasattr(progress_window, 'progress_label'):
            progress_window.progress_label.config(text=message)
            progress_window.update()
    
    def open_file(self, filename):
        """Open file with default system application"""
        try:
            if platform.system() == 'Windows':
                os.startfile(filename)
            elif platform.system() == 'Darwin':  # macOS
                subprocess.call(['open', filename])
            else:  # Linux
                subprocess.call(['xdg-open', filename])
        except Exception as e:
            print(f"Could not open file: {e}")
    
    def generate_text_report(self):
        """Generate text report and display in preview"""
        try:
            results = self.db.get_audit_results(50)
            
            report = f"""ENHANCED ENTERPRISE SECURITY AUDIT REPORT
========================================

Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

SUMMARY STATISTICS:
"""
            
            if results:
                summary = self.db.get_network_summary()
                report += f"- Total Audited Hosts: {summary['total_audited']}\n"
                report += f"- High Risk Hosts: {summary['high_risk']}\n"
                report += f"- Recent Audits: {summary['recent_audits']}\n\n"
                
                report += "HOST DETAILS:\n"
                report += "-" * 50 + "\n"
                
                for result in results[:10]:
                    hostname = result[1]
                    ip_address = result[2]
                    timestamp = result[3]
                    risk_score = result[10] or 0
                    
                    report += f"Host: {hostname} ({ip_address})\n"
                    report += f"  Last Audit: {timestamp}\n"
                    report += f"  Risk Score: {risk_score}\n"
                    
                    # Enhanced Bluetooth & RDP info
                    try:
                        security_data = json.loads(result[5] or "{}")
                        bluetooth_info = security_data.get('bluetooth', {})
                        rdp_info = security_data.get('rdp', {})
                        
                        report += f"  Bluetooth: {'Enabled' if bluetooth_info.get('enabled') else 'Disabled'}"
                        if bluetooth_info.get('enabled'):
                            report += f" ({len(bluetooth_info.get('paired_devices', []))} devices)"
                        report += "\n"
                        
                        report += f"  RDP: {'Enabled' if rdp_info.get('enabled') else 'Disabled'}"
                        if rdp_info.get('enabled'):
                            report += f" (Port {rdp_info.get('port', 3389)})"
                        report += "\n"
                        
                    except:
                        pass
                    
                    report += "\n"
            
            self.report_text.delete(1.0, tk.END)
            self.report_text.insert(tk.END, report)
            
        except Exception as e:
            messagebox.showerror("Report Error", f"Failed to generate text report: {str(e)}")
    
    def discover_hosts(self):
        """Discover hosts on network"""
        network_range = self.network_entry.get()
        
        def discovery_thread():
            hosts = self.scanner.discover_network(network_range)
            self.root.after(0, lambda: self.update_host_list(hosts))
            
            # Check for agents after discovery
            agents_found = 0
            for host in hosts:
                if self.scanner.check_agent_running(host["ip"]):
                    agents_found += 1
            
            # If no agents found, perform self-audit
            if agents_found == 0 and hosts:
                self.root.after(0, lambda: messagebox.showinfo("No Agents", 
                    f"Found {len(hosts)} hosts but no agents running. Performing self-audit..."))
                self.root.after(100, self.perform_self_audit)
            elif agents_found == 0 and not hosts:
                self.root.after(0, lambda: messagebox.showinfo("No Hosts", 
                    "No hosts found on network. Performing self-audit..."))
                self.root.after(100, self.perform_self_audit)
        
        threading.Thread(target=discovery_thread, daemon=True).start()
        messagebox.showinfo("Discovery", "Network discovery started...")
    
    def perform_self_audit(self):
        """Perform self-audit when no agents found"""
        def audit_thread():
            try:
                # Show progress
                self.root.after(0, lambda: messagebox.showinfo("Self Audit", 
                    "Running enhanced comprehensive self-audit with Bluetooth & RDP analysis. This may take a few minutes..."))
                
                # Perform the enhanced audit
                audit_data = perform_complete_audit()
                
                # Store results in database
                if audit_data:
                    hostname = audit_data['hostname']
                    
                    # Try to get local IP address
                    wifi_info = audit_data.get('security', {}).get('network', {}).get('wifi', {})
                    ethernet_info = audit_data.get('security', {}).get('network', {}).get('ethernet', {})
                    ip_address = wifi_info.get('ip_address') or ethernet_info.get('ip_address') or "127.0.0.1"
                    
                    # Store in database
                    self.db.store_audit_result(
                        hostname,
                        ip_address,
                        audit_data.get('hardware', {}),
                        audit_data.get('security', {}),
                        audit_data.get('software', {}),
                        audit_data.get('findings', {}).get('security', []),
                        audit_data.get('findings', {}).get('compliance', []),
                        audit_data.get('findings', {}).get('vulnerabilities', []),
                        audit_data.get('findings', {}).get('risk_score', 0)
                    )
                    
                    # Add self-audit entry to host list
                    self.root.after(0, lambda: self.add_self_to_host_list(hostname, ip_address, audit_data))
                    
                    # Refresh dashboard data
                    self.root.after(0, self.refresh_data)
                    
                    # Show completion message with enhanced info
                    risk_score = audit_data.get('findings', {}).get('risk_score', 0)
                    findings_count = len(audit_data.get('findings', {}).get('security', []))
                    bluetooth_enabled = audit_data.get('security', {}).get('bluetooth', {}).get('enabled', False)
                    rdp_enabled = audit_data.get('security', {}).get('rdp', {}).get('enabled', False)
                    
                    completion_msg = f"Enhanced self-audit completed!\n\n"
                    completion_msg += f"Risk Score: {risk_score}\n"
                    completion_msg += f"Security Findings: {findings_count}\n"
                    completion_msg += f"Bluetooth: {'Enabled' if bluetooth_enabled else 'Disabled'}\n"
                    completion_msg += f"RDP: {'Enabled' if rdp_enabled else 'Disabled'}\n\n"
                    completion_msg += "Results are now available in the dashboard."
                    
                    self.root.after(0, lambda: messagebox.showinfo("Enhanced Self Audit Complete", completion_msg))
                else:
                    self.root.after(0, lambda: messagebox.showerror("Self Audit Error", 
                        "Self-audit failed to complete. Check the logs for details."))
                        
            except Exception as e:
                logging.error(f"Self-audit failed: {e}")
                self.root.after(0, lambda: messagebox.showerror("Self Audit Error", 
                    f"Self-audit failed: {str(e)}"))
        
        threading.Thread(target=audit_thread, daemon=True).start()
    
    def add_self_to_host_list(self, hostname, ip_address, audit_data):
        """Add self-audit results to host list"""
        # Check if already exists in host tree
        for item in self.host_tree.get_children():
            values = self.host_tree.item(item, "values")
            if values[0] == ip_address:
                # Update existing entry
                risk_score = audit_data.get('findings', {}).get('risk_score', 0)
                last_audit = datetime.now().strftime("%Y-%m-%d %H:%M")
                updated_values = (ip_address, hostname, "Self-Audit", last_audit, str(risk_score))
                self.host_tree.item(item, values=updated_values)
                return
        
        # Add new entry
        risk_score = audit_data.get('findings', {}).get('risk_score', 0)
        last_audit = datetime.now().strftime("%Y-%m-%d %H:%M")
        self.host_tree.insert("", tk.END, values=(
            ip_address, hostname, "Self-Audit", last_audit, str(risk_score)
        ))
    
    def update_host_list(self, hosts):
        """Update host list in GUI"""
        # Only clear non-self-audit entries
        for item in self.host_tree.get_children():
            values = self.host_tree.item(item, "values")
            if len(values) < 3 or values[2] != "Self-Audit":
                self.host_tree.delete(item)
        
        for host in hosts:
            self.host_tree.insert("", tk.END, values=(
                host["ip"], host["hostname"], "Unknown", "Never", "Unknown"
            ))
        
        self.discovered_hosts = hosts
        if hosts:
            messagebox.showinfo("Discovery", f"Found {len(hosts)} hosts")
        else:
            messagebox.showinfo("Discovery", "No hosts found on the network")
    
    def check_agents(self):
        """Check which hosts have agents running"""
        def check_thread():
            for item in self.host_tree.get_children():
                values = list(self.host_tree.item(item, "values"))
                ip = values[0]
                
                # Skip self-audit entries
                if values[2] == "Self-Audit":
                    continue
                
                if self.scanner.check_agent_running(ip):
                    values[2] = "Running"
                else:
                    values[2] = "Not Running"
                
                self.root.after(0, lambda i=item, v=values: 
                               self.host_tree.item(i, values=v))
        
        threading.Thread(target=check_thread, daemon=True).start()
    
    def audit_selected(self):
        """Audit selected hosts"""
        selected_items = self.host_tree.selection()
        if not selected_items:
            messagebox.showwarning("Selection", "Please select hosts to audit")
            return
        
        # Check if any selected items are self-audit entries
        self_audit_selected = False
        agent_hosts = []
        
        for item in selected_items:
            values = self.host_tree.item(item, "values")
            if values[2] == "Self-Audit":
                self_audit_selected = True
            elif values[2] == "Running":
                agent_hosts.append(item)
        
        if self_audit_selected and not agent_hosts:
            messagebox.showinfo("Self Audit", "Self-audit results are already available. No additional audit needed.")
            return
        elif self_audit_selected and agent_hosts:
            messagebox.showinfo("Mixed Selection", "Self-audit already completed. Auditing remote agents only.")
        
        if not agent_hosts:
            messagebox.showwarning("No Agents", "No hosts with running agents selected for audit")
            return
        
        def audit_thread():
            for item in agent_hosts:
                values = list(self.host_tree.item(item, "values"))
                ip = values[0]
                hostname = values[1]
                
                audit_data = self.scanner.request_audit(ip)
                if audit_data and "error" not in audit_data:
                    self.db.store_audit_result(
                        audit_data["hostname"],
                        ip,
                        audit_data.get("hardware_info", {}),
                        audit_data.get("security_info", {}),
                        audit_data.get("software_info", {}),
                        audit_data.get("security_findings", []),
                        audit_data.get("compliance_findings", []),
                        audit_data.get("vulnerability_findings", []),
                        audit_data.get("risk_score", 0)
                    )
                    
                    values[3] = datetime.now().strftime("%Y-%m-%d %H:%M")
                    values[4] = str(audit_data.get("risk_score", 0))
                    
                    self.root.after(0, lambda i=item, v=values: 
                                   self.host_tree.item(i, values=v))
        
        threading.Thread(target=audit_thread, daemon=True).start()
        messagebox.showinfo("Audit", f"Audit started for {len(agent_hosts)} remote hosts with agents")
    
    def show_audit_details(self, event):
        """Show detailed audit information with enhanced Bluetooth & RDP details"""
        selection = self.results_tree.selection()
        if not selection:
            return
            
        item = selection[0]
        values = self.results_tree.item(item, "values")
        hostname = values[0]
        ip_address = values[1]
        timestamp = values[2]
        
        self.detail_text.delete(1.0, tk.END)
        
        try:
            # Get audit data from database
            with sqlite3.connect(self.db.db_file) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT hardware_info, security_info, software_info, 
                           security_findings, compliance_findings, vulnerability_findings, risk_score
                    FROM audit_results 
                    WHERE hostname = ? AND ip_address = ? AND timestamp LIKE ?
                    ORDER BY timestamp DESC LIMIT 1
                """, (hostname, ip_address, f"{timestamp}%"))
                
                result = cursor.fetchone()
                
                if not result:
                    self.detail_text.insert(tk.END, f"No audit data found for {hostname}")
                    return
                
                # Parse the data safely
                try:
                    hardware_info = json.loads(result[0]) if result[0] else {}
                except (json.JSONDecodeError, TypeError):
                    hardware_info = {}
                
                try:
                    security_info = json.loads(result[1]) if result[1] else {}
                except (json.JSONDecodeError, TypeError):
                    security_info = {}
                
                try:
                    software_info = json.loads(result[2]) if result[2] else {}
                except (json.JSONDecodeError, TypeError):
                    software_info = {}
                
                try:
                    security_findings = json.loads(result[3]) if result[3] else []
                except (json.JSONDecodeError, TypeError):
                    security_findings = []
                
                risk_score = result[6] if result[6] else 0
                
                # Generate enhanced detailed report
                self.detail_text.insert(tk.END, f"ENHANCED AUDIT DETAILS FOR {hostname.upper()}\n")
                self.detail_text.insert(tk.END, "=" * 60 + "\n\n")
                
                self.detail_text.insert(tk.END, f"Host: {hostname} ({ip_address})\n")
                self.detail_text.insert(tk.END, f"Audit Time: {timestamp}\n")
                self.detail_text.insert(tk.END, f"Risk Score: {risk_score}\n\n")
                
                # Enhanced Bluetooth Analysis
                bluetooth_info = security_info.get('bluetooth', {})
                self.detail_text.insert(tk.END, "BLUETOOTH SECURITY ANALYSIS:\n")
                self.detail_text.insert(tk.END, "-" * 30 + "\n")
                
                if bluetooth_info.get('enabled'):
                    self.detail_text.insert(tk.END, f"Status: ENABLED\n")
                    self.detail_text.insert(tk.END, f"Adapters: {len(bluetooth_info.get('adapters', []))}\n")
                    self.detail_text.insert(tk.END, f"Paired Devices: {len(bluetooth_info.get('paired_devices', []))}\n")
                    self.detail_text.insert(tk.END, f"Discoverable: {'YES - SECURITY RISK' if bluetooth_info.get('discoverable') else 'NO'}\n")
                    
                    if bluetooth_info.get('paired_devices'):
                        self.detail_text.insert(tk.END, "\nPaired Devices:\n")
                        for i, device in enumerate(bluetooth_info['paired_devices'][:10], 1):
                            self.detail_text.insert(tk.END, f"  {i}. {device.get('name', 'Unknown')} - {device.get('status', 'Unknown')}\n")
                else:
                    self.detail_text.insert(tk.END, "Status: DISABLED (Secure)\n")
                
                # Enhanced RDP Analysis
                self.detail_text.insert(tk.END, "\nRDP SECURITY ANALYSIS:\n")
                self.detail_text.insert(tk.END, "-" * 25 + "\n")
                
                rdp_info = security_info.get('rdp', {})
                if rdp_info.get('enabled'):
                    self.detail_text.insert(tk.END, f"Status: ENABLED\n")
                    self.detail_text.insert(tk.END, f"Port: {rdp_info.get('port', 3389)}\n")
                    self.detail_text.insert(tk.END, f"Network Level Auth: {'YES' if rdp_info.get('nla_enabled') else 'NO - SECURITY RISK'}\n")
                    self.detail_text.insert(tk.END, f"Encryption Level: {rdp_info.get('encryption_level', 'Unknown')}\n")
                    self.detail_text.insert(tk.END, f"Listening: {'YES' if rdp_info.get('listening') else 'NO'}\n")
                    
                    if rdp_info.get('services'):
                        self.detail_text.insert(tk.END, f"Services: {', '.join(rdp_info['services'])}\n")
                else:
                    self.detail_text.insert(tk.END, "Status: DISABLED (Secure)\n")
                
                # Hardware Summary
                self.detail_text.insert(tk.END, "\nHARDWARE SUMMARY:\n")
                self.detail_text.insert(tk.END, "-" * 17 + "\n")
                
                cpu = hardware_info.get('cpu', {})
                memory = hardware_info.get('memory', {})
                
                self.detail_text.insert(tk.END, f"CPU: {cpu.get('model', 'Unknown')}\n")
                self.detail_text.insert(tk.END, f"Cores: {cpu.get('cores_physical', 0)} physical / {cpu.get('cores_logical', 0)} logical\n")
                self.detail_text.insert(tk.END, f"Memory: {memory.get('total_gb', 0)} GB ({memory.get('usage_percent', 0)}% used)\n")
                
                # Network Summary
                self.detail_text.insert(tk.END, "\nNETWORK SUMMARY:\n")
                self.detail_text.insert(tk.END, "-" * 16 + "\n")
                
                network = security_info.get('network', {})
                wifi = network.get('wifi', {})
                ethernet = network.get('ethernet', {})
                
                if wifi.get('connected'):
                    self.detail_text.insert(tk.END, f"Wi-Fi: Connected ({wifi.get('ip_address', 'Unknown IP')})\n")
                else:
                    self.detail_text.insert(tk.END, "Wi-Fi: Disconnected\n")
                
                if ethernet.get('connected'):
                    self.detail_text.insert(tk.END, f"Ethernet: Connected ({ethernet.get('ip_address', 'Unknown IP')})\n")
                else:
                    self.detail_text.insert(tk.END, "Ethernet: Disconnected\n")
                
                # Top Security Findings
                if security_findings:
                    self.detail_text.insert(tk.END, "\nTOP SECURITY FINDINGS:\n")
                    self.detail_text.insert(tk.END, "-" * 22 + "\n")
                    
                    for i, finding in enumerate(security_findings[:10], 1):
                        severity = finding.get('severity', 'UNKNOWN')
                        category = finding.get('category', 'UNKNOWN')
                        description = finding.get('description', 'Unknown')
                        
                        self.detail_text.insert(tk.END, f"{i:2d}. [{severity}] {category}: {description}\n")
                
                # Software Summary
                if software_info:
                    program_count = software_info.get('program_count', 0)
                    self.detail_text.insert(tk.END, f"\nSOFTWARE: {program_count} programs installed\n")
                
                # Auto-scroll to top
                self.detail_text.see(tk.INSERT)
                
        except Exception as e:
            error_msg = f"Error loading enhanced audit details for {hostname}:\n\n{str(e)}\n\n"
            error_msg += "This may indicate incomplete audit data or database corruption.\n"
            error_msg += "Try running a fresh audit on this host.\n\n"
            error_msg += f"Technical details:\n"
            error_msg += f"- Hostname: {hostname}\n"
            error_msg += f"- IP Address: {ip_address}\n"
            error_msg += f"- Timestamp: {timestamp}\n"
            
            self.detail_text.insert(tk.END, error_msg)
            logging.error(f"Error in show_audit_details: {e}")
    
    def export_csv(self):
        """Export audit results to CSV with enhanced fields"""
        filename = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")]
        )
        
        if filename:
            try:
                results = self.db.get_audit_results(1000)
                
                with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
                    writer = csv.writer(csvfile)
                    
                    writer.writerow([
                        'Hostname', 'IP Address', 'Timestamp', 'Risk Score', 
                        'Security Findings Count', 'Compliance Findings Count',
                        'Vulnerability Findings Count', 'Bluetooth Enabled',
                        'RDP Enabled', 'Status'
                    ])
                    
                    for result in results:
                        try:
                            security_findings_count = len(json.loads(result[6] or "[]"))
                            compliance_findings_count = len(json.loads(result[7] or "[]"))
                            vuln_findings_count = len(json.loads(result[8] or "[]"))
                            
                            # Enhanced Bluetooth & RDP status
                            security_info = json.loads(result[5] or "{}")
                            bluetooth_enabled = security_info.get('bluetooth', {}).get('enabled', False)
                            rdp_enabled = security_info.get('rdp', {}).get('enabled', False)
                            
                        except:
                            security_findings_count = 0
                            compliance_findings_count = 0
                            vuln_findings_count = 0
                            bluetooth_enabled = False
                            rdp_enabled = False
                        
                        writer.writerow([
                            result[1],  # hostname
                            result[2],  # ip_address
                            result[3],  # timestamp
                            result[10] or 0,  # risk_score
                            security_findings_count,
                            compliance_findings_count,
                            vuln_findings_count,
                            bluetooth_enabled,
                            rdp_enabled,
                            result[11] or 'unknown'  # status
                        ])
                
                messagebox.showinfo("Export", f"Enhanced data exported successfully to {filename}")
                
            except Exception as e:
                messagebox.showerror("Export Error", f"Failed to export data: {str(e)}")
    
    def refresh_data(self):
        """Refresh all dashboard data"""
        try:
            results = self.db.get_audit_results()
            
            # Clear results tree
            for item in self.results_tree.get_children():
                self.results_tree.delete(item)
            
            # Add audit results
            for result in results:
                try:
                    security_findings_count = len(json.loads(result[6] or "[]"))
                except:
                    security_findings_count = 0
                
                self.results_tree.insert("", tk.END, values=(
                    result[1],  # hostname
                    result[2],  # ip_address
                    result[3],  # timestamp
                    result[10] or 0, # risk_score
                    security_findings_count  # security_findings count
                ))
            
            # Update summary statistics
            summary = self.db.get_network_summary()
            self.summary_labels["Total Hosts"].config(text=str(summary["total_audited"]))
            self.summary_labels["High Risk Hosts"].config(text=str(summary["high_risk"]))
            self.summary_labels["Recent Audits"].config(text=str(summary["recent_audits"]))
            
            # Update critical findings count
            total_critical = 0
            for result in results:
                try:
                    findings = json.loads(result[6] or "[]")
                    critical_findings = [f for f in findings if f.get('severity') == 'CRITICAL']
                    total_critical += len(critical_findings)
                except:
                    pass
            
            self.summary_labels["Critical Findings"].config(text=str(total_critical))
            
            # Update findings tree with top security findings
            for item in self.findings_tree.get_children():
                self.findings_tree.delete(item)
            
            # Aggregate findings across all audits
            finding_summary = {}
            for result in results:
                try:
                    findings = json.loads(result[6] or "[]")
                    for finding in findings:
                        key = (finding.get('severity', 'Unknown'), 
                               finding.get('category', 'Unknown'), 
                               finding.get('description', 'Unknown'))
                        if key not in finding_summary:
                            finding_summary[key] = 0
                        finding_summary[key] += 1
                except:
                    continue
            
            # Add top findings to tree
            sorted_findings = sorted(finding_summary.items(), key=lambda x: x[1], reverse=True)
            for (severity, category, description), count in sorted_findings[:20]:
                self.findings_tree.insert("", tk.END, values=(
                    severity, category, description[:50] + "..." if len(description) > 50 else description, count
                ))
                
        except Exception as e:
            logging.error(f"Dashboard refresh failed: {e}")
            messagebox.showerror("Refresh Error", f"Failed to refresh dashboard data: {str(e)}")
    
    def run(self):
        """Start the dashboard"""
        def refresh_periodically():
            self.refresh_data()
            self.root.after(30000, refresh_periodically)
        
        self.root.after(1000, refresh_periodically)
        self.root.mainloop()

def start_dashboard():
    """Start the enhanced GUI dashboard"""
    if not GUI_AVAILABLE:
        print(" GUI not available. Install tkinter for dashboard functionality.")
        return
    
    try:
        dashboard = AuditDashboard()
        dashboard.run()
    except Exception as e:
        print(f" Dashboard failed: {e}")
        logging.error(f"Dashboard failed: {e}")
# ==================== MAIN EXECUTION ====================

def main():
    """Main function to handle command line arguments and execute appropriate functionality"""
    parser = argparse.ArgumentParser(
        description="Enhanced Enterprise Network Audit System with Bluetooth & RDP Detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python deploy.py --audit                    # Perform local system audit
  python deploy.py --agent                    # Start network agent
  python deploy.py --dashboard                # Start admin dashboard
  python deploy.py --discover 192.168.1.0/24 # Discover network hosts
  python deploy.py --audit --pdf              # Audit with PDF report
  
Enhanced Features:
  • Comprehensive Bluetooth security assessment
  • Advanced RDP/remote access detection
  • Hardware performance monitoring
  • Enterprise network deployment
  • Professional PDF reporting
        """
    )
    
    parser.add_argument("--audit", action="store_true", 
                       help="Perform comprehensive system audit")
    parser.add_argument("--agent", action="store_true", 
                       help="Start network agent to listen for audit requests")
    parser.add_argument("--dashboard", action="store_true", 
                       help="Start GUI dashboard for network audit management")
    parser.add_argument("--discover", metavar="NETWORK", 
                       help="Discover hosts on network (e.g., 192.168.1.0/24)")
    parser.add_argument("--pdf", action="store_true", 
                       help="Generate PDF report (use with --audit)")
    parser.add_argument("--output", metavar="FILE", 
                       help="Output filename for audit results")
    parser.add_argument("--verbose", "-v", action="store_true", 
                       help="Enable verbose output")
    
    args = parser.parse_args()
    
    # Configure logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Print banner
    print(" Enhanced Enterprise Network Audit System")
    print("   Advanced Bluetooth & RDP Security Analysis")
    print("   Version 2.0 - Enhanced Detection Capabilities")
    print("=" * 60)
    
    # Initialize database
    init_database()
    
    # Handle command line arguments
    try:
        if args.audit:
            # Perform system audit
            print(" Starting enhanced system audit...")
            audit_results = perform_complete_audit()
            
            if audit_results:
                # Save to database
                audit_id = save_audit_to_db(audit_results)
                print(f" Audit results saved to database (ID: {audit_id})")
                
                # Save to JSON file
                if args.output:
                    output_file = args.output
                else:
                    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                    output_file = f"audit_{audit_results['hostname']}_{timestamp}.json"
                
                with open(output_file, 'w') as f:
                    json.dump(audit_results, f, indent=2)
                print(f" Audit results saved to: {output_file}")
                
                # Generate PDF if requested
                if args.pdf:
                    pdf_file = generate_pdf_report(audit_results)
                    if pdf_file:
                        print(f" PDF report generated: {pdf_file}")
            else:
                print(" Audit failed")
                return 1
        
        elif args.agent:
            # Start network agent
            start_network_agent()
        
        elif args.dashboard:
            # Start GUI dashboard
            start_dashboard()
        
        elif args.discover:
            # Discover network hosts
            hosts = discover_network_hosts(args.discover)
            
            if hosts:
                print(f"\n Discovered {len(hosts)} hosts:")
                for host in hosts:
                    print(f"   • {host['hostname']} ({host['ip']}) - {host['status']}")
                
                # Optionally audit discovered hosts
                if input("\n Would you like to audit all discovered hosts? (y/N): ").lower() == 'y':
                    print(" Starting network audit...")
                    
                    for host in hosts:
                        print(f"   Auditing {host['hostname']} ({host['ip']})...")
                        result = request_audit_from_host(host)
                        
                        if result and result.get("status") == "completed":
                            print(f"  {host['hostname']} audited successfully")
                            
                            # Save results
                            audit_results = result["results"]
                            audit_id = save_audit_to_db(audit_results)
                            
                            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                            output_file = f"audit_{audit_results['hostname']}_{timestamp}.json"
                            
                            with open(output_file, 'w') as f:
                                json.dump(audit_results, f, indent=2)
                        else:
                            print(f"  {host['hostname']} audit failed")
            else:
                print(" No hosts discovered")
        
        else:
            # No specific action - perform self audit if no agents found
            print(" No specific action specified. Checking for network agents...")
            
            # Try to discover local network first
            try:
                # Get local network range
                hostname = socket.gethostname()
                local_ip = socket.gethostbyname(hostname)
                
                # Assume /24 network
                network_parts = local_ip.split('.')
                network_range = f"{'.'.join(network_parts[:3])}.0/24"
                
                print(f" Scanning local network: {network_range}")
                hosts = discover_network_hosts(network_range)
                
                if hosts:
                    print(f"Found {len(hosts)} agents on network")
                    print(" Use --dashboard to manage network audits")
                    print(" Use --discover <network> to scan specific networks")
                else:
                    print(" No network agents found. Performing local audit...")
                    
                    # Perform local audit
                    audit_results = perform_complete_audit()
                    
                    if audit_results:
                        audit_id = save_audit_to_db(audit_results)
                        
                        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                        output_file = f"audit_{audit_results['hostname']}_{timestamp}.json"
                        
                        with open(output_file, 'w') as f:
                            json.dump(audit_results, f, indent=2)
                        
                        print(f" Local audit completed and saved to: {output_file}")
                        print(f" Database ID: {audit_id}")
                        
                        # Offer PDF generation
                        if input("\n Generate PDF report? (y/N): ").lower() == 'y':
                            pdf_file = generate_pdf_report(audit_results)
                            if pdf_file:
                                print(f" PDF report generated: {pdf_file}")
                    
            except Exception as e:
                print(f" Auto-discovery failed: {e}")
                print(" Try specifying --audit for local audit or --help for options")
    
    except KeyboardInterrupt:
        print("\n Operation cancelled by user")
        return 1
    except Exception as e:
        print(f" Error: {e}")
        logging.error(f"Main execution error: {e}")
        return 1
    
    return 0

if __name__ == "__main__":
    sys.exit(main())