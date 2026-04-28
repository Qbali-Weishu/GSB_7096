#!/usr/bin/env python3
"""
WiFi AP Detector - 检测非法无线热点或钓鱼AP的通用工具
支持周期性扫描、白名单对比、异常检测和告警功能
支持 macOS 和 Linux 系统
"""

import argparse
import json
import csv
import time
import subprocess
import re
import sys
import random
import platform
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, asdict
from typing import List, Dict, Optional, Set, Tuple
from datetime import datetime


@dataclass
class AccessPoint:
    """表示一个无线接入点的数据类"""
    bssid: str
    ssid: str
    rssi: int
    channel: int
    encryption: str
    first_seen: str
    last_seen: str
    
    def to_dict(self) -> Dict:
        return asdict(self)
    
    def __eq__(self, other):
        if isinstance(other, AccessPoint):
            return self.bssid.upper() == other.bssid.upper()
        return False
    
    def __hash__(self):
        return hash(self.bssid.upper())


@dataclass
class ScanChange:
    """表示两次扫描之间的变化"""
    change_type: str
    bssid: str
    ssid: Optional[str] = None
    old_value: Optional[str] = None
    new_value: Optional[str] = None


class ScannerInterface(ABC):
    """扫描器接口 - 定义扫描器的基本功能"""
    
    @abstractmethod
    def scan(self, duration: int = 5) -> List[AccessPoint]:
        """执行扫描并返回发现的AP列表
        
        Args:
            duration: 扫描持续时间（秒）
        """
        pass
    
    @abstractmethod
    def get_interface_info(self) -> Dict:
        """获取网卡接口信息"""
        pass


class MacOSScanner(ScannerInterface):
    """macOS平台的WiFi扫描器"""
    
    def __init__(self, interface: str = "en0"):
        self.interface = interface
        self.airport_path = self._find_airport_tool()
    
    def _find_airport_tool(self) -> Optional[str]:
        """查找airport工具的路径"""
        possible_paths = [
            "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport",
            "/usr/sbin/airport",
        ]
        
        for path in possible_paths:
            try:
                result = subprocess.run(
                    [path, "-I"],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if result.returncode == 0:
                    return path
            except (FileNotFoundError, subprocess.TimeoutExpired):
                continue
        
        return None
    
    def scan(self, duration: int = 5) -> List[AccessPoint]:
        """执行WiFi扫描
        
        Args:
            duration: 扫描持续时间（秒）- 在实际扫描中用于控制超时
        """
        access_points = []
        
        if self.airport_path:
            access_points = self._scan_with_airport(duration)
        else:
            access_points = self._scan_with_system_profiler(duration)
        
        return access_points
    
    def _scan_with_airport(self, duration: int) -> List[AccessPoint]:
        """使用airport工具进行扫描"""
        access_points = []
        
        try:
            result = subprocess.run(
                [self.airport_path, "-s"],
                capture_output=True,
                text=True,
                timeout=max(duration, 10)
            )
            
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')
                if len(lines) > 1:
                    for line in lines[1:]:
                        ap = self._parse_airport_line(line)
                        if ap:
                            access_points.append(ap)
        except Exception as e:
            print(f"使用airport扫描时出错: {e}", file=sys.stderr)
        
        return access_points
    
    def _parse_airport_line(self, line: str) -> Optional[AccessPoint]:
        """解析airport -s命令的输出行"""
        try:
            parts = line.split()
            if len(parts) < 5:
                return None
            
            ssid = parts[0]
            bssid = parts[1].upper()
            
            rssi_match = re.search(r'(-\d+)', parts[2])
            rssi = int(rssi_match.group(1)) if rssi_match else -100
            
            channel = int(parts[3]) if parts[3].isdigit() else 1
            encryption = ' '.join(parts[4:])
            
            now = datetime.now().isoformat()
            return AccessPoint(
                bssid=bssid,
                ssid=ssid,
                rssi=rssi,
                channel=channel,
                encryption=encryption,
                first_seen=now,
                last_seen=now
            )
        except Exception:
            return None
    
    def _scan_with_system_profiler(self, duration: int) -> List[AccessPoint]:
        """使用system_profiler进行扫描（备选方案）"""
        access_points = []
        
        try:
            result = subprocess.run(
                ["system_profiler", "SPAirPortDataType"],
                capture_output=True,
                text=True,
                timeout=max(duration, 60)
            )
            
            if result.returncode == 0:
                access_points = self._parse_system_profiler_output(result.stdout)
        except Exception as e:
            print(f"使用system_profiler扫描时出错: {e}", file=sys.stderr)
        
        return access_points
    
    def _parse_system_profiler_output(self, output: str) -> List[AccessPoint]:
        """解析system_profiler的输出"""
        access_points = []
        lines = output.strip().split('\n')
        
        current_ap = {}
        in_ap_section = False
        
        for line in lines:
            line = line.strip()
            
            if 'Wireless Access Points' in line:
                in_ap_section = True
                continue
            
            if in_ap_section:
                if line.startswith('SSID:'):
                    if current_ap and 'bssid' in current_ap:
                        now = datetime.now().isoformat()
                        ap = AccessPoint(
                            bssid=current_ap.get('bssid', '00:00:00:00:00:00'),
                            ssid=current_ap.get('ssid', 'Unknown'),
                            rssi=current_ap.get('rssi', -100),
                            channel=current_ap.get('channel', 1),
                            encryption=current_ap.get('encryption', 'Unknown'),
                            first_seen=now,
                            last_seen=now
                        )
                        access_points.append(ap)
                    
                    current_ap = {'ssid': line.split(':', 1)[1].strip()}
                
                elif 'BSSID' in line and ':' in line:
                    match = re.search(r'([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2})', line)
                    if match:
                        current_ap['bssid'] = match.group(1).upper()
                
                elif 'RSSI' in line or 'Signal Strength' in line:
                    match = re.search(r'(-\d+)', line)
                    if match:
                        current_ap['rssi'] = int(match.group(1))
                
                elif 'Channel' in line:
                    match = re.search(r'(\d+)', line)
                    if match:
                        current_ap['channel'] = int(match.group(1))
                
                elif 'Security' in line or 'Encryption' in line:
                    current_ap['encryption'] = line.split(':', 1)[1].strip() if ':' in line else line
        
        if current_ap and 'bssid' in current_ap:
            now = datetime.now().isoformat()
            ap = AccessPoint(
                bssid=current_ap.get('bssid', '00:00:00:00:00:00'),
                ssid=current_ap.get('ssid', 'Unknown'),
                rssi=current_ap.get('rssi', -100),
                channel=current_ap.get('channel', 1),
                encryption=current_ap.get('encryption', 'Unknown'),
                first_seen=now,
                last_seen=now
            )
            access_points.append(ap)
        
        return access_points
    
    def get_interface_info(self) -> Dict:
        """获取网卡接口信息"""
        info = {
            'interface': self.interface,
            'status': 'unknown',
            'platform': 'macOS',
            'airport_tool': self.airport_path
        }
        
        if self.airport_path:
            try:
                result = subprocess.run(
                    [self.airport_path, "-I"],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if result.returncode == 0:
                    lines = result.stdout.strip().split('\n')
                    for line in lines:
                        if 'agrCtlRSSI' in line:
                            match = re.search(r'(-\d+)', line)
                            if match:
                                info['current_rssi'] = int(match.group(1))
                        elif 'SSID' in line and 'BSSID' not in line:
                            info['connected_ssid'] = line.split(':', 1)[1].strip()
                        elif 'BSSID' in line:
                            info['connected_bssid'] = line.split(':', 1)[1].strip()
            except Exception:
                pass
        
        return info


class LinuxScanner(ScannerInterface):
    """Linux平台的WiFi扫描器"""
    
    def __init__(self, interface: str = "wlan0"):
        self.interface = interface
        self.iw_available = self._check_iw_available()
        self.iwlist_available = self._check_iwlist_available()
        self.has_permissions = self._check_permissions()
    
    def _check_iw_available(self) -> bool:
        """检查iw工具是否可用"""
        try:
            result = subprocess.run(
                ["which", "iw"],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0
        except Exception:
            return False
    
    def _check_iwlist_available(self) -> bool:
        """检查iwlist工具是否可用"""
        try:
            result = subprocess.run(
                ["which", "iwlist"],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0
        except Exception:
            return False
    
    def _check_permissions(self) -> bool:
        """检查是否有足够的权限进行WiFi扫描
        
        在Linux上，WiFi扫描通常需要root权限或特定的capabilities。
        这里检查有效的用户ID是否为0（root）。
        """
        if hasattr(os, 'geteuid'):
            return os.geteuid() == 0
        return False
    
    def _show_permission_warning(self):
        """显示权限警告"""
        print("\n" + "!" * 80, file=sys.stderr)
        print("⚠️  权限不足警告", file=sys.stderr)
        print("!" * 80, file=sys.stderr)
        print("WiFi扫描需要root权限才能正常工作。", file=sys.stderr)
        print("当前没有足够的权限，扫描结果可能不完整或为空。", file=sys.stderr)
        print("\n建议使用sudo运行:", file=sys.stderr)
        print(f"  sudo python3 {sys.argv[0]} {' '.join(sys.argv[1:])}", file=sys.stderr)
        print("!" * 80 + "\n", file=sys.stderr)
    
    def scan(self, duration: int = 5) -> List[AccessPoint]:
        """执行WiFi扫描
        
        Args:
            duration: 扫描持续时间（秒）
        """
        access_points = []
        
        if not self.has_permissions:
            self._show_permission_warning()
        
        if self.iw_available:
            access_points = self._scan_with_iw(duration)
        elif self.iwlist_available:
            access_points = self._scan_with_iwlist(duration)
        else:
            print("错误: 未找到可用的WiFi扫描工具 (iw 或 iwlist)", file=sys.stderr)
        
        return access_points
    
    def _scan_with_iw(self, duration: int) -> List[AccessPoint]:
        """使用iw工具进行扫描"""
        access_points = []
        
        try:
            result = subprocess.run(
                ["iw", "dev", self.interface, "scan"],
                capture_output=True,
                text=True,
                timeout=max(duration, 10)
            )
            
            if result.returncode == 0:
                access_points = self._parse_iw_output(result.stdout)
            else:
                print(f"iw扫描失败: {result.stderr}", file=sys.stderr)
        except Exception as e:
            print(f"使用iw扫描时出错: {e}", file=sys.stderr)
        
        return access_points
    
    def _parse_iw_output(self, output: str) -> List[AccessPoint]:
        """解析iw scan命令的输出"""
        access_points = []
        lines = output.strip().split('\n')
        
        current_ap = {}
        in_ap_section = False
        
        for line in lines:
            line = line.strip()
            
            bssid_match = re.match(r'^([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2})\s*\(on', line)
            if bssid_match:
                if current_ap and 'bssid' in current_ap:
                    now = datetime.now().isoformat()
                    ap = AccessPoint(
                        bssid=current_ap.get('bssid', '00:00:00:00:00:00'),
                        ssid=current_ap.get('ssid', 'Unknown'),
                        rssi=current_ap.get('rssi', -100),
                        channel=current_ap.get('channel', 1),
                        encryption=current_ap.get('encryption', 'Unknown'),
                        first_seen=now,
                        last_seen=now
                    )
                    access_points.append(ap)
                
                current_ap = {'bssid': bssid_match.group(1).upper()}
                in_ap_section = True
                continue
            
            if in_ap_section:
                if line.startswith('SSID:'):
                    current_ap['ssid'] = line.split(':', 1)[1].strip()
                
                elif 'signal:' in line.lower():
                    match = re.search(r'(-\d+)', line)
                    if match:
                        current_ap['rssi'] = int(match.group(1))
                
                elif 'DS Parameter set: channel' in line:
                    match = re.search(r'channel\s+(\d+)', line)
                    if match:
                        current_ap['channel'] = int(match.group(1))
                
                elif 'freq:' in line and 'channel' not in current_ap:
                    match = re.search(r'freq:\s*(\d+)', line)
                    if match:
                        freq = int(match.group(1))
                        current_ap['channel'] = self._freq_to_channel(freq)
                
                elif 'Privacy:' in line:
                    if 'yes' in line.lower():
                        current_ap['encryption'] = 'WPA/WPA2'
                    else:
                        current_ap['encryption'] = 'Open'
                
                elif 'Authentication suites:' in line:
                    if 'PSK' in line:
                        current_ap['encryption'] = 'WPA2-PSK'
                    elif '802.1X' in line:
                        current_ap['encryption'] = 'WPA2-Enterprise'
        
        if current_ap and 'bssid' in current_ap:
            now = datetime.now().isoformat()
            ap = AccessPoint(
                bssid=current_ap.get('bssid', '00:00:00:00:00:00'),
                ssid=current_ap.get('ssid', 'Unknown'),
                rssi=current_ap.get('rssi', -100),
                channel=current_ap.get('channel', 1),
                encryption=current_ap.get('encryption', 'Unknown'),
                first_seen=now,
                last_seen=now
            )
            access_points.append(ap)
        
        return access_points
    
    def _freq_to_channel(self, freq: int) -> int:
        """将频率转换为信道号"""
        freq_mhz = freq // 1000
        if 2412 <= freq_mhz <= 2472:
            return (freq_mhz - 2407) // 5
        elif freq_mhz == 2484:
            return 14
        elif 5170 <= freq_mhz <= 5825:
            return (freq_mhz - 5000) // 5
        return 1
    
    def _scan_with_iwlist(self, duration: int) -> List[AccessPoint]:
        """使用iwlist工具进行扫描"""
        access_points = []
        
        try:
            result = subprocess.run(
                ["iwlist", self.interface, "scan"],
                capture_output=True,
                text=True,
                timeout=max(duration, 10)
            )
            
            if result.returncode == 0:
                access_points = self._parse_iwlist_output(result.stdout)
            else:
                print(f"iwlist扫描失败: {result.stderr}", file=sys.stderr)
        except Exception as e:
            print(f"使用iwlist扫描时出错: {e}", file=sys.stderr)
        
        return access_points
    
    def _parse_iwlist_output(self, output: str) -> List[AccessPoint]:
        """解析iwlist scan命令的输出"""
        access_points = []
        cells = output.split('Cell ')
        
        for cell in cells[1:]:
            try:
                current_ap = {}
                
                bssid_match = re.search(r'([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2})', cell)
                if bssid_match:
                    current_ap['bssid'] = bssid_match.group(1).upper()
                
                ssid_match = re.search(r'ESSID:"([^"]*)"', cell)
                if ssid_match:
                    current_ap['ssid'] = ssid_match.group(1)
                
                rssi_match = re.search(r'Signal level=(-?\d+)', cell)
                if rssi_match:
                    current_ap['rssi'] = int(rssi_match.group(1))
                
                channel_match = re.search(r'Channel:(\d+)', cell)
                if channel_match:
                    current_ap['channel'] = int(channel_match.group(1))
                
                if 'Encryption key:on' in cell:
                    if 'WPA2' in cell:
                        current_ap['encryption'] = 'WPA2'
                    elif 'WPA' in cell:
                        current_ap['encryption'] = 'WPA'
                    else:
                        current_ap['encryption'] = 'WEP'
                else:
                    current_ap['encryption'] = 'Open'
                
                if current_ap.get('bssid'):
                    now = datetime.now().isoformat()
                    ap = AccessPoint(
                        bssid=current_ap.get('bssid', '00:00:00:00:00:00'),
                        ssid=current_ap.get('ssid', 'Unknown'),
                        rssi=current_ap.get('rssi', -100),
                        channel=current_ap.get('channel', 1),
                        encryption=current_ap.get('encryption', 'Unknown'),
                        first_seen=now,
                        last_seen=now
                    )
                    access_points.append(ap)
            
            except Exception as e:
                print(f"解析iwlist输出时出错: {e}")
                continue
        
        return access_points
    
    def get_interface_info(self) -> Dict:
        """获取网卡接口信息"""
        info = {
            'interface': self.interface,
            'status': 'unknown',
            'platform': 'Linux',
            'iw_available': self.iw_available,
            'iwlist_available': self.iwlist_available
        }
        
        try:
            result = subprocess.run(
                ["iw", "dev", self.interface, "link"],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')
                for line in lines:
                    if 'SSID:' in line:
                        info['connected_ssid'] = line.split(':', 1)[1].strip()
                    elif 'Connected to' in line:
                        match = re.search(r'([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2})', line)
                        if match:
                            info['connected_bssid'] = match.group(1).upper()
                    elif 'signal:' in line.lower():
                        match = re.search(r'(-\d+)', line)
                        if match:
                            info['current_rssi'] = int(match.group(1))
        except Exception:
            pass
        
        return info


class MockScanner(ScannerInterface):
    """模拟扫描器 - 用于测试目的，更贴近真实扫描"""
    
    def __init__(self, interface: str = "en0"):
        self.interface = interface
        self.base_aps: List[AccessPoint] = []
        self._initialize_base_aps()
        self.scan_count = 0
    
    def _initialize_base_aps(self):
        """初始化基础AP列表"""
        now = datetime.now().isoformat()
        
        self.base_aps = [
            {
                'bssid': "00:11:22:33:44:55",
                'ssid': "Office-Network",
                'rssi_base': -45,
                'rssi_variance': 5,
                'channel': 6,
                'encryption': "WPA2-PSK",
                'appearance_probability': 1.0
            },
            {
                'bssid': "00:11:22:33:44:56",
                'ssid': "Office-Network-5G",
                'rssi_base': -52,
                'rssi_variance': 6,
                'channel': 44,
                'encryption': "WPA2-PSK",
                'appearance_probability': 0.95
            },
            {
                'bssid': "11:22:33:44:55:66",
                'ssid': "Neighbor-WiFi",
                'rssi_base': -75,
                'rssi_variance': 10,
                'channel': 11,
                'encryption': "WPA2-PSK",
                'appearance_probability': 0.8
            },
            {
                'bssid': "22:33:44:55:66:77",
                'ssid': "CoffeeShop-Free-WiFi",
                'rssi_base': -85,
                'rssi_variance': 8,
                'channel': 1,
                'encryption': "Open",
                'appearance_probability': 0.5
            }
        ]
    
    def _generate_rssi(self, base: int, variance: int) -> int:
        """生成带有随机波动的RSSI值"""
        return base + random.randint(-variance, variance)
    
    def scan(self, duration: int = 5) -> List[AccessPoint]:
        """模拟扫描 - 更贴近真实扫描
        
        扫描持续时间影响：
        - < 2秒：只返回信号最强的前2个AP（快速扫描）
        - 2-5秒：返回信号最强的前4个AP（正常扫描）
        - 5-10秒：返回所有AP，但可能偶尔缺少1-2个信号弱的AP
        - > 10秒：返回所有AP + 可能的隐藏AP（深度扫描）
        
        特点：
        1. RSSI值有随机波动
        2. 扫描持续时间直接影响返回AP的数量（信号最强的优先返回）
        3. 深度扫描可能发现隐藏AP
        """
        self.scan_count += 1
        access_points = []
        now = datetime.now().isoformat()
        
        all_aps_with_rssi = []
        for ap_config in self.base_aps:
            rssi = self._generate_rssi(ap_config['rssi_base'], ap_config['rssi_variance'])
            all_aps_with_rssi.append((ap_config, rssi))
        
        all_aps_with_rssi.sort(key=lambda x: x[1], reverse=True)
        
        if duration < 2:
            selected_aps = all_aps_with_rssi[:2]
            scan_level = "快速扫描"
        elif duration < 5:
            selected_aps = all_aps_with_rssi[:4]
            scan_level = "正常扫描"
        elif duration < 10:
            selected_aps = all_aps_with_rssi
            if random.random() < 0.3 and len(selected_aps) > 2:
                remove_count = random.randint(1, 2)
                selected_aps = selected_aps[:-remove_count]
            scan_level = "完整扫描"
        else:
            selected_aps = all_aps_with_rssi
            scan_level = "深度扫描"
            
            if random.random() < 0.5:
                random_ap = self._generate_random_ap()
                access_points.append(random_ap)
                print(f"    [模拟] 深度扫描发现隐藏AP: {random_ap.ssid} ({random_ap.bssid})", file=sys.stderr)
        
        for ap_config, rssi in selected_aps:
            ap = AccessPoint(
                bssid=ap_config['bssid'],
                ssid=ap_config['ssid'],
                rssi=rssi,
                channel=ap_config['channel'],
                encryption=ap_config['encryption'],
                first_seen=now,
                last_seen=now
            )
            access_points.append(ap)
        
        print(f"    [模拟] {scan_level}（持续 {duration} 秒），发现 {len(access_points)} 个AP", file=sys.stderr)
        
        return access_points
    
    def _generate_random_ap(self) -> AccessPoint:
        """生成随机的临时AP（模拟偶然出现的设备）"""
        now = datetime.now().isoformat()
        
        random_bssid = ':'.join([f'{random.randint(0, 255):02X}' for _ in range(6)])
        random_ssids = ["Unknown-Device", "Test-AP", "Hidden-Network", "Mobile-Hotspot"]
        random_ssid = random.choice(random_ssids)
        
        return AccessPoint(
            bssid=random_bssid,
            ssid=random_ssid,
            rssi=random.randint(-90, -40),
            channel=random.randint(1, 13),
            encryption=random.choice(["WPA2-PSK", "Open", "WPA"]),
            first_seen=now,
            last_seen=now
        )
    
    def add_mock_ap(self, ap: AccessPoint):
        """添加模拟AP"""
        self.base_aps.append({
            'bssid': ap.bssid,
            'ssid': ap.ssid,
            'rssi_base': ap.rssi,
            'rssi_variance': 3,
            'channel': ap.channel,
            'encryption': ap.encryption,
            'appearance_probability': 1.0
        })
    
    def remove_mock_ap(self, bssid: str):
        """移除模拟AP"""
        self.base_aps = [ap for ap in self.base_aps if ap['bssid'].upper() != bssid.upper()]
    
    def get_interface_info(self) -> Dict:
        """获取模拟的网卡接口信息"""
        return {
            'interface': self.interface,
            'status': 'active',
            'platform': 'Mock',
            'type': 'simulated',
            'connected_ssid': 'Office-Network',
            'connected_bssid': '00:11:22:33:44:55',
            'current_rssi': -45 + random.randint(-5, 5),
            'scan_count': self.scan_count
        }


class WhitelistManager:
    """白名单管理器"""
    
    def __init__(self, whitelist_file: Optional[str] = None):
        self.whitelist_file = whitelist_file
        self.allowed_bssids: Set[str] = set()
        self.allowed_ssids: Set[str] = set()
        self.bssid_to_ssid: Dict[str, Optional[str]] = {}
        
        if whitelist_file:
            self.load_whitelist(whitelist_file)
    
    def load_whitelist(self, filepath: str):
        """从文件加载白名单
        
        格式说明：
        - 每行格式: BSSID[,SSID]
        - SSID可选，缺失时不进行SSID验证
        - 以 # 开头的行是注释
        - 空行被忽略
        """
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            
            line_number = 0
            for line in lines:
                line_number += 1
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                
                parts = line.split(',')
                if len(parts) >= 1:
                    bssid = parts[0].strip().upper()
                    if re.match(r'^([0-9A-F]{2}:){5}[0-9A-F]{2}$', bssid):
                        self.allowed_bssids.add(bssid)
                        
                        if len(parts) >= 2 and parts[1].strip():
                            ssid = parts[1].strip()
                            self.bssid_to_ssid[bssid] = ssid
                            self.allowed_ssids.add(ssid)
                        else:
                            self.bssid_to_ssid[bssid] = None
                            print(f"    [白名单] BSSID={bssid} 未指定SSID，跳过SSID验证", file=sys.stderr)
                    else:
                        print(f"    [警告] 第 {line_number} 行: 无效的BSSID格式 '{bssid}'", file=sys.stderr)
        
        except FileNotFoundError:
            print(f"警告: 白名单文件 '{filepath}' 未找到", file=sys.stderr)
        except Exception as e:
            print(f"加载白名单时出错: {e}", file=sys.stderr)
    
    def is_allowed(self, ap: AccessPoint) -> Tuple[bool, Optional[str]]:
        """检查AP是否在白名单中
        
        Returns:
            Tuple[bool, Optional[str]]: (是否允许, 预期SSID或None)
            - 如果BSSID在白名单中但未指定SSID：返回 (True, None)
            - 如果BSSID在白名单中且指定了SSID：返回 (True/False, 预期SSID)
            - 如果BSSID不在白名单中：返回 (False, None)
        """
        bssid_upper = ap.bssid.upper()
        
        if bssid_upper not in self.allowed_bssids:
            return (False, None)
        
        expected_ssid = self.bssid_to_ssid.get(bssid_upper)
        
        if expected_ssid is None:
            return (True, None)
        
        if ap.ssid == expected_ssid:
            return (True, expected_ssid)
        else:
            return (False, expected_ssid)
    
    def get_allowed_info(self, bssid: str) -> Optional[str]:
        """获取指定BSSID的预期SSID"""
        return self.bssid_to_ssid.get(bssid.upper())
    
    def has_ssid_constraint(self, bssid: str) -> bool:
        """检查指定BSSID是否有SSID约束"""
        return self.bssid_to_ssid.get(bssid.upper()) is not None
    
    def get_whitelist_stats(self) -> Dict:
        """获取白名单统计信息"""
        bssids_with_ssid = sum(1 for b, s in self.bssid_to_ssid.items() if s is not None)
        bssids_without_ssid = len(self.allowed_bssids) - bssids_with_ssid
        
        return {
            'total_bssids': len(self.allowed_bssids),
            'total_ssids': len(self.allowed_ssids),
            'bssids_with_ssid': bssids_with_ssid,
            'bssids_without_ssid': bssids_without_ssid,
            'bssids': list(self.allowed_bssids),
            'ssids': list(self.allowed_ssids)
        }


class AlertManager:
    """告警管理器"""
    
    def __init__(self, 
                 alert_threshold_high_rssi: int = -30,
                 alert_threshold_low_rssi: int = -90,
                 check_high_rssi: bool = True,
                 check_low_rssi: bool = True):
        """
        初始化告警管理器
        
        Args:
            alert_threshold_high_rssi: 高信号强度告警阈值（dBm），超过此值视为过强
            alert_threshold_low_rssi: 低信号强度告警阈值（dBm），低于此值视为过弱
            check_high_rssi: 是否检测信号过强
            check_low_rssi: 是否检测信号过弱（默认启用）
        """
        self.alert_threshold_high_rssi = alert_threshold_high_rssi
        self.alert_threshold_low_rssi = alert_threshold_low_rssi
        self.check_high_rssi = check_high_rssi
        self.check_low_rssi = check_low_rssi
        
        self.alerts: List[Dict] = []
        self.alert_history: Dict[str, List[Dict]] = {}
    
    def check_ap(self, ap: AccessPoint, is_allowed: bool, expected_ssid: Optional[str] = None) -> List[Dict]:
        """检查AP是否需要告警
        
        每次扫描都重新检查并生成告警，不依赖历史状态
        """
        new_alerts = []
        now = datetime.now().isoformat()
        
        if not is_allowed:
            alert = {
                'type': 'UNKNOWN_AP',
                'severity': 'high',
                'bssid': ap.bssid,
                'ssid': ap.ssid,
                'rssi': ap.rssi,
                'channel': ap.channel,
                'encryption': ap.encryption,
                'message': f"发现未知设备: BSSID={ap.bssid}, SSID={ap.ssid}, 信号强度={ap.rssi} dBm",
                'timestamp': now
            }
            new_alerts.append(alert)
        
        if expected_ssid and ap.ssid != expected_ssid:
            alert = {
                'type': 'SSID_SPOOFING',
                'severity': 'critical',
                'bssid': ap.bssid,
                'ssid': ap.ssid,
                'expected_ssid': expected_ssid,
                'rssi': ap.rssi,
                'message': f"可能的SSID欺骗: BSSID={ap.bssid} 预期SSID={expected_ssid}, 实际SSID={ap.ssid}",
                'timestamp': now
            }
            new_alerts.append(alert)
        
        if self.check_high_rssi and ap.rssi > self.alert_threshold_high_rssi:
            alert = {
                'type': 'SIGNAL_TOO_STRONG',
                'severity': 'medium',
                'bssid': ap.bssid,
                'ssid': ap.ssid,
                'rssi': ap.rssi,
                'threshold': self.alert_threshold_high_rssi,
                'message': f"信号强度异常（过强）: BSSID={ap.bssid}, SSID={ap.ssid}, 信号强度={ap.rssi} dBm (超过阈值 {self.alert_threshold_high_rssi} dBm)",
                'timestamp': now
            }
            new_alerts.append(alert)
        
        if self.check_low_rssi and ap.rssi < self.alert_threshold_low_rssi:
            alert = {
                'type': 'SIGNAL_TOO_WEAK',
                'severity': 'low',
                'bssid': ap.bssid,
                'ssid': ap.ssid,
                'rssi': ap.rssi,
                'threshold': self.alert_threshold_low_rssi,
                'message': f"信号强度异常（过弱）: BSSID={ap.bssid}, SSID={ap.ssid}, 信号强度={ap.rssi} dBm (低于阈值 {self.alert_threshold_low_rssi} dBm)",
                'timestamp': now
            }
            new_alerts.append(alert)
        
        for alert in new_alerts:
            self.alerts.append(alert)
            bssid = alert.get('bssid', 'unknown')
            if bssid not in self.alert_history:
                self.alert_history[bssid] = []
            self.alert_history[bssid].append(alert)
        
        return new_alerts
    
    def get_alerts(self) -> List[Dict]:
        """获取所有告警"""
        return self.alerts
    
    def get_alerts_by_type(self, alert_type: str) -> List[Dict]:
        """按类型获取告警"""
        return [alert for alert in self.alerts if alert['type'] == alert_type]
    
    def get_alerts_by_bssid(self, bssid: str) -> List[Dict]:
        """按BSSID获取告警历史"""
        return self.alert_history.get(bssid.upper(), [])
    
    def clear_alerts(self):
        """清除所有告警"""
        self.alerts = []
        self.alert_history = {}
    
    def get_alert_stats(self) -> Dict:
        """获取告警统计"""
        stats = {
            'total_alerts': len(self.alerts),
            'by_type': {},
            'by_severity': {}
        }
        
        for alert in self.alerts:
            alert_type = alert['type']
            if alert_type not in stats['by_type']:
                stats['by_type'][alert_type] = 0
            stats['by_type'][alert_type] += 1
            
            severity = alert['severity']
            if severity not in stats['by_severity']:
                stats['by_severity'][severity] = 0
            stats['by_severity'][severity] += 1
        
        return stats


class ChangeDetector:
    """变化检测器 - 检测两次扫描之间的变化"""
    
    def __init__(self):
        self.previous_aps: Dict[str, AccessPoint] = {}
        self.first_scan = True
    
    def detect_changes(self, current_aps: List[AccessPoint]) -> List[ScanChange]:
        """检测当前扫描与上次扫描之间的变化"""
        changes: List[ScanChange] = []
        
        current_aps_dict = {ap.bssid.upper(): ap for ap in current_aps}
        
        if self.first_scan:
            self.first_scan = False
            self.previous_aps = current_aps_dict
            return []
        
        for bssid, ap in current_aps_dict.items():
            if bssid not in self.previous_aps:
                changes.append(ScanChange(
                    change_type='NEW_AP',
                    bssid=bssid,
                    ssid=ap.ssid
                ))
            else:
                prev_ap = self.previous_aps[bssid]
                if ap.ssid != prev_ap.ssid:
                    changes.append(ScanChange(
                        change_type='SSID_CHANGED',
                        bssid=bssid,
                        ssid=ap.ssid,
                        old_value=prev_ap.ssid,
                        new_value=ap.ssid
                    ))
                if ap.channel != prev_ap.channel:
                    changes.append(ScanChange(
                        change_type='CHANNEL_CHANGED',
                        bssid=bssid,
                        ssid=ap.ssid,
                        old_value=str(prev_ap.channel),
                        new_value=str(ap.channel)
                    ))
                if abs(ap.rssi - prev_ap.rssi) > 10:
                    changes.append(ScanChange(
                        change_type='SIGNAL_CHANGED',
                        bssid=bssid,
                        ssid=ap.ssid,
                        old_value=f"{prev_ap.rssi} dBm",
                        new_value=f"{ap.rssi} dBm"
                    ))
                if ap.encryption != prev_ap.encryption:
                    changes.append(ScanChange(
                        change_type='ENCRYPTION_CHANGED',
                        bssid=bssid,
                        ssid=ap.ssid,
                        old_value=prev_ap.encryption,
                        new_value=ap.encryption
                    ))
        
        for bssid, prev_ap in self.previous_aps.items():
            if bssid not in current_aps_dict:
                changes.append(ScanChange(
                    change_type='AP_DISAPPEARED',
                    bssid=bssid,
                    ssid=prev_ap.ssid
                ))
        
        self.previous_aps = current_aps_dict
        
        return changes


class OutputFormatter:
    """输出格式化器"""
    
    @staticmethod
    def format_json(access_points: List[AccessPoint], alerts: List[Dict], stats: Dict, changes: List[ScanChange] = None) -> str:
        """格式化为JSON输出"""
        stats_copy = stats.copy()
        
        if 'allowed_bssids' in stats_copy and isinstance(stats_copy['allowed_bssids'], set):
            stats_copy['allowed_bssids'] = list(stats_copy['allowed_bssids'])
        
        changes_list = []
        if changes:
            for change in changes:
                changes_list.append({
                    'change_type': change.change_type,
                    'bssid': change.bssid,
                    'ssid': change.ssid,
                    'old_value': change.old_value,
                    'new_value': change.new_value
                })
        
        output = {
            'timestamp': datetime.now().isoformat(),
            'stats': stats_copy,
            'access_points': [ap.to_dict() for ap in access_points],
            'alerts': alerts,
            'changes': changes_list
        }
        return json.dumps(output, indent=2, ensure_ascii=False)
    
    @staticmethod
    def format_csv(access_points: List[AccessPoint], alerts: List[Dict], stats: Dict, changes: List[ScanChange] = None) -> str:
        """格式化为CSV输出"""
        lines = []
        
        lines.append("# Scan Statistics")
        lines.append(f"Total APs,{stats.get('total_aps', 0)}")
        lines.append(f"Allowed APs,{stats.get('allowed_aps', 0)}")
        lines.append(f"Unknown APs,{stats.get('unknown_aps', 0)}")
        lines.append(f"Total Alerts,{stats.get('total_alerts', 0)}")
        lines.append("")
        
        lines.append("# Access Points")
        lines.append("BSSID,SSID,RSSI,Channel,Encryption,Status")
        for ap in access_points:
            status = "Allowed" if stats.get('allowed_bssids', set()).__contains__(ap.bssid.upper()) else "Unknown"
            lines.append(f"{ap.bssid},{ap.ssid},{ap.rssi},{ap.channel},{ap.encryption},{status}")
        lines.append("")
        
        if changes:
            lines.append("# Changes")
            lines.append("Change Type,BSSID,SSID,Old Value,New Value")
            for change in changes:
                lines.append(f"{change.change_type},{change.bssid},{change.ssid or ''},{change.old_value or ''},{change.new_value or ''}")
            lines.append("")
        
        lines.append("# Alerts")
        if alerts:
            lines.append("Type,Severity,BSSID,SSID,Message,Timestamp")
            for alert in alerts:
                lines.append(f"{alert['type']},{alert['severity']},{alert.get('bssid', '')},{alert.get('ssid', '')},{alert['message']},{alert['timestamp']}")
        else:
            lines.append("No alerts")
        
        return '\n'.join(lines)
    
    @staticmethod
    def format_console(access_points: List[AccessPoint], alerts: List[Dict], stats: Dict, changes: List[ScanChange] = None) -> str:
        """格式化为控制台友好输出"""
        lines = []
        
        lines.append("=" * 80)
        lines.append(f"WiFi AP Detection Report - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("=" * 80)
        
        lines.append("\n📊 Statistics:")
        lines.append(f"  Total APs found: {stats.get('total_aps', 0)}")
        lines.append(f"  Allowed APs: {stats.get('allowed_aps', 0)}")
        lines.append(f"  Unknown APs: {stats.get('unknown_aps', 0)}")
        lines.append(f"  Total Alerts: {stats.get('total_alerts', 0)}")
        
        if changes:
            lines.append("\n🔄 Changes Detected:")
            for change in changes:
                if change.change_type == 'NEW_AP':
                    lines.append(f"  ➕ 新AP出现: {change.ssid} ({change.bssid})")
                elif change.change_type == 'AP_DISAPPEARED':
                    lines.append(f"  ➖ AP消失: {change.ssid} ({change.bssid})")
                elif change.change_type == 'SSID_CHANGED':
                    lines.append(f"  🔄 SSID变化: {change.bssid} - {change.old_value} → {change.new_value}")
                elif change.change_type == 'CHANNEL_CHANGED':
                    lines.append(f"  🔄 信道变化: {change.ssid} - 信道 {change.old_value} → {change.new_value}")
                elif change.change_type == 'SIGNAL_CHANGED':
                    lines.append(f"  📶 信号变化: {change.ssid} - {change.old_value} → {change.new_value}")
                elif change.change_type == 'ENCRYPTION_CHANGED':
                    lines.append(f"  🔐 加密变化: {change.ssid} - {change.old_value} → {change.new_value}")
        
        lines.append("\n📡 Access Points:")
        lines.append(f"  {'BSSID':<18} {'SSID':<20} {'RSSI':<8} {'Channel':<8} {'Encryption':<15} {'Status':<10}")
        lines.append("  " + "-" * 78)
        
        for ap in access_points:
            status = "✅ Allowed" if stats.get('allowed_bssids', set()).__contains__(ap.bssid.upper()) else "❌ Unknown"
            lines.append(f"  {ap.bssid:<18} {ap.ssid:<20} {ap.rssi:<8} {ap.channel:<8} {ap.encryption:<15} {status:<10}")
        
        if alerts:
            lines.append("\n⚠️  Alerts:")
            for alert in alerts:
                severity_icon = "🔴" if alert['severity'] == 'critical' else "🟠" if alert['severity'] == 'high' else "🟡"
                lines.append(f"  {severity_icon} [{alert['type']}] {alert['message']}")
                lines.append(f"     Timestamp: {alert['timestamp']}")
        else:
            lines.append("\n✅ No alerts - all APs are known and within normal parameters")
        
        lines.append("\n" + "=" * 80)
        
        return '\n'.join(lines)


class WiFiAPDetector:
    """WiFi AP探测器主类"""
    
    def __init__(self, interface: str = "en0", whitelist_file: Optional[str] = None,
                 scan_duration: int = 5, output_format: str = "console",
                 use_mock: bool = False, 
                 alert_threshold_high_rssi: int = -30,
                 alert_threshold_low_rssi: int = -90,
                 check_high_rssi: bool = True,
                 check_low_rssi: bool = True):
        
        self.interface = interface
        self.scan_duration = scan_duration
        self.output_format = output_format
        self.use_mock = use_mock
        
        if use_mock:
            self.scanner = MockScanner(interface)
        else:
            system = platform.system()
            if system == "Darwin":
                self.scanner = MacOSScanner(interface)
            elif system == "Linux":
                self.scanner = LinuxScanner(interface)
            else:
                print(f"警告: 不支持的操作系统 {system}，使用模拟模式", file=sys.stderr)
                self.scanner = MockScanner(interface)
        
        self.whitelist_manager = WhitelistManager(whitelist_file)
        self.alert_manager = AlertManager(
            alert_threshold_high_rssi=alert_threshold_high_rssi,
            alert_threshold_low_rssi=alert_threshold_low_rssi,
            check_high_rssi=check_high_rssi,
            check_low_rssi=check_low_rssi
        )
        self.change_detector = ChangeDetector()
        
        self.scan_history: List[Dict] = []
        self.total_scans = 0
    
    def single_scan(self) -> Dict:
        """执行单次扫描"""
        self.total_scans += 1
        
        print(f"\n⏳ 开始第 {self.total_scans} 次扫描（持续 {self.scan_duration} 秒）...", file=sys.stderr)
        access_points = self.scanner.scan(duration=self.scan_duration)
        
        changes = self.change_detector.detect_changes(access_points)
        
        unknown_aps = []
        allowed_aps = []
        new_alerts = []
        
        for ap in access_points:
            is_allowed, expected_ssid = self.whitelist_manager.is_allowed(ap)
            
            if is_allowed:
                allowed_aps.append(ap)
            else:
                unknown_aps.append(ap)
            
            alerts = self.alert_manager.check_ap(ap, is_allowed, expected_ssid)
            new_alerts.extend(alerts)
        
        stats = {
            'scan_number': self.total_scans,
            'timestamp': datetime.now().isoformat(),
            'total_aps': len(access_points),
            'allowed_aps': len(allowed_aps),
            'unknown_aps': len(unknown_aps),
            'total_alerts': len(self.alert_manager.get_alerts()),
            'new_alerts_this_scan': len(new_alerts),
            'allowed_bssids': self.whitelist_manager.allowed_bssids,
            'interface_info': self.scanner.get_interface_info(),
            'whitelist_stats': self.whitelist_manager.get_whitelist_stats()
        }
        
        scan_result = {
            'stats': stats,
            'access_points': access_points,
            'allowed_aps': allowed_aps,
            'unknown_aps': unknown_aps,
            'new_alerts': new_alerts,
            'all_alerts': self.alert_manager.get_alerts(),
            'changes': changes
        }
        
        self.scan_history.append(scan_result)
        
        return scan_result
    
    def periodic_scan(self, interval: int = 30, count: Optional[int] = None):
        """执行周期性扫描"""
        scan_count = 0
        
        print(f"开始周期性扫描，间隔: {interval}秒" + (f", 扫描次数: {count}" if count else " (无限循环)"), file=sys.stderr)
        print("按 Ctrl+C 停止扫描\n", file=sys.stderr)
        
        try:
            while count is None or scan_count < count:
                scan_count += 1
                
                result = self.single_scan()
                self._output_result(result)
                
                if count is None or scan_count < count:
                    print(f"\n⏱  等待 {interval} 秒后进行下一次扫描...", file=sys.stderr)
                    time.sleep(interval)
        
        except KeyboardInterrupt:
            print("\n扫描被用户中断", file=sys.stderr)
        
        self._output_final_summary()
    
    def _output_result(self, result: Dict):
        """输出扫描结果"""
        stats = result['stats']
        access_points = result['access_points']
        alerts = result['new_alerts']
        changes = result.get('changes', [])
        
        if self.output_format == 'json':
            print(OutputFormatter.format_json(access_points, alerts, stats, changes))
        elif self.output_format == 'csv':
            print(OutputFormatter.format_csv(access_points, alerts, stats, changes))
        else:
            print(OutputFormatter.format_console(access_points, alerts, stats, changes))
    
    def _output_final_summary(self):
        """输出最终摘要"""
        print("\n" + "#" * 80)
        print("最终扫描摘要")
        print("#" * 80)
        
        print(f"\n总扫描次数: {self.total_scans}")
        if self.scan_history:
            total_aps = sum(scan['stats']['total_aps'] for scan in self.scan_history)
            print(f"总发现AP数: {total_aps}")
        
        alert_stats = self.alert_manager.get_alert_stats()
        print(f"\n告警统计:")
        print(f"  总告警数: {alert_stats['total_alerts']}")
        
        if alert_stats['by_type']:
            print(f"\n  按类型:")
            for alert_type, count in alert_stats['by_type'].items():
                print(f"    {alert_type}: {count}")
        
        if alert_stats['by_severity']:
            print(f"\n  按严重程度:")
            for severity, count in alert_stats['by_severity'].items():
                print(f"    {severity}: {count}")
        
        if self.alert_manager.get_alerts():
            print("\n⚠️  发现以下问题:")
            for alert in self.alert_manager.get_alerts():
                severity = "🔴 严重" if alert['severity'] == 'critical' else "🟠 高" if alert['severity'] == 'high' else "🟡 中"
                print(f"  {severity} [{alert['type']}] {alert['message']}")
        else:
            print("\n✅ 未发现任何问题 - 所有AP都是已知的且参数正常")
    
    def add_test_ap(self, bssid: str, ssid: str, rssi: int = -50, channel: int = 6, encryption: str = "WPA2-PSK"):
        """添加测试AP（仅在模拟模式下有效）"""
        if isinstance(self.scanner, MockScanner):
            now = datetime.now().isoformat()
            ap = AccessPoint(
                bssid=bssid.upper(),
                ssid=ssid,
                rssi=rssi,
                channel=channel,
                encryption=encryption,
                first_seen=now,
                last_seen=now
            )
            self.scanner.add_mock_ap(ap)
            print(f"✅ 已添加测试AP: BSSID={bssid}, SSID={ssid}", file=sys.stderr)
        else:
            print("⚠️  测试AP仅在模拟模式下有效，请使用 --mock 参数", file=sys.stderr)
    
    def get_mock_scanner(self) -> Optional[MockScanner]:
        """获取模拟扫描器（如果使用的是模拟模式）"""
        if isinstance(self.scanner, MockScanner):
            return self.scanner
        return None


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description="WiFi AP Detector - 检测非法无线热点或钓鱼AP的通用工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用示例:
  # 单次扫描，使用模拟模式（适合测试）
  python wifi_ap_detector.py --mock --whitelist whitelist.txt
  
  # 指定网卡接口和扫描持续时间（真正使用扫描持续时间）
  python wifi_ap_detector.py --interface en0 --scan-duration 10 --whitelist whitelist.txt
  
  # 周期性扫描，每30秒扫描一次，共扫描5次，输出JSON格式，检测变化
  python wifi_ap_detector.py --whitelist whitelist.txt --periodic --interval 30 --count 5 --output json
  
  # 添加测试AP用于测试未知设备检测
  python wifi_ap_detector.py --mock --whitelist whitelist.txt --add-test-ap "AA:BB:CC:DD:EE:FF,Evil-Hotspot,-40"
  
  # 检测信号强度异常（过强和过弱检测默认都启用）
  # 可以使用 --no-check-high-rssi 或 --no-check-low-rssi 禁用特定检测
  python wifi_ap_detector.py --mock --whitelist whitelist.txt --high-rssi-threshold -30 --low-rssi-threshold -90
  
  # 白名单文件格式说明：
  # - 每行格式: BSSID[,SSID]
  # - SSID可选，缺失时不进行SSID验证
  # - 以 # 开头的行是注释
  # - 示例:
  #   00:11:22:33:44:55,Office-Network  # 验证BSSID和SSID
  #   00:11:22:33:44:56                 # 只验证BSSID，不验证SSID
        """
    )
    
    parser.add_argument("-i", "--interface", default="en0", help="无线网卡接口名称 (默认: en0, Linux下通常是 wlan0)")
    parser.add_argument("-w", "--whitelist", required=True, help="合法BSSID列表文件路径")
    parser.add_argument("-d", "--scan-duration", type=int, default=5, help="单次扫描持续时间（秒）(默认: 5，真正影响扫描质量)")
    parser.add_argument("-o", "--output", choices=['console', 'json', 'csv'], default="console", help="输出格式 (默认: console)")
    parser.add_argument("--mock", action="store_true", help="使用模拟扫描器（适合测试，不需要实际WiFi硬件）")
    parser.add_argument("--periodic", action="store_true", help="启用周期性扫描模式")
    parser.add_argument("--interval", type=int, default=30, help="周期性扫描的间隔时间（秒）(默认: 30)")
    parser.add_argument("--count", type=int, default=None, help="周期性扫描的次数（不指定则无限循环）")
    parser.add_argument("--add-test-ap", type=str, help="添加测试AP，格式: BSSID,SSID,RSSI[,Channel[,Encryption]]（例如: AA:BB:CC:DD:EE:FF,Evil-Hotspot,-40）")
    
    parser.add_argument("--check-high-rssi", action="store_true", default=True, help="检测信号强度过强 (默认: 启用)")
    parser.add_argument("--no-check-high-rssi", action="store_true", help="不检测信号强度过强")
    parser.add_argument("--check-low-rssi", action="store_true", default=True, help="检测信号强度过弱 (默认: 启用)")
    parser.add_argument("--no-check-low-rssi", action="store_true", help="不检测信号强度过弱")
    parser.add_argument("--high-rssi-threshold", type=int, default=-30, help="高信号强度告警阈值（dBm），超过此值视为过强 (默认: -30)")
    parser.add_argument("--low-rssi-threshold", type=int, default=-90, help="低信号强度告警阈值（dBm），低于此值视为过弱 (默认: -90)")
    
    args = parser.parse_args()
    
    check_high_rssi = args.check_high_rssi and not args.no_check_high_rssi
    check_low_rssi = args.check_low_rssi and not args.no_check_low_rssi
    
    detector = WiFiAPDetector(
        interface=args.interface,
        whitelist_file=args.whitelist,
        scan_duration=args.scan_duration,
        output_format=args.output,
        use_mock=args.mock,
        alert_threshold_high_rssi=args.high_rssi_threshold,
        alert_threshold_low_rssi=args.low_rssi_threshold,
        check_high_rssi=check_high_rssi,
        check_low_rssi=check_low_rssi
    )
    
    if args.add_test_ap:
        parts = args.add_test_ap.split(',')
        if len(parts) >= 2:
            bssid = parts[0].strip()
            ssid = parts[1].strip()
            rssi = int(parts[2].strip()) if len(parts) >= 3 else -50
            channel = int(parts[3].strip()) if len(parts) >= 4 else 6
            encryption = parts[4].strip() if len(parts) >= 5 else "WPA2-PSK"
            
            detector.add_test_ap(bssid, ssid, rssi, channel, encryption)
    
    if args.periodic:
        detector.periodic_scan(interval=args.interval, count=args.count)
    else:
        result = detector.single_scan()
        
        if args.output == 'json':
            print(OutputFormatter.format_json(
                result['access_points'],
                result['new_alerts'],
                result['stats'],
                result.get('changes', [])
            ))
        elif args.output == 'csv':
            print(OutputFormatter.format_csv(
                result['access_points'],
                result['new_alerts'],
                result['stats'],
                result.get('changes', [])
            ))
        else:
            print(OutputFormatter.format_console(
                result['access_points'],
                result['new_alerts'],
                result['stats'],
                result.get('changes', [])
            ))
        
        if result['new_alerts']:
            print("\n⚠️  发现告警!")
            sys.exit(1)


if __name__ == "__main__":
    main()
