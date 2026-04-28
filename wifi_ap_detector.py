#!/usr/bin/env python3
"""
WiFi AP Detector - 检测非法无线热点或钓鱼AP的工具
支持周期性扫描、白名单对比、异常检测和告警功能
"""

import argparse
import json
import csv
import time
import subprocess
import re
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass, asdict
from typing import List, Dict, Optional, Set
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


class ScannerInterface(ABC):
    """扫描器接口 - 定义扫描器的基本功能"""
    
    @abstractmethod
    def scan(self) -> List[AccessPoint]:
        """执行扫描并返回发现的AP列表"""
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
    
    def scan(self) -> List[AccessPoint]:
        """执行WiFi扫描"""
        access_points = []
        
        if self.airport_path:
            access_points = self._scan_with_airport()
        else:
            access_points = self._scan_with_system_profiler()
        
        return access_points
    
    def _scan_with_airport(self) -> List[AccessPoint]:
        """使用airport工具进行扫描"""
        access_points = []
        
        try:
            result = subprocess.run(
                [self.airport_path, "-s"],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')
                if len(lines) > 1:
                    for line in lines[1:]:
                        ap = self._parse_airport_line(line)
                        if ap:
                            access_points.append(ap)
        except Exception as e:
            print(f"使用airport扫描时出错: {e}")
        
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
    
    def _scan_with_system_profiler(self) -> List[AccessPoint]:
        """使用system_profiler进行扫描（备选方案）"""
        access_points = []
        
        try:
            result = subprocess.run(
                ["system_profiler", "SPAirPortDataType"],
                capture_output=True,
                text=True,
                timeout=60
            )
            
            if result.returncode == 0:
                access_points = self._parse_system_profiler_output(result.stdout)
        except Exception as e:
            print(f"使用system_profiler扫描时出错: {e}")
        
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


class MockScanner(ScannerInterface):
    """模拟扫描器 - 用于测试目的"""
    
    def __init__(self, interface: str = "en0"):
        self.interface = interface
        self.simulated_aps: List[AccessPoint] = []
        self._initialize_mock_aps()
    
    def _initialize_mock_aps(self):
        """初始化模拟的AP列表"""
        now = datetime.now().isoformat()
        
        self.simulated_aps = [
            AccessPoint(
                bssid="00:11:22:33:44:55",
                ssid="Office-Network",
                rssi=-45,
                channel=6,
                encryption="WPA2-PSK",
                first_seen=now,
                last_seen=now
            ),
            AccessPoint(
                bssid="00:11:22:33:44:56",
                ssid="Office-Network-5G",
                rssi=-52,
                channel=44,
                encryption="WPA2-PSK",
                first_seen=now,
                last_seen=now
            ),
            AccessPoint(
                bssid="11:22:33:44:55:66",
                ssid="Neighbor-WiFi",
                rssi=-75,
                channel=11,
                encryption="WPA2-PSK",
                first_seen=now,
                last_seen=now
            )
        ]
    
    def add_mock_ap(self, ap: AccessPoint):
        """添加模拟AP"""
        self.simulated_aps.append(ap)
    
    def remove_mock_ap(self, bssid: str):
        """移除模拟AP"""
        self.simulated_aps = [ap for ap in self.simulated_aps if ap.bssid.upper() != bssid.upper()]
    
    def scan(self) -> List[AccessPoint]:
        """模拟扫描"""
        now = datetime.now().isoformat()
        for ap in self.simulated_aps:
            ap.last_seen = now
        
        return self.simulated_aps.copy()
    
    def get_interface_info(self) -> Dict:
        """获取模拟的网卡接口信息"""
        return {
            'interface': self.interface,
            'status': 'active',
            'type': 'mock',
            'connected_ssid': 'Office-Network',
            'connected_bssid': '00:11:22:33:44:55',
            'current_rssi': -45
        }


class WhitelistManager:
    """白名单管理器"""
    
    def __init__(self, whitelist_file: Optional[str] = None):
        self.whitelist_file = whitelist_file
        self.allowed_bssids: Set[str] = set()
        self.allowed_ssids: Set[str] = set()
        self.bssid_to_ssid: Dict[str, str] = {}
        
        if whitelist_file:
            self.load_whitelist(whitelist_file)
    
    def load_whitelist(self, filepath: str):
        """从文件加载白名单"""
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            
            for line in lines:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                
                parts = line.split(',')
                if len(parts) >= 1:
                    bssid = parts[0].strip().upper()
                    if re.match(r'^([0-9A-F]{2}:){5}[0-9A-F]{2}$', bssid):
                        self.allowed_bssids.add(bssid)
                        
                        if len(parts) >= 2:
                            ssid = parts[1].strip()
                            self.bssid_to_ssid[bssid] = ssid
                            self.allowed_ssids.add(ssid)
        
        except FileNotFoundError:
            print(f"警告: 白名单文件 '{filepath}' 未找到")
        except Exception as e:
            print(f"加载白名单时出错: {e}")
    
    def is_allowed(self, ap: AccessPoint) -> bool:
        """检查AP是否在白名单中"""
        if ap.bssid.upper() in self.allowed_bssids:
            expected_ssid = self.bssid_to_ssid.get(ap.bssid.upper())
            if expected_ssid and ap.ssid != expected_ssid:
                return False
            return True
        
        return False
    
    def get_allowed_info(self, bssid: str) -> Optional[str]:
        """获取指定BSSID的预期SSID"""
        return self.bssid_to_ssid.get(bssid.upper())
    
    def get_whitelist_stats(self) -> Dict:
        """获取白名单统计信息"""
        return {
            'total_bssids': len(self.allowed_bssids),
            'total_ssids': len(self.allowed_ssids),
            'bssids': list(self.allowed_bssids),
            'ssids': list(self.allowed_ssids)
        }


class AlertManager:
    """告警管理器"""
    
    def __init__(self, alert_threshold_rssi: int = -30, alert_threshold_high_rssi: bool = True):
        self.alert_threshold_rssi = alert_threshold_rssi
        self.alert_threshold_high_rssi = alert_threshold_high_rssi
        self.alerts: List[Dict] = []
        self.alerted_bssids: Set[str] = set()
    
    def check_ap(self, ap: AccessPoint, is_allowed: bool, expected_ssid: Optional[str] = None) -> List[Dict]:
        """检查AP是否需要告警"""
        new_alerts = []
        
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
                'timestamp': datetime.now().isoformat()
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
                'timestamp': datetime.now().isoformat()
            }
            new_alerts.append(alert)
        
        if self.alert_threshold_high_rssi and ap.rssi > self.alert_threshold_rssi:
            alert = {
                'type': 'SIGNAL_ANOMALY',
                'severity': 'medium',
                'bssid': ap.bssid,
                'ssid': ap.ssid,
                'rssi': ap.rssi,
                'threshold': self.alert_threshold_rssi,
                'message': f"信号强度异常: BSSID={ap.bssid}, SSID={ap.ssid}, 信号强度={ap.rssi} dBm (超过阈值 {self.alert_threshold_rssi} dBm)",
                'timestamp': datetime.now().isoformat()
            }
            new_alerts.append(alert)
        
        for alert in new_alerts:
            if ap.bssid not in self.alerted_bssids:
                self.alerts.append(alert)
                self.alerted_bssids.add(ap.bssid)
        
        return new_alerts
    
    def get_alerts(self) -> List[Dict]:
        """获取所有告警"""
        return self.alerts
    
    def get_alerts_by_type(self, alert_type: str) -> List[Dict]:
        """按类型获取告警"""
        return [alert for alert in self.alerts if alert['type'] == alert_type]
    
    def clear_alerts(self):
        """清除所有告警"""
        self.alerts = []
        self.alerted_bssids = set()
    
    def get_alert_stats(self) -> Dict:
        """获取告警统计"""
        stats = {
            'total_alerts': len(self.alerts),
            'by_type': {}
        }
        
        for alert in self.alerts:
            alert_type = alert['type']
            if alert_type not in stats['by_type']:
                stats['by_type'][alert_type] = 0
            stats['by_type'][alert_type] += 1
        
        return stats


class OutputFormatter:
    """输出格式化器"""
    
    @staticmethod
    def format_json(access_points: List[AccessPoint], alerts: List[Dict], stats: Dict) -> str:
        """格式化为JSON输出"""
        stats_copy = stats.copy()
        
        if 'allowed_bssids' in stats_copy and isinstance(stats_copy['allowed_bssids'], set):
            stats_copy['allowed_bssids'] = list(stats_copy['allowed_bssids'])
        
        output = {
            'timestamp': datetime.now().isoformat(),
            'stats': stats_copy,
            'access_points': [ap.to_dict() for ap in access_points],
            'alerts': alerts
        }
        return json.dumps(output, indent=2, ensure_ascii=False)
    
    @staticmethod
    def format_csv(access_points: List[AccessPoint], alerts: List[Dict], stats: Dict) -> str:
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
        
        lines.append("# Alerts")
        if alerts:
            lines.append("Type,Severity,BSSID,SSID,Message,Timestamp")
            for alert in alerts:
                lines.append(f"{alert['type']},{alert['severity']},{alert.get('bssid', '')},{alert.get('ssid', '')},{alert['message']},{alert['timestamp']}")
        else:
            lines.append("No alerts")
        
        return '\n'.join(lines)
    
    @staticmethod
    def format_console(access_points: List[AccessPoint], alerts: List[Dict], stats: Dict) -> str:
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
                 use_mock: bool = False, alert_threshold_rssi: int = -30):
        
        self.interface = interface
        self.scan_duration = scan_duration
        self.output_format = output_format
        self.use_mock = use_mock
        
        self.scanner = MockScanner(interface) if use_mock else MacOSScanner(interface)
        self.whitelist_manager = WhitelistManager(whitelist_file)
        self.alert_manager = AlertManager(alert_threshold_rssi=alert_threshold_rssi)
        
        self.scan_history: List[Dict] = []
        self.total_scans = 0
    
    def single_scan(self) -> Dict:
        """执行单次扫描"""
        self.total_scans += 1
        
        access_points = self.scanner.scan()
        
        unknown_aps = []
        allowed_aps = []
        new_alerts = []
        
        for ap in access_points:
            is_allowed = self.whitelist_manager.is_allowed(ap)
            expected_ssid = self.whitelist_manager.get_allowed_info(ap.bssid)
            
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
            'interface_info': self.scanner.get_interface_info()
        }
        
        scan_result = {
            'stats': stats,
            'access_points': access_points,
            'allowed_aps': allowed_aps,
            'unknown_aps': unknown_aps,
            'new_alerts': new_alerts,
            'all_alerts': self.alert_manager.get_alerts()
        }
        
        self.scan_history.append(scan_result)
        
        return scan_result
    
    def periodic_scan(self, interval: int = 30, count: Optional[int] = None):
        """执行周期性扫描"""
        scan_count = 0
        
        print(f"开始周期性扫描，间隔: {interval}秒" + (f", 扫描次数: {count}" if count else " (无限循环)"))
        print("按 Ctrl+C 停止扫描\n")
        
        try:
            while count is None or scan_count < count:
                scan_count += 1
                print(f"\n--- 第 {scan_count} 次扫描 ---")
                
                result = self.single_scan()
                self._output_result(result)
                
                if count is None or scan_count < count:
                    time.sleep(interval)
        
        except KeyboardInterrupt:
            print("\n扫描被用户中断")
        
        self._output_final_summary()
    
    def _output_result(self, result: Dict):
        """输出扫描结果"""
        stats = result['stats']
        access_points = result['access_points']
        alerts = result['new_alerts']
        
        if self.output_format == 'json':
            print(OutputFormatter.format_json(access_points, alerts, stats))
        elif self.output_format == 'csv':
            print(OutputFormatter.format_csv(access_points, alerts, stats))
        else:
            print(OutputFormatter.format_console(access_points, alerts, stats))
    
    def _output_final_summary(self):
        """输出最终摘要"""
        print("\n" + "#" * 80)
        print("最终扫描摘要")
        print("#" * 80)
        
        print(f"\n总扫描次数: {self.total_scans}")
        print(f"总发现AP数: {sum(scan['stats']['total_aps'] for scan in self.scan_history)}")
        
        alert_stats = self.alert_manager.get_alert_stats()
        print(f"\n告警统计:")
        print(f"  总告警数: {alert_stats['total_alerts']}")
        for alert_type, count in alert_stats['by_type'].items():
            print(f"  {alert_type}: {count}")
        
        if self.alert_manager.get_alerts():
            print("\n⚠️  发现以下问题:")
            for alert in self.alert_manager.get_alerts():
                severity = "🔴 严重" if alert['severity'] == 'critical' else "🟠 高" if alert['severity'] == 'high' else "🟡 中"
                print(f"  {severity} [{alert['type']}] {alert['message']}")
    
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
            print(f"✅ 已添加测试AP: BSSID={bssid}, SSID={ssid}")
        else:
            print("⚠️  测试AP仅在模拟模式下有效，请使用 --mock 参数")
    
    def get_mock_scanner(self) -> Optional[MockScanner]:
        """获取模拟扫描器（如果使用的是模拟模式）"""
        if isinstance(self.scanner, MockScanner):
            return self.scanner
        return None


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description="WiFi AP Detector - 检测非法无线热点或钓鱼AP的工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用示例:
  # 单次扫描，使用模拟模式（适合测试）
  python wifi_ap_detector.py --mock --whitelist whitelist.txt
  
  # 指定网卡接口和扫描持续时间
  python wifi_ap_detector.py --interface en0 --scan-duration 10 --whitelist whitelist.txt
  
  # 周期性扫描，每30秒扫描一次，共扫描5次，输出JSON格式
  python wifi_ap_detector.py --whitelist whitelist.txt --periodic --interval 30 --count 5 --output json
  
  # 添加测试AP用于测试未知设备检测
  python wifi_ap_detector.py --mock --whitelist whitelist.txt --add-test-ap "AA:BB:CC:DD:EE:FF,Evil-Hotspot,-40"
        """
    )
    
    parser.add_argument("-i", "--interface", default="en0", help="无线网卡接口名称 (默认: en0)")
    parser.add_argument("-w", "--whitelist", required=True, help="合法BSSID列表文件路径")
    parser.add_argument("-d", "--scan-duration", type=int, default=5, help="单次扫描持续时间（秒）(默认: 5)")
    parser.add_argument("-o", "--output", choices=['console', 'json', 'csv'], default="console", help="输出格式 (默认: console)")
    parser.add_argument("--mock", action="store_true", help="使用模拟扫描器（适合测试，不需要实际WiFi硬件）")
    parser.add_argument("--periodic", action="store_true", help="启用周期性扫描模式")
    parser.add_argument("--interval", type=int, default=30, help="周期性扫描的间隔时间（秒）(默认: 30)")
    parser.add_argument("--count", type=int, default=None, help="周期性扫描的次数（不指定则无限循环）")
    parser.add_argument("--alert-threshold", type=int, default=-30, help="信号强度告警阈值（dBm），超过此值视为异常 (默认: -30)")
    parser.add_argument("--add-test-ap", type=str, help="添加测试AP，格式: BSSID,SSID,RSSI（例如: AA:BB:CC:DD:EE:FF,Evil-Hotspot,-40）")
    
    args = parser.parse_args()
    
    detector = WiFiAPDetector(
        interface=args.interface,
        whitelist_file=args.whitelist,
        scan_duration=args.scan_duration,
        output_format=args.output,
        use_mock=args.mock,
        alert_threshold_rssi=args.alert_threshold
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
                result['stats']
            ))
        elif args.output == 'csv':
            print(OutputFormatter.format_csv(
                result['access_points'],
                result['new_alerts'],
                result['stats']
            ))
        else:
            print(OutputFormatter.format_console(
                result['access_points'],
                result['new_alerts'],
                result['stats']
            ))
        
        if result['new_alerts']:
            print("\n⚠️  发现告警!")
            sys.exit(1)


if __name__ == "__main__":
    main()
