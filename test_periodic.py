#!/usr/bin/env python3
"""
测试周期性扫描和变化检测功能的脚本
"""

import sys
import time

sys.path.insert(0, '/Volumes/Data/PROJECT/GSB/26_4_28/7096')

from wifi_ap_detector import WiFiAPDetector, MockScanner, AccessPoint
from datetime import datetime


def test_periodic_scan():
    """测试周期性扫描和变化检测"""
    print("=" * 80)
    print("测试周期性扫描和变化检测功能")
    print("=" * 80)
    
    detector = WiFiAPDetector(
        interface="en0",
        whitelist_file="whitelist.txt",
        scan_duration=10,
        output_format="console",
        use_mock=True,
        alert_threshold_high_rssi=-30,
        alert_threshold_low_rssi=-90,
        check_high_rssi=True,
        check_low_rssi=False
    )
    
    mock_scanner = detector.get_mock_scanner()
    
    print(f"\n{'='*80}")
    print("第 1 次扫描（初始状态）")
    print(f"{'='*80}")
    result1 = detector.single_scan()
    
    print(f"\n📋 初始AP数量: {len(mock_scanner.base_aps)}")
    for ap_config in mock_scanner.base_aps:
        print(f"   - {ap_config['ssid']} ({ap_config['bssid']})")
    
    print(f"\n{'='*80}")
    print("添加一个测试AP: Evil-Hotspot (AA:BB:CC:DD:EE:FF)")
    print(f"{'='*80}")
    now = datetime.now().isoformat()
    test_ap = AccessPoint(
        bssid="AA:BB:CC:DD:EE:FF",
        ssid="Evil-Hotspot",
        rssi=-25,
        channel=6,
        encryption="WPA2-PSK",
        first_seen=now,
        last_seen=now
    )
    mock_scanner.add_mock_ap(test_ap)
    print(f"✅ 已添加测试AP: Evil-Hotspot (AA:BB:CC:DD:EE:FF)")
    
    print(f"\n📋 添加后AP数量: {len(mock_scanner.base_aps)}")
    for ap_config in mock_scanner.base_aps:
        print(f"   - {ap_config['ssid']} ({ap_config['bssid']})")
    
    print(f"\n{'='*80}")
    print("第 2 次扫描（应该检测到新AP出现）")
    print(f"{'='*80}")
    result2 = detector.single_scan()
    
    if result2.get('changes'):
        print(f"\n🔄 检测到的变化:")
        for change in result2['changes']:
            print(f"   - {change.change_type}: {change.ssid} ({change.bssid})")
    
    print(f"\n{'='*80}")
    print("移除测试AP: Evil-Hotspot (AA:BB:CC:DD:EE:FF)")
    print(f"{'='*80}")
    mock_scanner.remove_mock_ap("AA:BB:CC:DD:EE:FF")
    print(f"✅ 已移除测试AP: Evil-Hotspot (AA:BB:CC:DD:EE:FF)")
    
    print(f"\n📋 移除后AP数量: {len(mock_scanner.base_aps)}")
    for ap_config in mock_scanner.base_aps:
        print(f"   - {ap_config['ssid']} ({ap_config['bssid']})")
    
    print(f"\n{'='*80}")
    print("第 3 次扫描（应该检测到AP消失）")
    print(f"{'='*80}")
    result3 = detector.single_scan()
    
    if result3.get('changes'):
        print(f"\n🔄 检测到的变化:")
        for change in result3['changes']:
            print(f"   - {change.change_type}: {change.ssid} ({change.bssid})")
    
    print(f"\n{'='*80}")
    print("最终摘要")
    print(f"{'='*80}")
    
    print(f"\n📊 总扫描次数: {detector.total_scans}")
    print(f"\n📋 告警统计:")
    alert_stats = detector.alert_manager.get_alert_stats()
    print(f"  总告警数: {alert_stats['total_alerts']}")
    
    if alert_stats['by_type']:
        print(f"\n  按类型:")
        for alert_type, count in alert_stats['by_type'].items():
            print(f"    {alert_type}: {count}")
    
    print(f"\n{'='*80}")
    print("测试完成!")
    print(f"{'='*80}")
    
    print("""
📝 测试结果说明:
1. 第1次扫描: 初始状态，检测到已知AP
2. 第2次扫描: 添加了Evil-Hotspot，变化检测应该显示 '新AP出现'
3. 第3次扫描: 移除了Evil-Hotspot，变化检测应该显示 'AP消失'

变化检测类型:
- ➕ NEW_AP: 新AP出现
- ➖ AP_DISAPPEARED: AP消失
- 🔄 SSID_CHANGED: SSID变化
- 🔄 CHANNEL_CHANGED: 信道变化
- 📶 SIGNAL_CHANGED: 信号变化（超过10dBm）
- 🔐 ENCRYPTION_CHANGED: 加密方式变化
""")


if __name__ == "__main__":
    test_periodic_scan()
