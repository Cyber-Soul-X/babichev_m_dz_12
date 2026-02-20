import asyncio
import pyshark
import pandas as pd
import matplotlib.pyplot as plt
from collections import Counter
from datetime import datetime

# Создаем event loop
loop = asyncio.new_event_loop()
asyncio.set_event_loop(loop)

print("🔍 Анализ DHCP дампа...")

# Загружаем дамп
cap = pyshark.FileCapture('dhcp.pcapng', eventloop=loop)

dhcp_packets = []
suspicious_ips = []

for pkt in cap:
    if hasattr(pkt, 'dhcp'):
        # Тип запроса
        msg_type = "Unknown"
        if hasattr(pkt.dhcp, 'option_dhcp_message_type'):
            msg_type = pkt.dhcp.option_dhcp_message_type
            type_names = {'1': 'Discover', '2': 'Offer', '3': 'Request', '5': 'ACK'}
            msg_type = f"DHCP {type_names.get(msg_type, msg_type)}"
        
        packet = {
            'time': pkt.sniff_time,
            'type': msg_type,
            'src_ip': pkt.ip.src if hasattr(pkt, 'ip') else '0.0.0.0',
            'dst_ip': pkt.ip.dst if hasattr(pkt, 'ip') else '255.255.255.255'
        }
        
        dhcp_packets.append(packet)

cap.close()

if dhcp_packets:
    # ===== 1. ТАБЛИЦА =====
    print("\n📋 ТАБЛИЦА DHCP ЗАПРОСОВ")
    print("-"*50)
    
    df = pd.DataFrame(dhcp_packets)
    print(df[['time', 'type', 'src_ip', 'dst_ip']].to_string())
    df.to_csv('dhcp_analysis.csv', index=False)
    print("\n✅ Таблица сохранена в dhcp_analysis.csv")
    
    # ===== 2. ПОДОЗРИТЕЛЬНЫЕ IP =====
    print("\n" + "="*50)
    print("🚨 ПОДОЗРИТЕЛЬНЫЕ IP-АДРЕСА")
    print("="*50)
    
    print("\n🔍 Широковещательные адреса:")
    for p in dhcp_packets:
        if p['src_ip'] == '0.0.0.0':
            print(f"   ⚠ {p['src_ip']} (источник) - {p['time']}")
            suspicious_ips.append(p['src_ip'])
        if p['dst_ip'] == '255.255.255.255':
            print(f"   ⚠ {p['dst_ip']} (назначение) - {p['time']}")
            suspicious_ips.append(p['dst_ip'])
    
    if not suspicious_ips:
        print("   ✅ Подозрительных IP не обнаружено")
    
    # ===== 3. МИНИМАЛЬНЫЙ ГРАФИК =====
    print("\n" + "="*50)
    print("📊 ГРАФИК DHCP ЗАПРОСОВ")
    print("="*50)
    
    # Простой линейный график
    plt.figure(figsize=(10, 5))
    
    # Данные для графика
    requests = range(1, len(dhcp_packets) + 1)
    
    # Линейный график
    plt.plot(requests, requests, 'bo-', linewidth=2, markersize=8)
    
    # Настройки
    plt.xlabel('Номер запроса', fontsize=12)
    plt.ylabel('Количество запросов', fontsize=12)
    plt.title('Количество DHCP запросов', fontsize=14, fontweight='bold')
    plt.grid(True, alpha=0.3)
    plt.xticks(requests)
    plt.yticks(requests)
    
    # Подписи точек
    for i, pkt in enumerate(dhcp_packets, 1):
        plt.annotate(pkt['type'].replace('DHCP ', ''), 
                    (i, i), 
                    textcoords="offset points", 
                    xytext=(0, 10), 
                    ha='center',
                    fontsize=9)
    
    plt.tight_layout()
    plt.savefig('dhcp_graph.png')
    plt.show()
    
    print("✅ График сохранен в dhcp_graph.png")
    
    # Статистика
    print("\n📊 СТАТИСТИКА")
    print("-"*50)
    type_counts = Counter([p['type'] for p in dhcp_packets])
    for type_name, count in type_counts.items():
        print(f"   {type_name}: {count}")
    print(f"\n   Всего запросов: {len(dhcp_packets)}")

print("\n✅ Анализ завершен!")