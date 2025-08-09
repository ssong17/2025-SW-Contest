# Monitoring/modules/packet_analyzer.py

import logging
from scapy.all import IP, TCP, UDP, ICMP, Raw, Ether

packet_logger = logging.getLogger('packet_monitor')

# TCP Flag 매핑
TCP_FLAGS = {'S': 'SYN', 'A': 'ACK', 'P': 'PSH', 'F': 'FIN', 'R': 'RST', 'U': 'URG', 'E': 'ECE', 'C': 'CWR'}

def _format_tcp_flags(flags_str):
    """scapy의 플래그 문자열을 읽기 쉬운 형태로 변환"""
    if not flags_str:
        return ""
    
    formatted_flags = [TCP_FLAGS[flag_char] for flag_char in str(flags_str) if flag_char in TCP_FLAGS]
    return f"[{' '.join(formatted_flags)}]" if formatted_flags else ""

def _packet_info(packet):
    """패킷을 분석하여 프로토콜과 요약 정보를 와이어샤크처럼 반환"""
    try:
        protocol = "Unknown"
        info = []

        # 1. IP 레이어 분석
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            
            # 2. 전송 계층 (TCP, UDP, ICMP) 분석
            if TCP in packet:
                protocol = "TCP"
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                
                info.append(f"{src_ip}:{src_port} → {dst_ip}:{dst_port}")
                
                # TCP Flags
                flags = _format_tcp_flags(packet[TCP].flags)
                if flags:
                    info.append(flags)
                
                # TCP Sequence and Acknowledgment numbers
                if 'S' in packet[TCP].flags or 'F' in packet[TCP].flags:
                    info.append(f"Seq={packet[TCP].seq}")
                if 'A' in packet[TCP].flags:
                    info.append(f"Ack={packet[TCP].ack}")
                
                # Payload length
                tcp_payload_len = len(packet[TCP].payload)
                if tcp_payload_len > 0:
                    info.append(f"Len={tcp_payload_len}")

                # Application Layer (HTTP, WebSocket)
                if Raw in packet and tcp_payload_len > 0:
                    payload = packet[Raw].load
                    
                    # HTTP 판별
                    if b'\r\n' in payload and (payload.startswith(b'GET') or payload.startswith(b'POST') or payload.startswith(b'HTTP')):
                        protocol = "HTTP"
                        try:
                            http_info = payload.split(b'\r\n', 1)[0].decode('ascii', errors='ignore')
                            info.append(f"({http_info})")
                        except Exception:
                            info.append("(HTTP Decode Error)")
                        return protocol, " ".join(info)

                    # WebSocket 판별
                    if len(payload) >= 6:
                        first_byte = payload[0]
                        opcode = first_byte & 0x0F
                        masked = (payload[1] & 0x80) >> 7
                        
                        if opcode in (0x1, 0x2) and masked:
                            protocol = "WebSocket"
                            ws_info = f"WebSocket {'Text' if opcode==0x1 else 'Binary'}"
                            if (first_byte & 0x80) >> 7:
                                ws_info += " [FIN]"
                            if masked:
                                ws_info += " [MASKED]"
                            info.append(f"({ws_info})")
                            return protocol, " ".join(info)

            elif UDP in packet:
                protocol = "UDP"
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                info.append(f"{src_ip}:{src_port} → {dst_ip}:{dst_port}")
                udp_payload_len = len(packet[UDP].payload)
                if udp_payload_len > 0:
                    info.append(f"Len={udp_payload_len}")

            elif ICMP in packet:
                protocol = "ICMP"
                info.append(f"{src_ip} → {dst_ip}")
                info.append(f"Type:{packet[ICMP].type} Code:{packet[ICMP].code}")
        
        # 3. IP 레이어는 있지만, 전송 계층 정보가 없는 경우
        else:
            if IP in packet:
                protocol = "IP"
                info.append(f"{packet[IP].src} → {packet[IP].dst}")
                info.append(f"ID:{packet[IP].id} TTL:{packet[IP].ttl} Len:{packet[IP].len}")
        
        # 4. 데이터 링크 레이어 (IP 레이어가 없는 경우)
        if not IP in packet:
            if Ether in packet:
                protocol = "Ethernet"
                info.append(f"{packet[Ether].src} → {packet[Ether].dst}")
                info.append(f"Type: {hex(packet[Ether].type)}")
            else:
                protocol = "Unknown"
                info.append("Unknown Frame")
                
        return protocol, " ".join(info)

    except Exception as e:
        packet_logger.error(f"패킷 분석 중 오류 발생: {e}")
        return "Unknown", "Data Parsing Error"