# Monitoring/modules/packet_analyzer.py

import logging
from scapy.all import IP, TCP, UDP, ICMP, Raw, Ether, IPv6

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
        if not (IP in packet or IPv6 in packet):
            return None, None
             
        protocol = "Unknown"
        info = []
        
        src_ip = 'N/A'
        dst_ip = 'N/A'
        
        # 1. IP 레이어가 존재하는 경우 (Ether 레이어 포함 여부와 관계없이)
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
        elif IPv6 in packet:
            src_ip = packet[IPv6].src
            dst_ip = packet[IPv6].dst
        elif Ether in packet:
            src_ip = packet[Ether].src
            dst_ip = packet[Ether].dst
        
        if TCP in packet:
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            info.append(f"{src_ip}:{src_port} → {dst_ip}:{dst_port}")
                
            # TCP 포트를 기반으로 HTTP/HTTPS 프로토콜을 우선 판별
            if (dst_port in [80, 8080]) or (src_port in [80, 8080]):
                protocol = "HTTP"
            elif (dst_port in [443]) or (src_port in [443]):
                protocol = "HTTPS"

            flags = _format_tcp_flags(packet[TCP].flags)
            if flags:
                info.append(flags)
                
            if 'S' in packet[TCP].flags or 'F' in packet[TCP].flags:
                info.append(f"Seq={packet[TCP].seq}")
            if 'A' in packet[TCP].flags:
                info.append(f"Ack={packet[TCP].ack}")
                
            tcp_payload_len = len(packet[TCP].payload)
            if tcp_payload_len > 0:
                info.append(f"Len={tcp_payload_len}")

                if Raw in packet:
                    payload = packet[Raw].load
                    if payload.startswith((b'GET', b'POST', b'HEAD', b'PUT', b'DELETE', b'HTTP/')):
                        protocol = "HTTP"
                        try:
                            http_info = payload.split(b'\r\n', 1)[0].decode('ascii', errors='ignore')
                            info.append(f"({http_info})")
                        except Exception:
                            info.append("(HTTP Decode Error)")
                        return protocol, " ".join(info)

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

        elif ICMP in packet:
            protocol = "ICMP"
            info.append(f"{src_ip} → {dst_ip}")
            info.append(f"Type:{packet[ICMP].type} Code:{packet[ICMP].code}")
            
        # 3. IP 레이어가 없고, Ethernet 레이어만 존재하는 경우
        elif IP in packet:
            protocol = "IP" if IP in packet else "IPv6"
            info.append(f"{src_ip} -> {dst_ip}")
        
        # 3. IP 레이어가 없고, Ethernet 레이어만 존재하는 경우
        elif Ether in packet:
            protocol = "Ethernet"
            info.append(f"MAC {packet[Ether].src} -> {packet[Ether].dst}")
            info.append(f"Type: {hex(packet[Ether].type)}")
        
        else:
            protocol = "Unknown"
            info.append("Unknown Frame")
        
        return protocol, " ".join(info)

    except Exception as e:
        packet_logger.error(f"패킷 분석 중 오류 발생: {e}")
        return "Unknown", "Data Parsing Error"