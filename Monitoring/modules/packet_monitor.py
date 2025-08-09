#Monitoring/modules/packet_monitor.py

import queue
import threading
import json
import logging
import time
from scapy.all import IP, Ether

from .packet_capture import PacketCapture
from .packet_analyzer import _packet_info
from .packet_manager import PacketManager

packet_logger = logging.getLogger('packet_monitor')

class PacketMonitor:
    """패킷 캡처, 분석, 관리를 통합하는 메인 클래스"""
    def __init__(self, log_dir="monitoring_logs", tcpdump_interface="docker0", tcpdump_port=3000):
        # 패킷을 임시 저장할 큐 (최대 10000개)
        self.packet_queue = queue.Queue()
        
        # 각 모듈 인스턴스 생성
        self.packet_capture = PacketCapture(log_dir, tcpdump_interface, tcpdump_port, self.packet_queue)
        self.packet_manager = PacketManager(log_dir)
        
        self.packet_capture_thread = None
        self.start_timestamp = None

    def _clear_packet_queue(self):
        """패킷 큐의 모든 항목을 비움"""
        while not self.packet_queue.empty():
            try:
                self.packet_queue.get_nowait()
            except queue.Empty:
                break
        packet_logger.info("패킷 큐 비우기 완료")

    def start_monitoring(self):
        """모니터링 시작: 이전 프로세스 정리 및 새 스레드 시작"""
        self.stop_monitoring()  # 💡 안전한 시작을 위해 기존 프로세스 및 파일 핸들러 먼저 정리
        self._clear_packet_queue()
        
        self.start_timestamp = None
        
        # 패킷 캡처 스레드 시작
        self.packet_capture_thread = threading.Thread(target=self.packet_capture._packet_capture_thread, daemon=True)
        self.packet_capture_thread.start()
        packet_logger.info("패킷 캡처 스레드 시작")
    
    def stop_monitoring(self):
        """모니터링 중지: tcpdump 프로세스 및 PcapWriter 종료"""
        self.packet_capture._stop_tcpdump_process()
        self.packet_manager._close_pcap_writer()
        packet_logger.info("모니터링 중지 완료")

    def packet_reader(self):
        """
        큐에서 패킷을 읽어 분석하고, SSE 형식으로 클라이언트에 스트리밍
        패킷이 없어도 연결을 유지하고, 패킷 캡처 시 즉시 출력되도록 수정
        """
        packet_number = 0
        self.start_timestamp = time.time()
        
        while True:
            # 💡 변경된 부분: 패킷 큐에서 5초 동안 기다리도록 타임아웃 설정
            try:
                packet = self.packet_queue.get(timeout=5)
            except queue.Empty:
                # 5초 동안 패킷이 없으면 keep-alive 메시지를 보내 연결을 유지
                packet_logger.info("Keep-alive: No packets in the queue.")
                yield "data: {}\n\n"
                continue # 다음 루프로 이동

            try:
                packet_number += 1
                
                time_relative = f"{(float(packet.time) - self.start_timestamp):.6f}"
                protocol, info_summary = _packet_info(packet)
                
                packet_data = {
                    "no": str(packet_number),
                    "time": time_relative,
                    "src_ip": packet[IP].src if IP in packet else 'N/A',
                    "dst_ip": packet[IP].dst if IP in packet else 'N/A',
                    "protocol": protocol,
                    "length": str(len(packet)),
                    "info": info_summary
                }
                
                pcap_writer = self.packet_manager._get_pcap_writer()
                if pcap_writer:
                    pcap_writer.write(packet)
                    
                yield f"data: {json.dumps(packet_data)}\n\n"
                
                self.packet_queue.task_done()
                
            except Exception as e:
                packet_logger.error(f"패킷 리더 중 오류 발생: {e}")
                # 오류 발생 시 스트리밍 종료
                yield f"data: {json.dumps({'error': f'Packet Reader Error: {e}'})}\n\n"
                break
                
        packet_logger.info("패킷 스트리밍 종료")