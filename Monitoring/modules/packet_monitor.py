#Monitoring/modules/packet_monitor.py
import queue
import threading
import json
import logging
import time
from scapy.all import IP, Ether, IPv6
import concurrent.futures

from modules.packet_capture import PacketCapture
from modules.packet_analyzer import _packet_info
from modules.packet_manager import PacketManager
from modules.request_ai import AIRequestSender #AI 추가

packet_logger = logging.getLogger('packet_monitor')

class PacketMonitor:
    """패킷 캡처, 분석, 관리를 통합하는 메인 클래스"""
    def __init__(self, log_dir="monitoring_logs", tcpdump_interface="docker0", tcpdump_port=3000, ai_endpoint_url=None):
        self.packet_queue = queue.Queue(maxsize=10000)
        self.analyzed_queue = queue.Queue(maxsize=10000) # 💡 AI 분석 결과를 담을 큐
        self.pcap_queue = queue.Queue(maxsize=10000)
        self.packet_capture = PacketCapture(log_dir, tcpdump_interface, tcpdump_port, self.packet_queue)
        self.packet_manager = PacketManager(log_dir)
        self.ai_sender = AIRequestSender(ai_endpoint_url=ai_endpoint_url, result_queue=self.analyzed_queue) #AI 추가
        self.packet_capture_thread = None
        self.analyzer_pool = None
        self.pcap_writer_thread = None
        self.is_monitoring = False
        self.start_timestamp = None
        self.packet_number = 0
        self._packet_number_lock = threading.Lock()

    def _clear_packet_queue(self):
        """패킷 큐의 모든 항목을 비움"""
        while not self.packet_queue.empty():
            try:
                self.packet_queue.get_nowait()
            except queue.Empty:
                break
        while not self.analyzed_queue.empty():
            try:
                self.analyzed_queue.get_nowait()
            except queue.Empty:
                break
        while not self.pcap_queue.empty():
            try:
                self.pcap_queue.get_nowait()
            except queue.Empty:
                break
        packet_logger.info("패킷 큐 비우기 완료")
        
    def start_monitoring(self):
        if self.is_monitoring:
            packet_logger.info("모니터링이 이미 실행 중입니다.")
            return

        self.stop_monitoring()
        self.ai_sender.start() #AI 추가
        self._clear_packet_queue()
        
        self.start_timestamp = time.time()
        self.packet_number = 0
        self.is_monitoring = True
        
        self.packet_manager._get_pcap_writer()
        if not self.packet_manager.pcap_writer:
            packet_logger.error("pcap 파일 생성에 실패하여 모니터링을 시작할 수 없습니다.")
            self.is_monitoring = False
            return
        
        self.packet_capture_thread = threading.Thread(
            target=self.packet_capture._packet_capture_thread,
            daemon=True
        )
        self.packet_capture_thread.start()
        packet_logger.info("패킷 캡처 스레드 시작")

        # 2. 패킷 분석 스레드 풀 시작
        self.analyzer_pool = concurrent.futures.ThreadPoolExecutor(max_workers=5)
        for _ in range(5): 
            self.analyzer_pool.submit(self._run_analyzer_worker_loop)
        packet_logger.info("패킷 분석 스레드 풀 시작")
        
        self.pcap_writer_thread = threading.Thread(target=self._pcap_writer_thread_loop, daemon=True)
        self.pcap_writer_thread.start()
        packet_logger.info("pcap 파일 기록 스레드 시작")

    def _run_analyzer_worker_loop(self):
        """
        패킷 큐에서 패킷을 지속적으로 읽어 분석하고 결과를 큐에 넣는 워커 스레드
        """
        while self.is_monitoring:
            try:
                packet = self.packet_queue.get(timeout=1)
                self._analyze_packet_worker(packet)
                self.packet_queue.task_done()
            except queue.Empty:
                continue
            except Exception as e:
                packet_logger.error(f"분석 워커 루프에서 오류 발생: {e}")
                
    def _analyze_packet_worker(self, packet):
        """
        하나의 패킷을 분석하고 결과를 큐에 넣는 실제 워커 함수
        """
        try:
            self.ai_sender.process_packet(packet) #AI 추가
            
            protocol, info_summary = _packet_info(packet)
            
            if protocol is None:
                return

            with self._packet_number_lock:
                self.packet_number += 1
                current_packet_number = self.packet_number

            time_relative = f"{(float(packet.time) - self.start_timestamp):.6f}"
            
            src_ip = packet[IP].src if IP in packet else (packet[IPv6].src if IPv6 in packet else (packet[Ether].src if Ether in packet else 'N/A'))
            dst_ip = packet[IP].dst if IP in packet else (packet[IPv6].dst if IPv6 in packet else (packet[Ether].dst if Ether in packet else 'N/A'))
            
            packet_data = {
                "no": str(current_packet_number),
                "time": time_relative,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "length": str(len(packet)),
                "info": info_summary
            }
            
            try:
                self.analyzed_queue.put_nowait(packet_data)
            except queue.Full:
                packet_logger.warning("분석된 패킷 큐가 가득 차서 화면 출력용 패킷을 버립니다.")
                
            try:
                self.pcap_queue.put(packet)
            except queue.Full:
                packet_logger.warning("pcap 기록 큐가 가득 차서 원본 패킷을 버립니다.")
            
        except Exception as e:
            packet_logger.error(f"개별 패킷 분석 중 오류 발생: {e}")
    
    def _pcap_writer_thread_loop(self):
        packet_logger.info("pcap 파일 기록 스레드 시작")
        pcap_writer = self.packet_manager._get_pcap_writer()
        if not pcap_writer:
            packet_logger.error("pcap_writer_thread: PcapWriter가 유효하지 않아 스레드 종료")
            return
            
        while self.is_monitoring:
            try:
                packet_to_write = self.pcap_queue.get(timeout=1)
                pcap_writer.write(packet_to_write)
                self.pcap_queue.task_done()
            except queue.Empty:
                continue
            except Exception as e:
                packet_logger.error(f"pcap 파일 기록 중 오류 발생: {e}")
                self.pcap_queue.task_done()
        
        packet_logger.info("pcap 파일 기록 스레드 종료 완료.")
        
    def packet_reader(self):
        """분석된 패킷을 큐에서 읽어 클라이언트에 스트리밍하는 제너레이터"""
        while self.is_monitoring:
            try:
                analyzed_packet = self.analyzed_queue.get(timeout=1)
                yield f"data: {json.dumps(analyzed_packet)}\n\n"
                self.analyzed_queue.task_done()
            except queue.Empty:
                pass
            
            try:
                # 2. AI 분석 결과 가져오기
                ai_result = self.ai_sender.result_queue.get(timeout=1)
                yield f"data: {json.dumps(ai_result)}\n\n"
                self.ai_sender.result_queue.task_done()
            except queue.Empty:
                pass
            
        # 큐가 모두 비었을 때 keep-alive 신호 전송
        if self.analyzed_queue.empty() and self.ai_sender.result_queue.empty():
            yield "data: {}\n\n"

    def stop_monitoring(self):
        """모니터링 중지 로직에 스레드 종료 추가"""
        if not self.is_monitoring:
            return

        self.is_monitoring = False
        packet_logger.info("모니터링 중지 요청")
        
        self.ai_sender.stop() #AI 추가
        
        self.packet_capture._stop_tcpdump_process()
        self.packet_manager._close_pcap_writer()
        
        if self.analyzer_pool:
            self.analyzer_pool.shutdown(wait=False)
            self.analyzer_pool = None
            
        if self.pcap_writer_thread and self.pcap_writer_thread.is_alive():
            self.pcap_writer_thread.join(timeout=3)
            
        if self.packet_capture_thread and self.packet_capture_thread.is_alive():
            packet_logger.info("패킷 캡처 스레드 종료 대기...")
            self.packet_capture_thread.join(timeout=3)
        
        packet_logger.info("모니터링 중지 완료")