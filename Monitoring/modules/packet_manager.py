#Monitoring/modules/packet_manager.py
import os, glob
import logging
from datetime import datetime
from scapy.all import PcapWriter

packet_logger = logging.getLogger('packet_monitor')

class PacketManager:
    """패킷을 파일로 저장하고 관리하는 클래스"""
    def __init__(self, log_dir):
        self.pcap_writer = None 
        self.current_log_filename = None
        self.log_dir = log_dir
        os.makedirs(self.log_dir, exist_ok=True)
    
    def _close_pcap_writer(self):
        """PcapWriter를 안전하게 종료하고 객체 초기화"""
        if self.pcap_writer:
            try:
                self.pcap_writer.close()
                packet_logger.info(f"PcapWriter 종료: '{self.current_log_filename}'")
            except Exception as e:
                packet_logger.error(f"PcapWriter 종료 중 오류 발생: {e}")
            finally:
                self.pcap_writer = None
                self.current_log_filename = None
        else:
            packet_logger.info("닫을 PcapWriter 없음")

    def _get_pcap_writer(self):
        """PcapWriter가 없으면 새로 생성하여 반환"""
        if not self.pcap_writer:
            timestamp_str = datetime.now().strftime("%Y%m%d-%H%M%S")
            self.current_log_filename = os.path.join(self.log_dir, f"Juice_Shop_packets_{timestamp_str}.pcap")
            try:
                self.pcap_writer = PcapWriter(self.current_log_filename, append=False, sync=True, snaplen=0)
                packet_logger.info(f"패킷 로깅 시작: '{self.current_log_filename}'")
            except Exception as e:
                packet_logger.error(f"PcapWriter 생성 중 오류 발생: {e}. 로깅 비활성화.")
                self.pcap_writer = None
        return self.pcap_writer

    def download_pcap(self):
        """가장 최근에 생성된 .pcap 파일 경로를 반환"""
        if self.current_log_filename and os.path.exists(self.current_log_filename):
            return self.current_log_filename
        
        pcap_files = glob.glob(os.path.join(self.log_dir, "*.pcap"))
        if not pcap_files:
            packet_logger.warning(f"'{self.log_dir}'에서 다운로드할 .pcap 파일을 찾을 수 없습니다.")
            return None
        
        latest_pcap_file = max(pcap_files, key=os.path.getctime)
        packet_logger.info(f"가장 최신 pcap 파일: '{latest_pcap_file}'")
        return latest_pcap_file