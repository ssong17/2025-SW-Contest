#Monitoring/packet_monitor.py

import subprocess #외부 프로그램(tcpdump) 실행 모듈
import json # Python 딕셔너리/리스트를 JSON 문자열로 변환하기 위한 모듈
import threading, queue
import os, time, logging # 애플리케이션 로그 기록
from datetime import datetime
from scapy.all import Ether, IP, TCP, UDP, ICMP, Raw, Packet, PcapReader, PcapWriter # Scapy 라이브러리: 패킷 캡처, 파싱, 쓰기
import glob 

packet_logger = logging.getLogger('packet_monitor') #logger 설정
packet_logger.setLevel(logging.INFO) #로깅 레벨 설정

#TCP Flag 매핑 
TCP_FLAGS = {'S': 'SYN', 'A': 'ACK', 'P': 'PSH', 'F': 'FIN', 
             'R': 'RST', 'U': 'URG', 'E': 'ECE', 'C': 'CWR'}

#TCP Flag 형태로 변환
def _format_tcp_flags(flags_str):
    if not flags_str: #flag가 없는 경우
        return ""

    formatted_flags = []
    for flag_char in str(flags_str): #scapy flag 객체를 str로 변환
        if flag_char in TCP_FLAGS:
            formatted_flags.append(TCP_FLAGS[flag_char])
    return f"[{' '.join(formatted_flags)}]" if formatted_flags else ""

#PacketMonitor Class
class PacketMonitor:
    def __init__(self, log_dir="monitoring_logs", tcpdump_interface="docker0", tcpdump_port=3000):
        self.tcpdump_process = None
        self.pcap_writer = None
        self.current_log_filename = None
        self.packet_queue = queue.Queue(maxsize=10000)
        self.log_dir = log_dir
        self.tcpdump_interface = tcpdump_interface
        self.tcpdump_port = tcpdump_port
        self.packet_capture_thread = None
        self.start_timestamp = None

        os.makedirs(self.log_dir, exist_ok=True) #디렉토리 없을 경우 생성

    #이전 tcpdump 종료
    def _stop_tcpdump_process(self):
        if self.tcpdump_process and self.tcpdump_process.poll() is None:
            packet_logger.info(f"이전 tcpdump 프로세스 존재(pid: {self.tcpdump_process.pid}) 종료")
            try:
                self.tcpdump_process.terminate() #프로세스에 종료 신호
                self.tcpdump_process.wait(timeout=3) #3초 동안 프로세스 종료 기다림
            except subprocess.TimeoutExpired:
                self.tcpdump_process.kill() #프로세스 강제 종료
                packet_logger.warning("이전 tcpdump가 시간 내에 종료되지 않아 강제 종료 됨")
            except Exception as e:
                packet_logger.error(f"이전 tcpdump 프로세스 처리 중 오류 발생: {e}")
            finally:
                self.tcpdump_process = None #프로세스 객체 초기화
        else:
            packet_logger.info("존재하는 tcpdump 없음")

    #이전 pcapwriter 종료
    def _close_pcap_writer(self):  
        if self.pcap_writer:
            try:
                self.pcap_writer.close()
                packet_logger.info("이전 PcapWriter 종료")
            except Exception as e:
                packet_logger.error(f"이전 PcapWirte 처리 중 발생: {e}")
            finally: # PcapWriter 객체, 로그 파일 이름 초기화
                self.pcap_writer = None
                self.current_log_filename = None
        else:
            packet_logger.info("닫을 PcapWriter 없음")

    def _clear_packet_queue(self):
        while not self.packet_queue.empty():
            try:
                self.packet_queue.get_nowait()
            except queue.Empty:
                break
        packet_logger.info("패킷 큐 비움")
    
    def _packet_info(self, packet):
        packet_logger.debug(f"{packet.show()}") #패킷 정보
        protocol = "Unknown" #기본 프로토콜 설정
        info = [] #상세 정보

        #Application Layer (TCP, Raw 데이터 존재)
        if TCP in packet and Raw in packet and len(packet[Raw].load) > 0:
            payload = packet[Raw].load #payload 정보 추출
                
            #HTTP 판별 및 Payload 값 추출
            if b'\r\n' in payload and len(payload) >= 10:
                protocol = "HTTP"
                packet_logger.info(f"HTTP Payload: {payload}")
                
                try:
                    #payload에서 \r\n 기준으로 분리 후 0번째 값 ascii 형식으로 디코딩
                    http_info = payload.split(b'\r\n')[0].decode('ascii', errors='ignore')
                    info.append(http_info)
                except Exception as e:
                    packet_logger.error(f"HTTP payload decoding error: {e}")
                    info.append("Decoding Error")
                
                return protocol, " ".join(info)
        
            #WebSocket 판별 및 Paylaod 값 추출
            if len(payload) >= 6:
                first_byte = payload[0] #FIN 정보
                second_byte = payload[1] #MASKED 정보
                
                fin = (first_byte & 0x80) >> 7 #가장 왼쪽 비트가 1이면 FIN
                opcode = first_byte & 0x0F #opcode 추출 (우측 4byte 사용)
                masked = (second_byte & 0x80) >> 7 #MASK 비트 추출

                if opcode in (0x1, 0x2) and masked: #유효한 데이터프레임인지 확인
                    protocol = "WebSocket"
                    info.append(f"WebSocket{'Text' if opcode==0x1 else 'Binary'}")
                    if fin:
                        info.append("[FIN]")
                    if masked:
                        info.append("[MASKED]")
                    
                return protocol, " ".join(info)
        
        #Transport Layer (TCP, UDP)
        if TCP in packet:
            protocol = "TCP"
            flow_key = (packet[TCP].src, packet[TCP].dst, packet[TCP].sport, packet[TCP].dport)
            
            #Retransmission 감지
            
            #Previous Segment Not Capture 감지
            
            #Keep Alive 감지
             
            
            info.append(f"{packet[TCP].sport} → {packet[TCP].dport}") #포트정보 추가
            
            flags = _format_tcp_flags(packet[TCP].flags)
            if flags:
                info.append(flags) #Info에 Flag 정보 추가

            if hasattr(packet[TCP], 'seq'): #seq 정보 추가
                info.append(f"Seq={packet[TCP].seq}")

            #ACK Flag가 존재하는 경우 ACK 정보 추가
            if 'A' in packet[TCP].flags and hasattr(packet[TCP], 'ack'):
                info.append(f"Ack={packet[TCP].seq}")

            if hasattr(packet[TCP], 'window'): #Window Size 정보 추가
                info.append(f"Win={packet[TCP].window}")

            tcp_payload_len = len(packet[TCP].payload) #len 정보 추가
            info.append(f"Len={tcp_payload_len}")

            if hasattr(packet[TCP], 'option'): #MSS 정보 추가
                for opt_name, opt_val in packet[TCP].option:
                    if opt_name == 'MSS':
                            info.append(f"MSS={opt_val}")
                            break
                    
            #Continuation 정보 추가 (TCP 페이로드 존재 및, SYN/FIN 플래그 없는 경우)
            if tcp_payload_len > 0 and 'S' not in packet[TCP].flags and 'F' not in packet[TCP].flags:
                info.append("Continuation")

            return protocol, " ".join(info)

        elif UDP in packet: #UDP
            protocol = "UDP"
            info.append(f"SrcPort:{packet[UDP].sport} DstPort:{packet[UDP].dport}")

            return protocol, " ".join(info)

        #Network Layer (IP, ICMP)
        if IP in packet:
            info.append(f"ID:{packet[IP].id} TTL{packet[IP].ttl} Len:{packet[IP].len}")
            
            return protocol, " ".join(info)
    
        #Data Link Layer (Ethenet)
        if Ether in packet:
            protocol = "Ethernet"
            return protocol, " ".join(info)


    def _packet_capture(self):
        #port 3000만 가져올건데 이렇게 해야하나...?
        tcpdump_command = ['wsl', 'tcpdump', '-n', '-U', '-w', '-', '-s', '0', '-i', self.tcpdump_interface]

        if self.tcpdump_port:
            tcpdump_command.extend(['port', str(self.tcpdump_port)])

        try: #subprocess.Popen으로 tcpdump 프로세스 실행 stdout/stderr를 pipe로 연결
            self.tcpdump_process = subprocess.Popen(
                tcpdump_command, #tcpdump 명령어
                stdout = subprocess.PIPE, #tcpdump의 stdout을 pipe로 연결
                stderr = subprocess.PIPE, #tcpdump의 stderr를 pipe로 연결 (디버깅)
                bufsize = 0 #버퍼링 없이 출력/입력 처리 (tcpdump -U 옵션이랑 설정 일치)
            )
            packet_logger.info(f"Popen 호출 완료 / tcpdump process pid: {self.tcpdump_process.pid}")
            
            def log_stderr(pipe): #background thread에서 로깅 (디버깅)
                try:
                    for line in iter(pipe.readline, b''): #한 줄씩 읽어 오면서 빈 바이트 문자열(b'')가 나올 때까지 반복
                        #읽어온 바이트를 UTF-8로 디코딩하여 로그에 출력 (에러 발생 시 무시)
                        packet_logger.error(f"tcpdump stderr: {line.decode(errors='ignore').strip()}")
                except Exception as e:
                    packet_logger.error(f"stderr 로깅 중 오류 발생: {e}")
            #stderr 로깅을 위한 thread 시작 (demon thread 설정 : 메인 앱 종료 시 같이 종료)
            threading.Thread(target=log_stderr, args=(self.tcpdump_process.stderr,), daemon=True).start()

            packet_reader = PcapReader(self.tcpdump_process.stdout) #PcapReader로 tcpdump의 stdout에서 패킷 데이터 읽어오기
            
            timestamp_str = datetime.now().strftime("%Y%m%d-%H%M%S") #현재 날짜+시간으로 파일 이름 생성
            self.current_log_filename = os.path.join(self.log_dir, f"Juice_Shop_packets_{timestamp_str}.pcap") #전체 파일 경로 생성
            
            try: #자동 로깅 예외처리
                self.pcap_writer = PcapWriter(self.current_log_filename) #PcapWriter로 캡쳐한 패킷 pcap 파일로 저장
                packet_logger.info(f"패킷을 '{self.current_log_filename}'에 자동 로깅 시작")
            except Exception as e:
                packet_logger.error(f"PcapWriter를 여는 중 오류 발생: {e}. 자동 로깅 비활성화")
                pcap_writer = None #오류 발생 시 writer 비활성화
                
            #packet producer (패킷 생성)
            for packet in packet_reader:
                if self.tcpdump_process.poll() is not None: #tcpdump가 종료 될 경우
                    packet_logger.info("tcpdump 프로세스 종료 감지. packet_capture thread 종료")
                    break
                try:
                    if self.pcap_writer: #모든 패킷을 pcap 파일로 저장
                        self.pcap_writer.write(packet)
                        
                    self.packet_queue.put(packet) #큐에 패킷 넣기
                    
                except queue.Full: #큐가 가득 찬 경우
                    packet_logger.warning("queue가 가득 차서 일부 패킷이 버려집니다")
                except Exception as e: #그 외 예외
                    packet_logger.error(f"packet capture 중 오류 {e}")
                    break #오류 발생시 종료
        
        except subprocess.CalledProcessError as e: #subprocess 호출 실패
            error_output = e.stderr.decode()
            packet_logger.error(f"packet_capture 스레드 tcpdump 명령어 실행 실패 : {error_output}")
        except Exception as e:
            packet_logger.error(f"packet_capture 스레드에서 오류 발생 : {e}")
        finally: #자원 정리
            if self.pcap_writer: 
                self.pcap_writer.close()
            if self.tcpdump_process and self.tcpdump_process.poll() is None:
                self.tcpdump_process.terminate()
                self.tcpdump_process.wait(timeout=1)
            packet_logger.info("packet_capture thread 종료 완료.")
    
    def start_monitoring(self):
        self._stop_tcpdump_process()
        self._close_pcap_writer()
        self._clear_packet_queue()
        self.start_timestamp = None
        #packet_capture thread 시작
        self.packet_capture_thread = threading.Thread(target=self._packet_capture, daemon=True)
        self.packet_capture_thread.start()
        packet_logger.info("packet capture thread 시작")
    
    def stop_monitoring(self):
        self._stop_tcpdump_process()
        self._close_pcap_writer()
        packet_logger.info("PacketMonitor Stop 호출 완료")

    def packet_reader(self):
        packet_number = 0 #패킷 번호
        
        while True: #Queue에서 지속적으로 packet 가져옴
            try:
                packet = self.packet_queue.get(timeout=5) #packet 가져오기
                
                if self.tcpdump_process and self.tcpdump_process.poll() is not None and self.packet_queue.empty():
                    packet_logger.info("tcpdump 프로세스 종료 및 queue 비어있음. stream_packet 종료")
                    break #무한 루프 종료
                
                packet_number += 1 #패킷 번호 증가
                packet_logger.info(f"{packet_number} : {packet.summary()}") #패킷 정보 로깅
                
                if self.start_timestamp is None: #시작 시간 초기화
                    self.start_timestamp = float(packet.time)
                
                time = f"{(float(packet.time) - self.start_timestamp):.6f}" #Time 값
                protocol, info_summary = self._packet_info(packet) #패킷 정보 요약
                
                packet_data = {
                    "no": str(packet_number),
                    "time": time,
                    "src_ip": packet[IP].src,
                    "dst_ip": packet[IP].dst,
                    "protocol": protocol,
                    "length": str(len(packet)),
                    "info": info_summary
                }
                
                yield f"data: {json.dumps(packet_data)}\n\n"
                self.packet_queue.task_done() # 큐에서 데이터를 성공적으로 가져왔음을 알림
            
            except queue.Empty: #큐에서 패킷을 가져오지 못한 경우 (일정시간 동안 패킷 X)
                #packet_logger.warning("큐에 패킷이 없어 5초 대기 후 timeout 발생")
                #tcpdump 종료 + 패킷 없는 경우 streaming 종료
                if self.tcpdump_process and self.tcpdump_process.poll() is not None and self.packet_queue.empty():
                    packet_logger.info("tcpdump 프로세스 종료 및 빈 큐. 스트리밍 종료.")
                    break #루프 종료

            except Exception as e:
                packet_logger.error(f"Packet Reader 중 오류 발생: {e}")
                yield f"data: {json.dumps({'error': f'Packet Reader Error: {e}'})}\n\n" #Client에 오류 메시지 전송
                break #오류 발생 시 스트리밍 종료

        packet_logger.info("Packet Streaming 종료") #해당 부분 실행시 Client Streaming도 종료
    
    def download_pcap(self):
        # 현재 활성화된 로그 파일이 있고, 해당 파일이 존재하는 경우
        if self.current_log_filename and os.path.exists(self.current_log_filename):
            return self.current_log_filename
        # 현재 활성화된 로그 파일이 없거나 파일이 존재하지 않는 경우 (중지 후 다운로드 할 가능성 고려)
        else: # monitoring_logs 디렉토리의 로그 중 가장 최신 파일을 찾아서 제공
            pcap_files = glob.glob(os.path.join(self.log_dir, "*.pcap")) # 지정된 패턴에 맞는 파일 목록 가져오기
            if not pcap_files: # 로깅된 파일이 하나도 존재하지 않는 경우
                return None # 파일 없음

            latest_pcap_file = max(pcap_files, key=os.path.getctime) # 가장 최근에 생성된 파일 탐색
            return latest_pcap_file