#Monitoring/aap.py -> flask run --port 5000

import subprocess #외부 프로그램(tcpdump) 실행 모듈
import json # Python 딕셔너리/리스트를 JSON 문자열로 변환하기 위한 모듈
import glob # 파일 경로 패턴 매칭 (예: *.pcap 파일 찾기)
import threading, queue
import os, time, logging # 애플리케이션 로그 기록
from flask import Flask, render_template, Response, stream_with_context, send_file, request, jsonify # Flask 웹 프레임워크 관련 모듈
from scapy.all import Ether, IP, TCP, UDP, Raw, Packet, PcapReader, PcapWriter # Scapy 라이브러리: 패킷 캡처, 파싱, 쓰기

app = Flask(__name__) # Flask 애플리케이션 객체 생성
app.logger.setLevel(logging.INFO) #로깅 레벨 설정

packet_logger = logging.getLogger('packet_monitor')
packet_logger.setLevel(logging.INFO)

tcpdump_process = None #tcpdump process 객체 저장 변수
pcap_writer = None #캡쳐한 패킷을 pcap 파일에 작성하는 Pcap_writer 객체
current_log_filename = None #패킷이 저장되고 있는 pcap 파일 이름
packet_queue = queue.Queue(maxsize=10000) #패킷 처리 큐

IP_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"} # IP 프로토콜 번호 
HTTP_SIGNATURES = [ b"HTTP/", b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS "] #HTTP 키워드

#tcpdump process 종료 함수
def _stop_tcpdump_process():
    if tcpdump_process and tcpdump_process.poll() is None:
        app.logger.info(f"이전 tcpdump 프로세스 존재(pid: {tcpdump_process.pid}) 종료")
        try:
            tcpdump_process.terminate() #프로세스에 종료 신호
            tcpdump_process.wait(timeout=3) #3초 동안 프로세스 종료 기다림
        except subprocess.TimeoutExpired:
            tcpdump_process.kill() #프로세스 강제 종료
            app.logger.warning("이전 tcpdump가 시간 내에 종료되지 않아 강제 종료 됨")
        except Exception as e:
            app.logger.error(f"이전 tcpdump 프로세스 처리 중 오류 발생: {e}")
        finally:
            tcpdump_process = None #프로세스 객체 초기화
    else:
        app.logger.info("존재하는 tcpdump 없음")

def _close_pcap_writer():  
    global pcap_writer, current_log_filename
     
    try:
        pcap_writer.close()
        app.logger.info("이전 PcapWriter 종료")
    except Exception as e:
        app.logger.error(f"이전 PcapWirte 처리 중 발생: {e}")
    finally: # PcapWriter 객체, 로그 파일 이름 초기화
        pcap_writer = None
        current_log_filename = None
    
@app.route('/') #monitoring.html 템플릿 렌더링
def index():
    return render_template('monitoring.html')

@app.route('/stream_packets') #Client에게 패킷 데이터 SSE(Server-Sent Events) 형식으로 스트리밍
def stream_packets(): #Client가 /stream_packets 연결 요청을 받으면 패킷 처리 후 실시간 데이터 전송
    app.logger.info("stream_packets 함수 호출")

    global tcpdump_process, pcap_writer, current_log_filename

    #이전 tcpdump, pcapwriter 종료
    _stop_tcpdump_process()
    _close_pcap_writer()

    #Queue 비우기
    if not packet_queue.empty():
        packet_queue.clear()
    
    #producer (tcpdump packet 생성)
    def packet_capture():
        global tcpdump_process, pcap_writer, current_log_filename, packet_queue
    
        #tcpdump 명령어 설정 (WSL 환경에서 tcpdump 실행)
        tcpdump_command = ['wsl', 'tcpdump', '-n', '-U', '-w', '-', '-s', '0', '-i', 'docker0', 'port', '3000']

        try: #subprocess.Popen으로 tcpdump 프로세스 실행 stdout/stderr를 pipe로 연결
            tcpdump_process = subprocess.Popen(
                tcpdump_command, #tcpdump 명령어
                stdout = subprocess.PIPE, #tcpdump의 stdout을 pipe로 연결
                stderr = subprocess.PIPE, #tcpdump의 stderr를 pipe로 연결 (디버깅)
                bufsize=0 #버퍼링 없이 출력/입력 처리 (tcpdump -U 옵션이랑 설정 일치)
            )
            app.logger.info(f"Popen 호출 완료 / tcpdump process pid: {tcpdump_process.pid}")
            
            
            def log_stderr(pipe): #background thread에서 로깅 (디버깅)
                try:
                    for line in iter(pipe.readline, b''): #한 줄씩 읽어 오면서 빈 바이트 문자열(b'')가 나올 때까지 반복
                        #읽어온 바이트를 UTF-8로 디코딩하여 로그에 출력 (에러 발생 시 무시)
                        app.logger.error(f"tcpdump stderr: {line.decode(errors='ignore').strip()}")
                except Exception as e:
                    app.logger.error(f"stderr 로깅 중 오류 발생: {e}")
            #stderr 로깅을 위한 thread 시작 (demon thread 설정 : 메인 앱 종료 시 같이 종료)
            threading.Thread(target=log_stderr, args=(tcpdump_process.stderr,), daemon=True).start()

            packet_reader = PcapReader(tcpdump_process.stdout) #PcapReader로 tcpdump의 stdout에서 패킷 데이터 읽어오기
            
            #캡쳐한 패킷 저장할 파일 이름 및 파일 디렉토리 생성
            log_dir = "monitoring_logs"
            os.makedirs(log_dir, exist_ok=True) #디렉토리 없으면 생성
            timestamp_str = time.strftime("%Y%m%d-%H%M%S") #현재 날짜+시간으로 파일 이름 생성
            current_log_filename = os.path.join(log_dir, f"Juice_Shop_packets_{timestamp_str}.pcap") #전체 파일 경로 생성
            
            try: #자동 로깅 예외처리
                pcap_writer = PcapWriter(current_log_filename) #PcapWriter로 캡쳐한 패킷 pcap 파일로 저장
                app.logger.info(f"패킷을 '{current_log_filename}'에 자동 로깅 시작")
            except Exception as e:
                app.logger.error(f"PcapWriter를 여는 중 오류 발생: {e}. 자동 로깅 비활성화")
                pcap_writer = None #오류 발생 시 writer 비활성화
                
            #packet producer (패킷 생성)
            for packet in packet_reader:
                if tcpdump_process.poll() is not None: #tcpdump가 종료 될 경우
                    app.logger.info("tcpdump 프로세스 종료 감지. packet_capture thread 종료")
                    break
                try:
                    if pcap_writer: #모든 패킷을 pcap 파일로 저장
                        pcap_writer.write(packet)
                    
                    if not IP in packet: #IP Layer 없는 패킷 건너뜀
                        continue
                        
                    packet_queue.put(packet) #큐에 패킷 넣기
                    
                except queue.Full: #큐가 가득 찬 경우
                    app.logger.warning("queue가 가득 차서 일부 페킷이 버려집니다")
                except Exception as e: #그 외 예외
                    app.logger.error(f"packet capture 중 오류 {e}")
                    break #오류 발생시 종료
        
        except subprocess.CalledProcessError as e: #subprocess 호출 실패
            error_output = e.stderr.decode()
            app.logger.error(f"packet_capture 스레드 tcpdump 명령어 실행 실패 : {error_output}")
        except Exception as e:
            app.logger.error(f"packet_capture 스레드에서 오류 발생 : {e}")
        finally: #자원 정리
            if pcap_writer: 
                pcap_writer.close()
            if tcpdump_process and tcpdump_process() is None:
                tcpdump_process.terminate()
                tcpdump_process.wait(timeout=1)
        
    #packet_capture thread 시작
    packet_capture_thread = threading.Thread(target=packet_capture, daemon=True)
    packet_capture_thread.start()
    app.logger.info("packet capture thread 시작")
            
    #consumer (tcpdump pacekt streaming)
    def packet_reader():
        global tcpdump_process
        
        packet_number = 0 #패킷 번호
        
        while True: #Queue에서 지속적으로 packet 가져옴
            try:
                packet = packet_queue.get(timeout=5) #packet 가져오기
                
                if tcpdump_process and tcpdump_process.poll() is not None and packet_queue.empty():
                    app.logger.info("tcpdump 프로세스 종료 및 queue 비어있음. stream_packet 종료")
                    break #무한 루프 종료
                
                packet_number += 1 #패킷 번호 증가
                packet_logger.info(f"{packet_number} : {packet.summary()}") #패킷 정보 로깅
                
                packet_info = {
                    "number" : packet_number, #패킷 번호
                    "src_ip" : packet[IP].src if IP in packet else "N/A", #src ip address
                    "dst_ip" : packet[IP].dst if IP in packet else "N/A", #dst ip address
                    #protocol : 이름(번호) 형식
                    "protocol" : f"{IP_PROTOCOLS.get(packet[IP].proto, 'Unknown')}({packet[IP].proto})" if IP in packet else "N/A",
                    "length" : len(packet), #전체 패킷 길이
                    "timestamp" : float(packet.time), #패킷 캡쳐한 시간
                    "payload_preview" : "N/A" #프리뷰
                }
                
                #TCP/UDP 정보 추가 (Transport Layer)
                if TCP in packet: #TCP 패킷인 경우
                    packet_info["src_port"] = packet[TCP].sport #소스 포트
                    packet_info["dst_port"] = packet[TCP].dport #목적지 포트
                    packet_info["flags"] = str(packet[TCP].flags) # TCP 플래그 (SYN, ACK 등)
                elif UDP in packet: # UDP 패킷인 경우
                    packet_info["src_port"] = packet[UDP].sport #소스 포트
                    packet_info["dst_port"] = packet[UDP].dport #목적지 포트
                else: # TCP/UDP가 아닌 다른 IP 프로토콜인 경우
                    packet_info["src_port"] = "N/A"
                    packet_info["dst_port"] = "N/A"
                    #IP 계층은 있지만, 알려진 TCP/UDP가 아닌 다른 프로토콜인 경우
                    if IP in packet and packet[IP].proto not in IP_PROTOCOLS:
                        packet_info["error_detection"] = "알 수 없는 전송 계층 프로토콜"
                
                #Raw : Scapy에서 상위 proto가 파싱하지 못한 데이터 (비어있지 않은 경우)
                if Raw in packet and len(packet[Raw].load) > 0:
                    try:
                        payload = packet[Raw].load
                        #HTTP인지 확인 (Application Layer에서 HTTP 관련 메시지)
                        if b"HTTP/" in payload or b"GET " in payload or b"POST " in payload or \
                            b"PUT " in payload or b"DELETE " in payload or \
                            b"HEAD " in payload or b"OPTIONS " in payload:
                            packet_info["payload_preview"] = "웹 요청/응답 (HTTP)"
                        else: #HTTP Traffic이 아닌 경우
                            decoded_payload = payload.decode('utf-8', errors='ignore') #utf-8로 디코딩, 오류 발생 시 무시
                            
                            if decoded_payload.strip(): #유의미한 텍스트가 있는 경우 50자까지만 표현
                                if len(decoded_payload) > 50:
                                    packet_info["payload_preview"] = f"텍스트 데이터: {decoded_payload[:50]}..." 
                                else:
                                    packet_info["payload_preview"] = f"텍스트 데이터: {decoded_payload}"
                            else: #내용이 없는 경우
                                packet_info["payload_preview"] = "비표준 텍스트"
                                
                    except Exception: #디코딩 중 오류 발생
                        packet_info["payload_preview"] = "디코딩 오류"
                    
                    yield f"data: {json.dumps(packet_info)}\n\n" #JSON문자열 변환 후 SSE 형식으로 전송
                
                packet_queue.task_done() #큐에서 데이터를 가져왔음을 알림
                
            except queue.Empty: #큐에서 패킷을 가져오지 못한 경우 (일정시간 동안 패킷 X)
                app.logger.warning("큐에 패킷이 없어 5초 대기 후 timeout 발생")
                #tcpdump 종료 + 패킷 없는 경우 streaming 종료
                if tcpdump_process and tcpdump_process.poll() is not None and packet_queue.empty():
                    app.logger.info("tcpdump 프로세스 종료 및 빈 큐. 스트리밍 종료.")
                    break #루프 종료
                continue #?

            except Exception as e:
                app.logger.error(f"Packet Reader 중 오류 발생: {e}")
                yield f"data: {json.dumps({'error': f'Packet Reader Error: {e}'})}\n\n" #Client에 오류 메시지 전송
                break #오류 발생 시 스트리밍 종료

        app.logger.info("Packet Streaming 종료") #해당 부분 실행시 Client Streaming도 종료

    #Flask에서 Client로 보낼 HTTP응답 (packet_reader에서 읽는 pacekt)
    response = Response(stream_with_context(packet_reader()), mimetype="text/event-stream")
    response.headers['X-Accel-Buffering'] = 'no'
    return response #Flask에게 Response 객체 반환 (스트림 데이터, mimtype 헤더)

#모니터링 중지 (POST : Client -> Server 정보 요청)
@app.route('/stop_monitoring', methods=['POST'])
def stop_monitoring(): #Client가 stop_monitoring에 POST 요청시 실행
    global tcpdump_process, pcap_writer, current_log_filename
    app.logger.info("stop monitoring 호출")

    #이전 tcpdump, pcapwriter 종료
    _stop_tcpdump_process()
    _close_pcap_writer()

    #클라이언트에게 성공 응답 반환
    return jsonify({"status": "success", "message": "Monitoring stopped."})

@app.route('/download_pcap')
def download_pcap(): #가장 최근에 생성 된 pcap 로그 파일 다운로드 기능
    global current_log_filename

    #캡쳐한 패킷 저장할 파일 이름 및 파일 디렉토리 생성
    log_dir = "monitoring_logs"
    os.makedirs(log_dir, exist_ok=True) #디렉토리 없으면 생성

    #현재 활성화 된 로그 파일이 있는 경우
    if current_log_filename and os.path.exists(current_log_filename):
        try:
            return send_file(current_log_filename,
                             as_attachment=True, #첨부 파일로 다운로드하도록 설정
                             download_name=os.path.basename(current_log_filename), #파일 이름 설정
                             mimetype="application/vnd.tcpdump.pcap") #mime 타입(pcap file) 설정
        except Exception as e: #예외 발생
            app.logger.error(f"파일 다운로드 중 오류 발생: {e}")
            return f"파일 다운로드 중 오류 발생: {e}", 500
        
    #현재 활성화 된 로그 파일이 없거나 파일이 존재하지 않는 경우 (중지 후 다운로드 할 가능성 고려)
    else: #monitoring_logs 디렉토리의 로그 중 가장 최신 파일을 찾아서 제공
        pcap_files = glob.glob(os.path.join(log_dir, "*.pcap")) #지정된 패턴에 맞는 파일 목록 가져오기
        if not pcap_files: #로깅 된 파일이 하나도 존재하지 않는 경우
            return "다운로드 할 수 있는 파일이 없습니다.", 404

        latest_pcap_file = max(pcap_files, key=os.path.getctime) #가장 최근에 생성된 파일 탐색
        try:
            return send_file(latest_pcap_file,
                             as_attachment=True,
                             download_name=os.path.basename(latest_pcap_file),
                             mimetype="application/vnd.tcpdump.pcap")
        except Exception as e: #예외 발생
            app.logger.error(f"파일 다운로드 중 오류 발생: {e}")
            return f"파일 다운로드 중 오류 발생: {e}", 500
        
# Flask 애플리케이션 실행
if __name__ == '__main__':
    # debug=True: 개발 모드 활성화 (코드 변경 시 자동 재시작, 상세 에러 메시지 제공)
    app.run(debug=True, host='0.0.0.0', port=5000)
