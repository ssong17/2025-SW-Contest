import subprocess #외부 프로그램 다루는 모듈
import json #json 형식 변환
import time
import os # 파일 시스템 관련
import glob # 파일 패턴 매칭 모듈
from flask import Flask, render_template, Response, stream_with_context, send_file
from scapy.all import Ether, IP, TCP, UDP, Raw, Packet, PcapReader, PcapWriter #패킷 관련 모듈
import threading

app = Flask(__name__) #Flask 객체 생성

tcpdump_process = None #tcpdump process를 지정할 전역 변수 (프로세스 관리)
pcap_writer = None #PcapWriter 객체를 위한 전역 변수 (자동 저장용)
current_log_filename = None #현재 저장 중인 로그 파일 이름

@app.route('/')
def index(): #monitoring page 랜더링
    return render_template('monitoring.html')

#캡쳐한 Packet Streaming
@app.route('/stream_packets')
def stream_packets():
    print("--- stream_packets 함수 호출 시작 ---") # 디버깅용 메시지 (유지)
    global tcpdump_process, pcap_writer, current_log_filename # 전역 변수 추가

    # 이전에 실행 중이던 tcpdump process가 있다면 종료
    if tcpdump_process and tcpdump_process.poll() is None:
        print("이전 프로세스를 찾았습니다. 종료 중...")
        try:
            tcpdump_process.terminate() #프로세스 종료
            tcpdump_process.wait(timeout=2) #프로세스 종료 기다림
        except subprocess.TimeoutExpired: #시간 만료
            print("이전 프로세스가 시간 내에 종료되지 않아 강제 종료합니다.")
            tcpdump_process.kill() #강제 종료
        except Exception as e: #그 외 예외
            print(f"이전 프로세스를 종료하던 중 오류가 발생했습니다.: {e}")
        tcpdump_process = None

    # 이전 PcapWriter가 열려있다면 닫음
    if pcap_writer:
        try:
            pcap_writer.close()
            print("이전 PCAP writer를 닫았습니다.")
        except Exception as e:
            print(f"이전 PCAP writer를 닫는 중 오류 발생: {e}")
        pcap_writer = None
        current_log_filename = None # 파일 이름 초기화

    # packet 캡쳐 (내부 함수 정의)
    def capture_packet():
        global tcpdump_process, pcap_writer, current_log_filename

        # Windows라면 'tcpdump' 대신 'WinDump.exe'로 변경
        tcpdump_command = ['wsl', 'tcpdump', '-n', '-U', '-w', '-', '-s', '0', '-i', 'docker0', 'port', '3000']

        try:
            #Pipe Open을 이용하여 프로세스끼리 데이터 통신
            tcpdump_process = subprocess.Popen(
                tcpdump_command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, #디버깅
                bufsize=0 #버퍼링 없이 즉시 출력
            )
            print("Popen 호출 완료.")
            print(f"tcpdump 프로세스 pID: {tcpdump_process.pid}")

            #stderr 출력 로깅 (백그라운드에서 실행)
            def log_stderr(pipe):
                try:
                    for line in iter(pipe.readline, b''):
                        print("tcpdump stderr:", line.decode(errors='ignore').strip())
                except Exception as e:
                    print(f"stderr 로깅 오류: {e}")
            threading.Thread(target=log_stderr, args=(tcpdump_process.stderr,), daemon=True).start()

            #Scapy의 PcapReader를 이용해 tcpdump의 stdout에서 직접 패킷 읽어 옴
            packet_reader = PcapReader(tcpdump_process.stdout)

            #자동 로그 저장 파일 초기화
            timestamp_str = time.strftime("%Y%m%d-%H%M%S") # 현재 시각 문자열 생성
            current_log_filename = f"monitoring_logs/Juice_Shop_packets_{timestamp_str}.pcap"

            try:
                # sync=True로 설정하여 매 패킷마다 파일에 동기화 (안정성↑, 성능↓)
                pcap_writer = PcapWriter(current_log_filename, append=True, sync=True)
                print(f"패킷을 '{current_log_filename}'에 자동 로깅 시작")
            except Exception as e:
                print(f"PCAP Writer를 여는 중 오류 발생 : {e}. 자동 로깅이 비활성화 됩니다.")
                pcap_writer = None #오류 발생 시 writer 비활성화

            packet_number = 0 #패킷 번호 저장
            #Client 연결이 끊기거나 Server가 종료 될 때까지 Packet 읽고 전송
            for packet in packet_reader:
                try:
                    packet_number += 1

                    # IP Layer가 있는 Packet만 처리 (기존 로직 유지)
                    if not IP in packet:
                        continue

                    packet_info = {
                        "number": packet_number,
                        "src_ip" : packet[IP].src,
                        "dst_ip" : packet[IP].dst,
                        "protocol" : packet[IP].proto, #6: TCP, 17: UDP
                        "length" : len(packet),
                        "timestamp" : float(packet.time),
                        "summary" : packet.summary(), #Scapy가 제공하는 요약 정보
                        "full_details" : packet.show(dump=True) # 패킷 상세 정보 추가
                    }

                    #Transport Layer 정보 (TCP/UDP만 분류)
                    if TCP in packet: #TCP
                        packet_info["src_port"] = packet[TCP].sport
                        packet_info["dst_port"] = packet[TCP].dport
                        packet_info["flags"] = str(packet[TCP].flags)
                    elif UDP in packet: #UDP
                        packet_info["src_port"] = packet[UDP].sport
                        packet_info["dst_port"] = packet[UDP].dport
                    else: #그 외
                        packet_info["src_port"] = "N/A"
                        packet_info["dst_port"] = "N/A"

                    #HTTP Payload 미리 보기 (Raw Layer가 있는 경우)
                    if Raw in packet and len(packet[Raw].load) > 0:
                        try:
                            payload_load = packet[Raw].load
                            if b"HTTP" in payload_load or b"GET " in payload_load or b"POST " in payload_load:
                                payload_str = payload_load.decode('utf-8', errors='ignore')
                                packet_info["payload_preview"] = payload_str[:200] + ("..." if len(payload_str) > 200 else "")
                            else:
                                packet_info["payload_preview"] = "[Binary Data or Non-HTTP]"
                        except Exception:
                            packet_info["payload_preview"] = "[Binary Data]"
                    else:
                        packet_info["payload_preview"] = "N/A" #Raw Layer가 없는 경우


                    #JSON 형식으로 변환 후 SSE 데이터 형식에 맞춰서 산출(yield)
                    print(f"패킷 #{packet_number}: {packet.summary()}") # 디버깅용 메시지 (유지)
                    yield f"data: {json.dumps(packet_info)}\n\n"
                    time.sleep(0.005) #지연 추가

                    #패킷을 PCAP 파일에 자동 저장
                    if pcap_writer:
                        try:
                            pcap_writer.write(packet)
                        except Exception as e:
                            print(f"PCAP 파일에 패킷을 쓰는 중 오류 발생: {e} . 자동 로깅 중지")
                            pcap_writer = None #오류 발생시 writer 비활성화

                except Exception as e: #개별 패킷 처리 중 예외처리
                    print(f"packet 처리 중 오류 발생: {e}")
                    yield f"data: {json.dumps({'error': f'패킷 처리 중 오류 발생: {e}'})}\n\n" #Client에 오류 메시지 전송
                    continue #다음 패킷으로 넘어감

        except subprocess.CalledProcessError as e: #tcpdump 명령어 실패
            error_output = e.stderr.decode() if e.stderr else "알 수 없는 tcpdump 오류"
            print(f"tcpdump 명령어 실행 실패: {e}. Stderr: {error_output}")
            yield f"data: {json.dumps({'error': f'tcpdump 명령어 실행 실패: {error_output}'})}\n\n"
        except Exception as e: # capture_packet 함수에서 예상치 못한 오류 발생
            print(f"capture_packet 함수에서 예상치 못한 오류 발생: {e}")
            yield f"data: {json.dumps({'error': f'서버 오류: {e}'})}\n\n"

        finally: #tcpdump 프로세스 및 PcapWriter 정리
            if tcpdump_process and tcpdump_process.poll() is None: #아직 실행중인 경우
                print("tcpdump 프로세스를 종료합니다.")
                tcpdump_process.terminate()
                try:
                    tcpdump_process.wait(timeout=5)
                except subprocess.TimeoutExpired: #시간 만료
                    print("이전 프로세스가 시간 내에 종료되지 않아 강제 종료합니다.")
                    tcpdump_process.kill() #강제 종료
                tcpdump_process = None

            if pcap_writer: # pcap_writer가 있으면 닫기
                pcap_writer.close()
                print("PCAP Writer를 닫았습니다.")
                pcap_writer = None

            print("Packet Streaming이 종료되었습니다.")

    #Flask에 SSE 응답 반환
    response = Response(stream_with_context(capture_packet()), mimetype="text/event-stream")
    response.headers['X-Accel-Buffering'] = 'no' #Proxy Server Buffering 비활성화 (SSE에서 필수)

    return response

@app.route('/download_latest_pcap')
def download_latest_pcap():
    """가장 최근에 생성된 PCAP 로그 파일을 다운로드합니다."""
    global current_log_filename

    # 현재 활성화된 로그 파일이 있다면 해당 파일을 제공
    if current_log_filename and os.path.exists(current_log_filename):
        try:
            return send_file(current_log_filename,
                             as_attachment=True,
                             download_name=os.path.basename(current_log_filename),
                             mimetype="application/vnd.tcpdump.pcap")
        except Exception as e:
            print(f"PCAP 파일 다운로드 중 오류 발생: {e}")
            return f"파일 다운로드 중 오류 발생: {e}", 500
    else:
        # 현재 활성화된 로그 파일이 없거나 파일이 존재하지 않는 경우,
        # 모든 'captured_packets_*.pcap' 파일 중 가장 최신 파일을 찾아서 제공
        pcap_files = glob.glob("captured_packets_*.pcap")
        if not pcap_files:
            return "다운로드할 PCAP 파일이 없습니다.", 404

        latest_pcap_file = max(pcap_files, key=os.path.getctime)
        try:
            return send_file(latest_pcap_file,
                             as_attachment=True,
                             download_name=os.path.basename(latest_pcap_file),
                             mimetype="application/vnd.tcpdump.pcap")
        except Exception as e:
            print(f"최신 PCAP 파일 다운로드 중 오류 발생: {e}")
            return f"최신 파일 다운로드 중 오류 발생: {e}", 500
        
#Flask app 실행
if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
