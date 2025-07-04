import subprocess #외부 프로그램 다루는 모듈
import json #json 형식 변환
import time
from flask import Flask, render_template, Response, stream_with_context
from scapy.all import Ether, IP, TCP, UDP, Raw, Packet, PcapReader #패킷 관련 모듈
import threading

app = Flask(__name__) #Flask 객체 생성

tcpdump_process = None #tcpdump process를 지정할 전역 변수 (프로세스 관리)

@app.route('/')
def index(): #monitoring page 랜더링
    return render_template('monitoring.html')

#캡쳐한 Packet Streaming
@app.route('/stream_packets')
def stream_packets():
    global tcpdump_process

    #poll() : 파일이 실행중이면 None, 정상 종료면 0 아니면 1
    if tcpdump_process and tcpdump_process.poll() is None:
        print("이전 프로세스를 찾았습니다. 종료중...")
        
        try: 
            tcpdump_process.terminate() #프로세스 종료
            tcpdump_process.wait(timeout=2) #프로세스 종료 기다림
        except subprocess.TimeoutExpired: #시간 만료
            print("이전 프로세스가 시간 내에 종료되지 않아 강제 종료합니다.")
            tcpdump_process.kill() #강제 종료
        except Exception as e: #그 외 예외
            print(f"이전 프로세스를 종료하던 중 오류가 발생했습니다.: {e}")
        
        tcpdump_process = None

    def capture_packet(): #packet 캡쳐
        global tcpdump_process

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
            print(f"tcpdump 프로세스 pID: {tcpdump_process.pid}")

            #stderr 출력 로깅 (백그라운드에서 실행)
            def log_stderr(pipe):
                for line in iter(pipe.readline, b''):
                    print("tcpdump stderr:", line.decode(errors='ignore').strip())
            threading.Thread(target=log_stderr, args=(tcpdump_process.stderr,), daemon=True).start()

            #Scapy의 PcapReader를 이용해 tcpdump의 stdout에서 직접 패킷 읽어 옴
            packet_reader = PcapReader(tcpdump_process.stdout)

            packet_number = 0

            #Client 연결이 끊기거나 Server가 종료 될 때까지 Packet 읽고 전송
            for packet in packet_reader:
                try:
                    packet_number += 1

                    #IP Layer가 있는 Packet만 처리
                    packet_info = {
                        "number": packet_number,
                        "src_ip" : packet[IP].src,
                        "dst_ip" : packet[IP].dst,
                        "protocol" : packet[IP].proto, #6: TCP, 17: UDP
                        "length" : len(packet),
                        "timestamp" : float(packet.time),
                        "summary" : packet.summary() #Scapy가 제공하는 요약 정보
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

                    #JSON 형식으로 변환 후 SSE 데이터 형식에 맞춰서 산출(yield)
                    yield f"data: {json.dumps(packet_info)}\n\n"
                    time.sleep(0.005) #지연 추가
                
                except Exception as e: #예외처리
                    print(f"packet 처리 중 오류 발생: {e}")
                    continue #다음 패킷으로 넘어감

        finally: #tcpdump 프로세스 정리
            if tcpdump_process and tcpdump_process.poll() is None: #아직 실행중인 경우
                print("tcpdump 프로세스를 종료합니다.")
                tcpdump_process.terminate()

                try: 
                    tcpdump_process.wait(timeout=5)
                except subprocess.TimeoutExpired: #시간 만료
                    print("이전 프로세스가 시간 내에 종료되지 않아 강제 종료합니다.")
                    tcpdump_process.kill() #강제 종료
                tcpdump_process = None

            print("Packet Streaming이 종료되었습니다.")
    
    #Flask에 SSE 응답 반환
    response = Response(stream_with_context(capture_packet()), mimetype="text/event-stream")
    response.headers['X-Accel-Buffering'] = 'no' #Proxy Server Buffering 비활성화 (SSE에서 필수)

    return response

#Flask app 실행
if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
