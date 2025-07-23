#Monitoring/aap.py -> flask run --port 5000

import os, logging
from flask import Flask, render_template, Response, stream_with_context, send_file, request, jsonify # Flask 웹 프레임워크 관련 모듈
from packet_monitor import PacketMonitor

app = Flask(__name__) # Flask 애플리케이션 객체 생성
app.logger.setLevel(logging.INFO) #로깅 레벨 설정

packet_monitor = PacketMonitor(
    tcpdump_interface="docker0", #모니터링 인터페이스 이름
    tcpdump_port=3000 #모니터링 Port (필요 없을 경우 None)
)

@app.route('/') #monitoring.html 템플릿 렌더링
def index():
    return render_template('monitoring.html')

@app.route('/stream_packets') #Client에게 패킷 데이터 SSE(Server-Sent Events) 형식으로 스트리밍
def stream_packets(): #Client가 /stream_packets 연결 요청을 받으면 패킷 처리 후 실시간 데이터 전송
    app.logger.info("stream_packets 라우트 호출")

    packet_monitor.start_monitoring() #PacketMonitoring 인스턴스의 메서드 호출

    response = Response(stream_with_context(packet_monitor.packet_reader()), mimetype="text/event-stream")
    response.headers['X-Accel-Buffering'] = 'no'
    return response #Flask에게 Response 객체 반환 (스트림 데이터, mimtype 헤더)

#모니터링 중지 (POST : Client -> Server 정보 요청)
@app.route('/stop_monitoring', methods=['POST'])
def stop_monitoring(): #Client가 stop_monitoring에 POST 요청시 실행
    app.logger.info("stop monitoring 호출")

    packet_monitor.stop_monitoring() #PacketMonitor Stop Instance의 메서드 호출

    #클라이언트에게 성공 응답 반환
    return jsonify({"status": "success", "message": "Monitoring stopped."})

@app.route('/download_pcap')
def download_pcap(): #가장 최근에 생성 된 pcap 로그 파일 다운로드 기능
    app.logger.info("download 라우트 호출")

    latest_file = packet_monitor.download_pcap()

    if latest_file and os.path.exists(latest_file): #파일이 존재할 경우 
        try:
            return send_file(latest_file,
                             as_attachment=True, #첨부 파일로 다운로드하도록 설정
                             download_name=os.path.basename(latest_file), #파일 이름 설정
                             mimetype="application/vnd.tcpdump.pcap") #mime 타입(pcap file) 설정
        except Exception as e: #예외 발생
            app.logger.error(f"파일 다운로드 중 오류 발생: {e}")
            return f"파일 다운로드 중 오류 발생: {e}", 500
    else: #로깅 된 파일이 하나도 없는 경우
        return "다운로드 할 수 있는 파일이 없습니다.", 404
        
# Flask 애플리케이션 실행
if __name__ == '__main__':
    # debug=True: 개발 모드 활성화 (코드 변경 시 자동 재시작, 상세 에러 메시지 제공)
    app.run(debug=True, host='0.0.0.0', port=5000)
