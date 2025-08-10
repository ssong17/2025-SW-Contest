# Monitoring/app.py

import os
import logging
from datetime import datetime 
from flask import Flask, render_template, Response, stream_with_context, send_file, request, jsonify

from modules.packet_monitor import PacketMonitor

# 로그 디렉터리 설정 및 생성
LOG_DIR = "monitoring_logs"
if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR)

# 로거 설정
main_logger = logging.getLogger('packet_monitor')
main_logger.setLevel(logging.INFO)

# 핸들러 존재할 경우 제거
if main_logger.hasHandlers(): 
    main_logger.handlers.clear()

file_handler = logging.FileHandler(os.path.join(LOG_DIR, f'console_log_{datetime.now().strftime("%Y%m%d-%H%M%S")}.txt'))
file_handler.setLevel(logging.INFO)

# 로그 포맷 설정
formatter = logging.Formatter('[%(asctime)s][%(levelname)s] %(message)s', datefmt="%Y-%m-%d %H:%M:%S")
file_handler.setFormatter(formatter)

# 로거에 핸들러 추가
main_logger.addHandler(file_handler)
app = Flask(__name__)
packet_monitor = PacketMonitor(
    log_dir=LOG_DIR,
    tcpdump_interface="docker0",
    tcpdump_port=3000
)

@app.route('/')
def index():
    main_logger.info("메인 페이지 요청 (/)")
    return render_template('monitoring.html')

@app.route('/stream_packets')
def stream_packets():
    main_logger.info("스트리밍 시작 요청")
    packet_monitor.start_monitoring()
    
    # SSE 응답을 위한 설정
    response = Response(stream_with_context(packet_monitor.packet_reader()), mimetype="text/event-stream")
    response.headers['X-Accel-Buffering'] = 'no' # Nginx/Apache 버퍼링 비활성화
    return response

@app.route('/stop_monitoring', methods=['POST'])
def stop_monitoring():
    main_logger.info("모니터링 중지 요청")
    packet_monitor.stop_monitoring()
    return jsonify({"status": "success", "message": "Monitoring stopped."})

@app.route('/download_pcap')
def download_pcap():
    main_logger.info("pcap 파일 다운로드 요청")
    latest_file = packet_monitor.packet_manager.download_pcap()
    
    if latest_file and os.path.exists(latest_file):
        try:
            return send_file(latest_file, as_attachment=True, download_name=os.path.basename(latest_file), mimetype="application/vnd.tcpdump.pcap")
        except Exception as e:
            main_logger.error(f"파일 다운로드 중 오류 발생: {e}")
            return f"파일 다운로드 중 오류 발생: {e}", 500
    else:
        main_logger.warning("다운로드 할 수 있는 pcap 파일이 없습니다.")
        return "다운로드 할 수 있는 파일이 없습니다.", 404

if __name__ == '__main__':
    main_logger.info("Flask 애플리케이션 시작")
    
    try:
        app.run(debug=True, host='0.0.0.0', port=5001)
    except KeyboardInterrupt:
        main_logger.info("KeyboardInterrupt 감지, 애플리케이션 종료 중...")
        packet_monitor.stop_monitoring()
        main_logger.info("애플리케이션이 성공적으로 종료되었습니다.")