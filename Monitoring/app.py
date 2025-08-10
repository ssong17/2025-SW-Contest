# Monitoring/app.py

import os
import logging
import requests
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

# 핸들러 존재할 경우 모두 제거하여 중복 등록을 방지
if main_logger.hasHandlers():
    main_logger.handlers.clear()

file_handler = logging.FileHandler(os.path.join(LOG_DIR, f'console_log_{datetime.now().strftime("%Y%m%d-%H%M%S")}.txt'))
file_handler.setLevel(logging.INFO)

# 로그 포맷 설정
formatter = logging.Formatter('[%(asctime)s][%(levelname)s] %(message)s', datefmt="%Y-%m-%d %H:%M:%S")
file_handler.setFormatter(formatter)

# 로거에 파일 핸들러 추가
main_logger.addHandler(file_handler)

# 로거에 핸들러 추가
app = Flask(__name__)
packet_monitor = PacketMonitor(
    log_dir=LOG_DIR,
    tcpdump_interface="docker0",
    tcpdump_port=3000, 
    ai_endpoint_url = "http://localhost:5000/analyze_flow"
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

@app.route('/analyze_flow', methods=['POST'])
def analyze_flow():
    try:
        if not request.is_json:
            main_logger.error("요청 형식이 JSON이 아닙니다.")
            return jsonify({"error": "Request must be JSON"}), 400
        
        flow_data = request.get_json(force=True)
        main_logger.info(f"AI 분석 요청 데이터 수신: {flow_data}")
        
    except Exception as e:
        main_logger.error(f"JSON 데이터 파싱 오류: {e}")
        return jsonify({"error": f"JSON data parsing error: {e}"}), 400
    
    # 외부 API 주소와 엔드포인트 설정
    external_api_url = "http://34.64.39.165:8000/classification/rest"

    try:
        # 1. 첫 번째 POST 요청: uuid를 받기
        response = requests.post(external_api_url, json=flow_data, timeout=5)

        # 2. 응답 상태 코드 확인
        if response.status_code == 202:
            ai_response = response.json()
            task_uuid = ai_response.get("uuid")
            if not task_uuid:
                main_logger.error("POST 응답에 uuid가 없습니다.")
                return jsonify({"error": "UUID not found in AI analysis API response"}), 500

            main_logger.info(f"AI 분석 요청 성공, UUID: {task_uuid}")

            return jsonify({"status": "processing", "uuid": task_uuid}), 202
        else:
            main_logger.error(f"AI 분석 API 요청 실패. 상태 코드: {response.status_code}, 응답: {response.text}")
            return jsonify({"error": "Failed to get response from AI analysis API"}), response.status_code

    except requests.exceptions.RequestException as e:
        main_logger.error(f"AI 분석 API 요청 중 오류 발생: {e}")
        return jsonify({"error": f"Error communicating with AI analysis API: {e}"}), 500

@app.route('/analyze_flow/<string:uuid>', methods=['GET'])
def get_analysis_result(uuid):
    external_api_url = f"http://34.64.39.165:8000/classification/rest/{uuid}"
    main_logger.info(f"클라이언트로부터 AI 분석 결과 GET 요청 수신, UUID: {uuid}")
    
    try:
        response = requests.get(external_api_url, timeout=5)
        
        if response.status_code == 200:
            ai_response = response.json()
            main_logger.info(f"AI 분석 최종 결과 반환: {ai_response}")
            return jsonify(ai_response), 200
        
        elif response.status_code == 204:
            main_logger.info(f"AI 분석 진행 중. UUID: {uuid}")
            return jsonify({"status": "processing"}), 204
        
        else:
            main_logger.error(f"AI 분석 결과 GET 요청 실패. 상태 코드: {response.status_code}, 응답: {response.text}")
            return jsonify({"error": "Failed to get final analysis result"}), response.status_code

    except requests.exceptions.RequestException as e:
        main_logger.error(f"AI 분석 결과 GET 요청 중 오류 발생: {e}")
        return jsonify({"error": f"Error communicating with AI analysis API: {e}"}), 500

if __name__ == '__main__':
    main_logger.info("Flask 애플리케이션 시작")
    
    try:
        app.run(debug=True, host='0.0.0.0', port=5000)
    except KeyboardInterrupt:
        main_logger.info("KeyboardInterrupt 감지, 애플리케이션 종료 중...")
        packet_monitor.stop_monitoring()
        main_logger.info("애플리케이션이 성공적으로 종료되었습니다.")