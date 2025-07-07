# app.py
from flask import Flask, render_template, jsonify
import os
import threading
import queue

app = Flask(__name__)

# AI 학습을 위한 로그 파일들이 저장될 디렉토리 설정
LOG_DIR = 'attack_logs'
os.makedirs(LOG_DIR, exist_ok=True)

# ==================================================
# 전역 변수 (각 모듈에서 SSE, 스레드 관리를 위해 사용)
# ==================================================
# 각 공격 타입별로 스레드와 큐를 관리할 딕셔너리
# 예: { "reconnaissance": {"thread": None, "stop_event": Event(), "results_queue": Queue()} }
active_modules = {}

# ==================================================
# 메인 웹 페이지 라우트
# ==================================================
@app.route('/')
def index():
    """
    메인 시뮬레이터 페이지를 렌더링합니다.
    이 페이지는 내비게이션과 동적으로 로드될 모듈 콘텐츠 영역을 포함합니다.
    """
    return render_template('base.html')

# ==================================================
# 모듈 HTML 스니펫 제공 라우트
# ==================================================
@app.route('/module/<module_name>')
def get_module_html(module_name):
    """
    요청된 모듈의 HTML 스니펫을 반환합니다.
    이 HTML은 base.html의 메인 콘텐츠 영역에 동적으로 삽입됩니다.
    """
    # 보안을 위해 허용된 모듈 이름만 렌더링하도록 검증
    if module_name in MODULE_CONFIG:
        # 파일명은 언더스코어(_)로 시작하도록 관례적으로 명명
        return render_template(f'_{module_name}_module.html')
    else:
        return "Module not found", 404

# ==================================================
# 각 모듈의 시작/중지 및 SSE 스트림 API 엔드포인트
# ==================================================

# 정찰(Reconnaissance) 모듈의 시작 API 예시
@app.route('/api/reconnaissance/start', methods=['POST'])
def start_reconnaissance():
    module_name = "reconnaissance"
    config = MODULE_CONFIG.get(module_name)
    if not config:
        return jsonify({"status": "error", "message": "Module not configured."}), 400

    # 해당 모듈의 스레드 및 큐 관리 객체를 초기화
    if module_name not in active_modules:
        active_modules[module_name] = {
            "thread": None,
            "stop_event": threading.Event(),
            "results_queue": queue.Queue()
        }

    module_state = active_modules[module_name]

    if module_state["thread"] and module_state["thread"].is_alive():
        return jsonify({"status": "error", "message": f"{module_name} is already running."}), 409

    data = request.get_json()
    target_url = data.get('target_url', 'http://localhost:3000/')

    module_state["stop_event"].clear() # 이전 중지 이벤트 초기화
    # module_state["results_queue"] = queue.Queue() # 큐는 계속 재활용하거나 필요 시 초기화

    scanner = config["logic_class"](
        target_url=target_url,
        stop_event=module_state["stop_event"],
        results_queue=module_state["results_queue"],
        log_file_path=config["log_file"] # 로그 파일 경로 전달
    )
    module_state["thread"] = threading.Thread(target=scanner.start_scan, daemon=True)
    module_state["thread"].start()

    return jsonify({"status": "success", "message": f"{module_name} started for {target_url}"})

# 정찰(Reconnaissance) 모듈의 중지 API 예시
@app.route('/api/reconnaissance/stop', methods=['POST'])
def stop_reconnaissance():
    module_name = "reconnaissance"
    module_state = active_modules.get(module_name)

    if module_state and module_state["thread"] and module_state["thread"].is_alive():
        module_state["stop_event"].set()
        # 스레드 종료를 잠시 기다릴 수 있음
        # module_state["thread"].join(timeout=5)
        return jsonify({"status": "success", "message": f"{module_name} stopped."})
    return jsonify({"status": "error", "message": f"No {module_name} is running."}), 400

# 정찰(Reconnaissance) 모듈의 SSE 스트림 API 예시
@app.route('/stream/reconnaissance')
def stream_reconnaissance():
    module_name = "reconnaissance"
    module_state = active_modules.get(module_name)

    if not module_state:
        # 모듈이 시작되지 않았다면 빈 스트림 반환하거나 에러 처리
        return Response("data: {\"status\": \"error\", \"message\": \"Reconnaissance not started.\"}\n\n", mimetype='text/event-stream')

    def generate():
        while True:
            if module_state["stop_event"].is_set() and module_state["results_queue"].empty():
                # 스캔 중지 요청이 있고 큐가 비었으면 종료 메시지 전송 후 스트림 종료
                yield f"data: {json.dumps({'status': 'scan_complete', 'message': 'Reconnaissance scan finished.'})}\n\n"
                break
            try:
                # 큐에서 결과 가져오기 (타임아웃 설정으로 블로킹 방지)
                result = module_state["results_queue"].get(timeout=1)
                yield f"data: {json.dumps(result)}\n\n"
            except queue.Empty:
                pass # 큐가 비었으면 대기 (패스)
            time.sleep(0.05) # 짧은 지연

    return Response(generate(), mimetype='text/event-stream')


# ==================================================
# Flask 애플리케이션 실행
# ==================================================
if __name__ == '__main__':
    # Flask 서버는 개발 시 debug=True, 배포 시 debug=False
    app.run(debug=True, port=5000)