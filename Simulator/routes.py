# Simulator/routes.py

from flask import Blueprint, render_template, request, Response, jsonify
import logging
import json
import os # 파일 존재 여부 확인을 위해 추가

# --- 모듈들을 명시적으로 임포트합니다 ---
# 각 .py 파일이 독립적인 로직과 상태를 관리하는 모듈이라고 가정합니다.
# 이 경로들은 `Simulator` 폴더를 기준으로 합니다.
from Simulator.modules import reconnaissance as reconnaissance_module
from Simulator.modules import analysis as analysis_module
from Simulator.modules import dos as dos_module
from Simulator.modules import exploits as exploits_module
from Simulator.modules import generic as generic_module

# 블루프린트 인스턴스 생성
main_bp = Blueprint('main', __name__)

# 로거 설정: routes.py 파일 내에서 발생하는 로그를 기록합니다.
logger = logging.getLogger(__name__)

# 허용된 모듈 목록
# 이 목록은 '/module/<module_name>' 라우트에서 유효한 모듈 이름인지 확인하는 데 사용됩니다.
ALLOWED_MODULES = [
    "reconnaissance",
    "analysis",
    "exploits",
    "dos",
    "generic"
]

# --- 메인 페이지 라우트 ---
@main_bp.route('/')
def index():
    """
    애플리케이션의 메인 페이지를 렌더링합니다.
    이 페이지는 일반적으로 여러 모듈에 접근할 수 있는 UI를 제공합니다.
    """
    return render_template('main.html')

# --- 모듈별 HTML 템플릿 렌더링 라우트 ---
@main_bp.route('/module/<module_name>')
def get_module_html(module_name):
    """
    요청한 모듈의 HTML 템플릿을 렌더링합니다.
    예: /module/reconnaissance 요청 시 'reconnaissance.html' 파일을 로드합니다.
    :param module_name: 로드할 모듈의 이름 (ALLOWED_MODULES에 정의된 이름 중 하나).
    """
    if module_name in ALLOWED_MODULES:
        # Flask는 'templates' 폴더 안에서 템플릿 파일을 찾습니다.
        # 예를 들어, 'reconnaissance.html' 파일을 렌더링합니다.
        template_path = f'{module_name}.html'
        if os.path.exists(os.path.join(main_bp.root_path, 'templates', template_path)):
            return render_template(template_path)
        else:
            logger.error(f"Template file '{template_path}' not found.")
            return "Template not found", 500
    else:
        # 허용되지 않거나 존재하지 않는 모듈을 요청할 경우 404 Not Found 오류를 반환합니다.
        logger.warning(f"Module '{module_name}' not found or not allowed.")
        return "Module not found", 404

# --- Reconnaissance 모듈 관련 라우트 ---
# 이 라우트들은 Simulator/modules/reconnaissance.py 파일 내의 함수들을 호출합니다.
@main_bp.route('/reconnaissance/start', methods=['POST'])
def start_reconnaissance():
    """
    정찰 프로세스를 시작하는 API 엔드포인트입니다.
    `reconnaissance_module` 내의 `start_reconnaissance_crawler` 함수를 호출합니다.
    """
    if reconnaissance_module.is_crawler_running():
        return jsonify({"status": "error", "message": "Reconnaissance is already running."}), 400

    data = request.get_json() # 클라이언트로부터 JSON 데이터를 파싱합니다.
    target_url = data.get('target_url', 'http://localhost:3000/') # 'target_url'을 가져오고 기본값을 설정합니다.

    # reconnaissance_module.py에 정의된 시작 함수를 호출합니다.
    # 이 함수는 백그라운드 스레드를 시작하고, 로깅 등을 설정해야 합니다.
    success, message = reconnaissance_module.start_reconnaissance_crawler(target_url)
    if success:
        return jsonify({"status": "success", "message": message})
    else:
        return jsonify({"status": "error", "message": message}), 400

@main_bp.route('/reconnaissance/stop', methods=['POST'])
def stop_reconnaissance():
    """
    정찰 프로세스를 중지하는 API 엔드포인트입니다.
    `reconnaissance_module` 내의 `stop_reconnaissance_crawler` 함수를 호출합니다.
    """
    success, message = reconnaissance_module.stop_reconnaissance_crawler()
    if success:
        return jsonify({"status": "success", "message": message})
    else:
        # 중지할 프로세스가 없는 경우 등 'info' 상태를 반환할 수 있습니다.
        return jsonify({"status": "info", "message": message})

@main_bp.route('/reconnaissance/stream')
def reconnaissance_stream():
    """
    정찰 로그 및 결과를 실시간으로 스트리밍하는 SSE(Server-Sent Events) 엔드포인트입니다.
    `reconnaissance_module` 내의 `get_reconnaissance_sse_generator` 함수를 사용합니다.
    """
    def generate():
        # reconnaissance_module.py에 정의된 SSE 제너레이터 함수를 호출합니다.
        # 이 제너레이터는 `yield f"data: {json.dumps(log_entry)}\n\n"`와 같은 형식으로 데이터를 반환해야 합니다.
        yield from reconnaissance_module.get_reconnaissance_sse_generator()
    # mimetype='text/event-stream'은 브라우저가 SSE로 인식하게 합니다.
    return Response(generate(), mimetype='text/event-stream')

@main_bp.route('/reconnaissance/status')
def get_reconnaissance_status():
    """
    정찰 모듈의 현재 상태를 반환하는 API 엔드포인트입니다.
    """
    status = "running" if reconnaissance_module.is_crawler_running() else "idle"
    return jsonify({"status": status})


# --- Analysis 모듈 관련 라우트 ---
# 이 라우트들은 Simulator/modules/analysis.py 파일 내의 함수들을 호출합니다.
@main_bp.route('/analysis/start', methods=['POST'])
def start_analysis():
    data = request.get_json()
    target_url = data.get('target_url')
    scan_type = data.get('scan_type')

    if not target_url or not scan_type:
        return jsonify({"status": "error", "message": "Target URL and scan type are required."}), 400

    success, message = analysis_module.start_analysis_scanner(target_url, scan_type)
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/analysis/stop', methods=['POST'])
def stop_analysis():
    success, message = analysis_module.stop_analysis_scanner()
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/analysis/stream')
def analysis_stream():
    def generate():
        yield from analysis_module.get_analysis_sse_generator()
    return Response(generate(), mimetype='text/event-stream')

@main_bp.route('/analysis/status')
def get_analysis_status():
    status = "running" if analysis_module.is_analysis_running() else "idle"
    return jsonify({"status": status})

# --- Exploits 모듈 관련 라우트 ---
# 이 라우트들은 Simulator/modules/exploits.py 파일 내의 함수들을 호출합니다.
@main_bp.route('/exploits/start', methods=['POST'])
def start_exploits():
    data = request.get_json()
    target_url = data.get('target_url')
    exploit_type = data.get('exploit_type')
    payload_data = data.get('payload_data', {})

    if not target_url or not exploit_type:
        return jsonify({"status": "error", "message": "Target URL and exploit type are required."}), 400

    success, message = exploits_module.start_exploits_scanner(target_url, exploit_type, payload_data)
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/exploits/stop', methods=['POST'])
def stop_exploits():
    success, message = exploits_module.stop_exploits_scanner()
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/exploits/stream')
def exploits_stream():
    def generate():
        yield from exploits_module.get_exploits_sse_generator()
    return Response(generate(), mimetype='text/event-stream')

@main_bp.route('/exploits/status')
def get_exploits_status():
    status = "running" if exploits_module.is_exploits_running() else "idle"
    return jsonify({"status": status})

# --- DoS 모듈 관련 라우트 ---
# 이 라우트들은 Simulator/modules/dos.py 파일 내의 함수들을 호출합니다.
@main_bp.route('/dos/start', methods=['POST'])
def start_dos():
    data = request.get_json()
    target_url = data.get('target_url')
    concurrent_requests = data.get('concurrent_requests')
    duration = data.get('duration')

    if not target_url or concurrent_requests is None or duration is None:
        return jsonify({"status": "error", "message": "Target URL, concurrent requests, and duration are required."}), 400

    success, message = dos_module.start_dos_scanner(target_url, concurrent_requests, duration)
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/dos/stop', methods=['POST'])
def stop_dos():
    success, message = dos_module.stop_dos_scanner()
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/dos/stream')
def dos_stream():
    def generate():
        yield from dos_module.get_dos_sse_generator()
    return Response(generate(), mimetype='text/event-stream')

@main_bp.route('/dos/status')
def get_dos_status():
    status = "running" if dos_module.is_dos_running() else "idle"
    return jsonify({"status": status})

# --- Generic 모듈 관련 라우트 ---
# 이 라우트들은 Simulator/modules/generic.py 파일 내의 함수들을 호출합니다.
@main_bp.route('/generic/start', methods=['POST'])
def start_generic():
    data = request.get_json()
    target_url = data.get('target_url')

    if not target_url:
        return jsonify({"status": "error", "message": "Target URL is required."}), 400

    success, message = generic_module.start_generic_scanner(target_url)
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/generic/stop', methods=['POST'])
def stop_generic():
    success, message = generic_module.stop_generic_scanner()
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/generic/stream')
def generic_stream():
    def generate():
        yield from generic_module.get_generic_sse_generator()
    return Response(generate(), mimetype='text/event-stream')

@main_bp.route('/generic/status')
def get_generic_status():
    status = "running" if generic_module.is_generic_running() else "idle"
    return jsonify({"status": status})