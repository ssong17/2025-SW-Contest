# routes.py
from flask import Blueprint, render_template, request, Response, jsonify
import logging

# --- 모듈들을 명시적으로 임포트합니다 ---
# modules 폴더 안에 있는 파일 이름 (확장자 .py 제외)으로 임포트합니다.
from modules import reconnaissance as reconnaissance_module # reconnaissance.py
from modules import analysis as analysis_module         # analysis.py
from modules import dos as dos_module                   # dos.py <--- 이 부분 확인 (파일 이름이 dos.py 이므로 'dos'로 임포트)
from modules import exploits as exploits_module         # exploits.py
from modules import backdoor as backdoor_module         # backdoor.py
from modules import generic as generic_module

# 블루프린트 인스턴스 생성
main_bp = Blueprint('main', __name__)

# 로깅은 app.py에서 설정된 것을 사용하거나 여기서 별도로 설정 가능
logger = logging.getLogger(__name__)

# 허용된 모듈 목록 (여기서 관리)
ALLOWED_MODULES = [
    "reconnaissance",
    "analysis",
    "exploits",
    "dos",
    "backdoor",
    "generic"
]

# --- 메인 페이지 라우트 ---
@main_bp.route('/')
def index():
    """
    메인 페이지를 렌더링합니다.
    """
    return render_template('main.html')

# --- 모듈 HTML 템플릿 렌더링 라우트 ---
@main_bp.route('/module/<module_name>')
def get_module_html(module_name):
    """
    요청한 모듈의 HTML 템플릿을 렌더링합니다.
    """
    if module_name in ALLOWED_MODULES:
        return render_template(f'{module_name}.html') # 파일명에 _module.html 접미사 없음
    else:
        logger.warning(f"Module '{module_name}' not found or not allowed.")
        return "Module not found", 404

# --- Reconnaissance 모듈 관련 라우트 ---
@main_bp.route('/reconnaissance/start', methods=['POST'])
def start_reconnaissance():
    """
    정찰 크롤링을 시작하는 API 엔드포인트입니다.
    """
    if reconnaissance_module.is_crawler_running():
        return jsonify({"status": "error", "message": "Reconnaissance is already running."}), 400

    data = request.get_json()
    target_url = data.get('target_url', 'http://localhost:3000/')

    success, message = reconnaissance_module.start_reconnaissance_crawler(target_url)
    if success:
        return jsonify({"status": "success", "message": message})
    else:
        return jsonify({"status": "error", "message": message}), 400

@main_bp.route('/reconnaissance/stop', methods=['POST'])
def stop_reconnaissance():
    """
    정찰 크롤링을 중지하는 API 엔드포인트입니다.
    """
    success, message = reconnaissance_module.stop_reconnaissance_crawler()
    if success:
        return jsonify({"status": "success", "message": message})
    else:
        return jsonify({"status": "info", "message": message})

@main_bp.route('/reconnaissance/stream')
def reconnaissance_stream():
    """
    정찰 크롤링 결과를 실시간으로 스트리밍하는 SSE 엔드포인트입니다.
    """
    def generate():
        yield from reconnaissance_module.get_reconnaissance_sse_generator()
    return Response(generate(), mimetype='text/event-stream')

# --- Analysis 모듈 관련 라우트 ---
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

# --- Exploits 모듈 관련 라우트 추가 ---
@main_bp.route('/exploits/start', methods=['POST'])
def start_exploits():
    data = request.get_json()
    target_url = data.get('target_url')
    exploit_type = data.get('exploit_type')
    payload_data = data.get('payload_data', {}) # 추가 페이로드 데이터

    if not target_url or not exploit_type:
        return jsonify({"status": "error", "message": "Target URL and exploit type are required."}), 400

    # exploits_module.py의 함수를 호출하도록 변경
    success, message = exploits_module.start_exploits_scanner(target_url, exploit_type, payload_data)
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/exploits/stop', methods=['POST'])
def stop_exploits():
    # exploits_module.py의 함수를 호출하도록 변경
    success, message = exploits_module.stop_exploits_scanner()
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/exploits/stream')
def exploits_stream():
    def generate():
        # exploits_module.py의 함수를 호출하도록 변경
        yield from exploits_module.get_exploits_sse_generator()
    return Response(generate(), mimetype='text/event-stream')

@main_bp.route('/exploits/status')
def get_exploits_status():
    # exploits_module.py의 함수를 호출하도록 변경
    status = "running" if exploits_module.is_exploits_running() else "idle"
    return jsonify({"status": status})

# --- DoS 모듈 관련 라우트 ---
@main_bp.route('/dos/start', methods=['POST'])
def start_dos():
    data = request.get_json()
    target_url = data.get('target_url')
    concurrent_requests = data.get('concurrent_requests')
    duration = data.get('duration')

    if not target_url or concurrent_requests is None or duration is None:
        return jsonify({"status": "error", "message": "Target URL, concurrent requests, and duration are required."}), 400

    # dos_module.py의 함수를 호출하도록 변경 (여기서 dos_module. 추가)
    success, message = dos_module.start_dos_scanner(target_url, concurrent_requests, duration)
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/dos/stop', methods=['POST'])
def stop_dos():
    # dos_module.py의 함수를 호출하도록 변경 (여기서 dos_module. 추가)
    success, message = dos_module.stop_dos_scanner()
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/dos/stream')
def dos_stream():
    def generate():
        # dos_module.py의 함수를 호출하도록 변경 (여기서 dos_module. 추가)
        yield from dos_module.get_dos_sse_generator()
    return Response(generate(), mimetype='text/event-stream')

@main_bp.route('/dos/status')
def get_dos_status():
    # dos_module.py의 함수를 호출하도록 변경 (여기서 dos_module. 추가)
    status = "running" if dos_module.is_dos_running() else "idle"
    return jsonify({"status": status})

# --- Backdoor 모듈 관련 라우트 ---
# 다른 모듈과 동일하게 'backdoor_module' 별칭을 사용합니다.
@main_bp.route('/backdoor/start', methods=['POST'])
def start_backdoor():
    data = request.get_json()
    target_login_url = data.get('target_login_url')

    if not target_login_url:
        return jsonify({"status": "error", "message": "Target login URL is required."}), 400

    # backdoor_module.py의 함수를 호출하도록 변경
    success, message = backdoor_module.start_backdoor_scanner(target_login_url)
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/backdoor/stop', methods=['POST'])
def stop_backdoor():
    # backdoor_module.py의 함수를 호출하도록 변경
    success, message = backdoor_module.stop_backdoor_scanner()
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/backdoor/stream')
def backdoor_stream():
    def generate():
        # backdoor_module.py의 함수를 호출하도록 변경
        yield from backdoor_module.get_backdoor_sse_generator()
    return Response(generate(), mimetype='text/event-stream')

@main_bp.route('/backdoor/status')
def get_backdoor_status():
    # backdoor_module.py의 함수를 호출하도록 변경
    status = "running" if backdoor_module.is_backdoor_running() else "idle"
    return jsonify({"status": status})

# --- Generic 모듈 관련 라우트 ---
@main_bp.route('/generic/start', methods=['POST'])
def start_generic():
    data = request.get_json()
    target_url = data.get('target_url') # Juice Shop 대상 URL을 받음

    if not target_url:
        return jsonify({"status": "error", "message": "Target URL is required."}), 400

    success, message = generic_module.start_generic_scanner(target_url) # 변경
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/generic/stop', methods=['POST'])
def stop_generic():
    success, message = generic_module.stop_generic_scanner() # 변경
    return jsonify({"status": "success" if success else "error", "message": message})

@main_bp.route('/generic/stream')
def generic_stream():
    def generate():
        yield from generic_module.get_generic_sse_generator() # 변경
    return Response(generate(), mimetype='text/event-stream')

@main_bp.route('/generic/status')
def get_generic_status():
    status = "running" if generic_module.is_generic_running() else "idle" # 변경
    return jsonify({"status": status})