# modules/generic.py
import threading
import time
import queue
import json
import requests
import logging

logger = logging.getLogger(__name__)

# 전역 변수 (모듈 스코프에서 관리)
_generic_scan_thread = None
_generic_stop_event = threading.Event()
_generic_message_queue = queue.Queue()
_generic_is_running = False
_generic_message_mutex = threading.Lock()

# --- SSE (Server-Sent Events) 관련 함수 ---
def get_generic_sse_generator():
    """
    Generic 스캔 결과를 SSE 형식으로 스트리밍하는 제너레이터.
    """
    while not _generic_stop_event.is_set() or not _generic_message_queue.empty():
        try:
            message = _generic_message_queue.get(timeout=1)
            yield f"data: {json.dumps(message)}\n\n"
        except queue.Empty:
            continue
        except Exception as e:
            logger.error(f"Error in generic SSE generator: {e}")
            break # 에러 발생 시 스트림 종료

    yield "event: complete\ndata: {\"status\": \"Scanner finished.\"}\n\n"
    logger.info("Generic SSE stream disconnected.")

# --- 스캐너 실행 상태 확인 함수 ---
def is_generic_running():
    """
    Generic 스캐너가 현재 실행 중인지 확인합니다.
    """
    return _generic_is_running

# --- 실제 Generic 스캔 로직 (백그라운드 스레드에서 실행) ---
def _generic_scanner_worker(target_url):
    global _generic_is_running
    _generic_is_running = True
    _generic_stop_event.clear()

    # 메시지 큐 초기화
    with _generic_message_mutex:
        while not _generic_message_queue.empty():
            _generic_message_queue.get_nowait()

    logger.info(f"Generic scanner started for target: {target_url}")
    _generic_message_queue.put({"type": "status", "message": f"Generic scan started for {target_url}"})

    try:
        # --- Juice Shop Score Board 관련 Generic 공격 예시 ---
        # 실제로는 다양한 취약점을 시도해야 합니다.
        # 여기서는 몇 가지 더미 시나리오를 예시로 들었습니다.

        # 1. 관리자 패널 무단 접근 시도
        _generic_message_queue.put({"type": "info", "message": "Attempting to access admin panel..."})
        try:
            response = requests.get(f"{target_url}/#/admin", timeout=5)
            if response.status_code == 200 and "Administrator" in response.text:
                _generic_message_queue.put({"type": "success", "message": "Admin panel potentially accessible!"})
            else:
                _generic_message_queue.put({"type": "info", "message": "Admin panel access denied (expected)."}), 
        except requests.exceptions.RequestException as e:
            _generic_message_queue.put({"type": "error", "message": f"Admin panel access failed: {e}"})
        if _generic_stop_event.is_set(): return

        time.sleep(2) # 시뮬레이션 지연

        # 2. SQL Injection 시도 (더미 예시 - 실제 공격 아님)
        _generic_message_queue.put({"type": "info", "message": "Probing for SQL Injection..."})
        try:
            # 예: 상품 검색 기능에 SQLi 시도
            payload = "' OR '1'='1"
            response = requests.get(f"{target_url}/rest/products/search?q={payload}", timeout=5)
            if "SQLITE_ERROR" in response.text.upper() or "syntax error" in response.text.lower():
                _generic_message_queue.put({"type": "success", "message": "Possible SQL Injection vulnerability found!"})
            else:
                _generic_message_queue.put({"type": "info", "message": "No obvious SQL Injection vulnerability detected."})
        except requests.exceptions.RequestException as e:
            _generic_message_queue.put({"type": "error", "message": f"SQL Injection probe failed: {e}"})
        if _generic_stop_event.is_set(): return

        time.sleep(2) # 시뮬레이션 지연

        # 3. XSS 시도 (더미 예시 - 실제 공격 아님)
        _generic_message_queue.put({"type": "info", "message": "Testing for XSS vulnerabilities..."})
        try:
            # 예: 피드백 제출 기능에 XSS 페이로드 주입 시도
            xss_payload = "<script>alert('XSS');</script>"
            response = requests.post(f"{target_url}/api/Feedbacks/", json={"comment": xss_payload, "rating": 5}, timeout=5)
            if response.status_code == 200: # 실제로는 응답 본문이나 이후 페이지에서 XSS 발현 여부 확인 필요
                _generic_message_queue.put({"type": "info", "message": "XSS payload submitted. Manual verification needed."})
            else:
                _generic_message_queue.put({"type": "info", "message": "XSS payload submission failed."})
        except requests.exceptions.RequestException as e:
            _generic_message_queue.put({"type": "error", "message": f"XSS probe failed: {e}"})
        if _generic_stop_event.is_set(): return

        time.sleep(2)

        # 4. JWT 조작 시도 (더미 예시 - 실제 공격 아님)
        _generic_message_queue.put({"type": "info", "message": "Attempting JWT manipulation (requires token)..."})
        _generic_message_queue.put({"type": "info", "message": "This would typically involve intercepting and modifying JWTs."})
        # 실제로는 사용자 로그인 후 토큰을 얻어 조작 후 재전송하는 로직이 필요합니다.
        if _generic_stop_event.is_set(): return

        time.sleep(2)

        # 5. 파일 업로드 취약점 시도 (더미 예시)
        _generic_message_queue.put({"type": "info", "message": "Probing for file upload vulnerabilities..."})
        _generic_message_queue.put({"type": "info", "message": "This would involve crafting malicious file upload requests."})
        if _generic_stop_event.is_set(): return

        _generic_message_queue.put({"type": "status", "message": "Generic scan completed."})
        logger.info(f"Generic scanner finished for target: {target_url}")

    except Exception as e:
        logger.error(f"Generic scanner encountered an unexpected error: {e}")
        _generic_message_queue.put({"type": "error", "message": f"Generic scan stopped due to an error: {e}"})
    finally:
        _generic_is_running = False
        _generic_stop_event.set() # 스캐너가 종료되었음을 알림

# --- 제어 함수 ---
def start_generic_scanner(target_url):
    """
    Generic 스캔을 시작합니다.
    """
    global _generic_scan_thread
    global _generic_is_running

    if _generic_is_running:
        return False, "Generic scanner is already running."

    _generic_stop_event.clear()
    _generic_scan_thread = threading.Thread(target=_generic_scanner_worker, args=(target_url,))
    _generic_scan_thread.daemon = True # 메인 스레드 종료 시 함께 종료
    _generic_scan_thread.start()
    return True, f"Generic scan started for {target_url}."

def stop_generic_scanner():
    """
    Generic 스캔을 중지합니다.
    """
    global _generic_is_running
    if not _generic_is_running:
        return False, "Generic scanner is not running."

    _generic_stop_event.set()
    if _generic_scan_thread and _generic_scan_thread.is_alive():
        # 스레드가 종료될 때까지 기다리거나, 적절히 처리
        # 여기서는 바로 반환하고 스레드는 내부적으로 종료 시그널을 받도록 함
        logger.info("Attempting to stop generic scanner...")
        return True, "Generic scanner stop signal sent."
    return False, "Generic scanner thread not found or not active."