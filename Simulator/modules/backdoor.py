# modules/backdoor_module.py
import requests
import threading
import time
import json
import base64 # JWT 디코딩을 위해 추가
from datetime import datetime
import queue
import logging
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# 전역 변수
_backdoor_thread = None
_stop_backdoor_event = threading.Event()
_backdoor_message_queue = queue.Queue() # SSE 메시지 큐
_is_backdoor_running = False # 백도어 실행 상태 플래그

# --- 백도어 설정 (시뮬레이션을 위한 가상 백도어 정보) ---
BACKDOOR_ADMIN_EMAIL = "admin@juice-sh.op" # Juice Shop 관리자 계정 이메일
BACKDOOR_PASSWORD = "backdoorpassword123!" # 가상의 백도어 암호 (실제 Juice Shop에 없음)

# --- SSE Stream Generator ---
def get_backdoor_sse_generator():
    """
    SSE (Server-Sent Events) 스트림을 위한 제너레이터 함수.
    클라이언트에게 실시간으로 백도어 데이터를 전송합니다.
    """
    while not _stop_backdoor_event.is_set():
        try:
            message = _backdoor_message_queue.get(timeout=1)
            yield f"data: {json.dumps(message)}\n\n"
        except queue.Empty:
            yield ":heartbeat\n\n"
        except Exception as e:
            logger.error(f"SSE generator error: {e}")
            break
    logger.info("Backdoor SSE generator stopped.")

# --- Backdoor Logic ---
class BackdoorAttempt(threading.Thread):
    """
    Juice Shop 스코어보드 챌린지를 위한 관리자 로그인 백도어를 시도하는 스레드.
    """
    def __init__(self, target_login_url, message_queue_ref, stop_event_ref):
        super().__init__()
        self.target_login_url = target_login_url
        self.message_queue = message_queue_ref
        self.stop_event = stop_event_ref
        self.session = requests.Session() # 세션 재사용
        self.results = [] # 백도어 시도 결과

    def run(self):
        global _is_backdoor_running
        _is_backdoor_running = True

        self._send_status(f"Attempting Backdoor Admin Login for {self.target_login_url}...", "info")
        self.results = []

        try:
            self._perform_backdoor_login()
            self._send_status("Backdoor attempt completed.", "success")
        except Exception as e:
            self._send_status(f"Backdoor attempt failed: {e}", "error")
            logger.error(f"Backdoor thread error: {e}", exc_info=True)
        finally:
            _is_backdoor_running = False
            self.message_queue.put({"type": "status", "message": "completed"})
            logger.info("Backdoor thread finished.")

    def _log_event(self, event_type, details):
        timestamp = datetime.now().isoformat()
        log_entry = {
            "timestamp": timestamp,
            "source": "Backdoor Module",
            "event_type": event_type,
            "details": details
        }
        self.message_queue.put({"type": "log", "data": log_entry})

    def _send_status(self, message, status_type="info"):
        self.message_queue.put({"type": "status", "message": message, "status_type": status_type})
        self._log_event("STATUS_UPDATE", {"message": message, "status_type": status_type})

    def _decode_jwt(self, token):
        """JWT 토큰을 디코딩하여 페이로드를 반환합니다."""
        try:
            # JWT는 Header.Payload.Signature 형태로 구성됨
            # Payload 부분만 base64 디코딩 (URL-safe base64)
            payload_b64 = token.split('.')[1]
            # base64 디코딩 시 패딩이 없으면 에러가 날 수 있으므로 추가
            payload_b64 += '=' * (-len(payload_b64) % 4)
            decoded_payload = base64.urlsafe_b64decode(payload_b64).decode('utf-8')
            return json.loads(decoded_payload)
        except Exception as e:
            logger.error(f"JWT decoding error: {e}", exc_info=True)
            return None

    def _perform_backdoor_login(self):
        self._send_status(f"Sending login request to {self.target_login_url} with backdoor credentials...", "info")

        login_data = {
            "email": BACKDOOR_ADMIN_EMAIL,
            "password": BACKDOOR_PASSWORD
        }
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.4896.75 Safari/537.36"
        }

        try:
            response = self.session.post(self.target_login_url, json=login_data, headers=headers, timeout=10)
            status_code = response.status_code
            response_json = {}
            try:
                response_json = response.json()
            except json.JSONDecodeError:
                self._log_event("RESPONSE_PARSE_ERROR", {"url": self.target_login_url, "status": status_code, "response_text": response.text[:200]})
                pass # JSON 응답이 아니어도 계속 진행

            jwt_token = response_json.get('authentication', {}).get('token')
            
            backdoor_result = {
                "timestamp": datetime.now().isoformat(),
                "target_url": self.target_login_url,
                "status_code": status_code,
                "message": response_json.get('message', 'No specific message'),
                "jwt_token": jwt_token,
                "decoded_jwt_payload": None,
                "success": False
            }

            if status_code == 200 and jwt_token:
                decoded_payload = self._decode_jwt(jwt_token)
                backdoor_result["decoded_jwt_payload"] = decoded_payload
                backdoor_result["success"] = True
                self._send_status("Backdoor login successful! JWT Token obtained.", "success")
                self._log_event("BACKDOOR_LOGIN_SUCCESS", {
                    "url": self.target_login_url,
                    "status": status_code,
                    "token_start": jwt_token[:30] + "...",
                    "decoded_payload": decoded_payload
                })
            else:
                self._send_status(f"Backdoor login failed. Status: {status_code}, Message: {response_json.get('message', 'No token/success.')}", "error")
                self._log_event("BACKDOOR_LOGIN_FAILURE", {
                    "url": self.target_login_url,
                    "status": status_code,
                    "response": response_json.get('message', response.text[:200]),
                    "jwt_token": "Not obtained"
                })
            
            self.results.append(backdoor_result)
            self.message_queue.put({"type": "backdoor_result", "data": backdoor_result})

        except requests.exceptions.RequestException as e:
            self._send_status(f"Network error during backdoor attempt: {e}", "error")
            self._log_event("BACKDOOR_NETWORK_ERROR", {"url": self.target_login_url, "error": str(e)})
            logger.error(f"Backdoor network error: {e}", exc_info=True)
        except Exception as e:
            self._send_status(f"An unexpected error occurred during backdoor attempt: {e}", "error")
            self._log_event("BACKDOOR_UNEXPECTED_ERROR", {"url": self.target_login_url, "error": str(e)})
            logger.error(f"Unexpected backdoor error: {e}", exc_info=True)


# --- Public Functions for controlling the scanner ---
def start_backdoor_scanner(target_login_url):
    """
    백도어 시도 작업을 시작합니다.
    """
    global _backdoor_thread, _is_backdoor_running, _stop_backdoor_event, _backdoor_message_queue

    if _backdoor_thread and _backdoor_thread.is_alive():
        logger.info("Backdoor scanner is already running.")
        return False, "Backdoor scanner is already running."

    _stop_backdoor_event.clear() # 정지 이벤트 초기화
    with _backdoor_message_queue.mutex: # 큐를 비워서 이전 데이터가 남지 않도록 함
        _backdoor_message_queue.queue.clear()

    _backdoor_thread = BackdoorAttempt(target_login_url, _backdoor_message_queue, _stop_backdoor_event)
    _backdoor_thread.start()
    logger.info(f"Backdoor attempt started for {target_login_url}")
    return True, "Backdoor attempt started."

def stop_backdoor_scanner():
    """
    백도어 시도 작업을 중지합니다.
    """
    global _backdoor_thread, _is_backdoor_running, _stop_backdoor_event
    if _backdoor_thread and _backdoor_thread.is_alive():
        _stop_backdoor_event.set() # 정지 이벤트 설정
        logger.info("Backdoor stopping signal sent.")
        return True, "Backdoor attempt stopping."
    else:
        logger.info("Backdoor scanner is not running.")
        return False, "Backdoor scanner is not running."

def is_backdoor_running():
    """
    현재 백도어 시도가 실행 중인지 여부를 반환합니다.
    """
    global _is_backdoor_running
    return _is_backdoor_running