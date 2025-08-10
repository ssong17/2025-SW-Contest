#Simulator/utils/attack_manager.py

import threading
import queue
import time
import json
import os
import signal
import sys
from urllib.parse import urlparse
import socket

# 로깅 모듈 임포트
from Simulator.utils.logging_manager import setup_logger, shared_queue
from Simulator.utils.subprocess_runner import SubprocessRunner

# 로거 설정
logger = setup_logger('Utils')

class AttackManager:
    """
    싱글톤 패턴으로 구현된 공격 관리자 클래스입니다.
    동시에 하나의 공격만 실행되도록 보장하고, 서브프로세스를 관리합니다.
    """
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self):
        if getattr(self, "_initialized", False):
            return
        self._initialized = True
        self.attack_thread: threading.Thread | None = None
        self.attack_stop_event: threading.Event | None = None
        self.current_attack_name: str | None = None
        self.current_attack_types: list[str] | str | None = None
        self.current_attack_id: str | None = None
        self.log_queue: queue.Queue = shared_queue
        self.child_pids: list[int] = []

    def _resolve_ip_port(self, target_url: str | None, target_ip: str | None, target_port: int | None):
        """URL에서 IP와 포트를 추출하는 헬퍼 함수"""
        ip = target_ip
        port = target_port
        if (not ip or not port) and target_url:
            try:
                parsed = urlparse(target_url)
                host = parsed.hostname
                if host and not ip:
                    ip = socket.gethostbyname(host)
                if not port:
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
            except Exception as e:
                logger.warning(f"대상 URL 파싱 실패: {e}")
        return ip, port

    def _run_attack(self, function, name, types, attack_id, stop_event, **kwargs):
        """공격 스레드에서 실행되는 실제 공격 로직"""
        self.current_attack_name = name
        self.current_attack_types = types
        self.current_attack_id = attack_id
        display_types = ", ".join(types) if isinstance(types, list) else str(types)
        
        target = kwargs.get("target_url", "N/A")
        attacker_ip = kwargs.get("attacker_ip", "N/A")
        attacker_port = kwargs.get("attacker_port", "N/A")
        logger.info(f"공격자 {attacker_ip}:{attacker_port} → 대상 {target}")
        logger.info(f"'{display_types}' 공격 시작 (ID: {attack_id})")
        logger.debug(f"'{name}({attack_id})' 인자: {kwargs}")
        
        start_payload = {
            "attack_name": name,
            "attack_type": display_types,
            "attack_id": attack_id,
            "args": {k: v for k, v in kwargs.items() if k != "subprocess_runner"},
        }
        self.log_queue.put({"event": "attack_start", "data": start_payload})
        
        results = {"status": "error", "message": "알 수 없는 오류가 발생했습니다."}
        
        try:
            kwargs["types"] = types
            subproc = SubprocessRunner(logger, stop_event, self.log_queue, self.child_pids)
            kwargs["subprocess_runner"] = subproc
            
            # 공격 모듈의 함수 실행
            results = function(stop_event=stop_event, log_queue=self.log_queue, pids=self.child_pids, **kwargs)
            
        except Exception as e:
            logger.error(f"공격 모듈 실행 중 오류 ({name}/{display_types}): {e}", exc_info=True)
            results = {"status": "error", "message": f"모듈 실행 오류: {e}"}
        finally:
            self._finalize_results(results, name, types, attack_id, stop_event)
    
    def _finalize_results(self, results, name, types, attack_id, stop_event):
        """공격 결과를 처리하고 로그에 기록"""
        time.sleep(0.5)
        status = results.get("status", "error")
        message = results.get("message", "특정 메시지 없음.")
        display_types = ", ".join(types) if isinstance(types, list) else str(types)
        payload = {
            "attack_name": name,
            "attack_type": display_types,
            "attack_id": attack_id,
            "status": status,
            "message": message,
            "results": results,
        }
        if stop_event.is_set():
            logger.info(f"'{display_types}' 공격 중지 (ID: {attack_id})")
            payload["status"] = "stopped"
            self.log_queue.put({"event": "attack_complete", "data": payload})
        elif status == "success":
            logger.info(f"'{display_types}' 공격 완료 (ID: {attack_id})")
            self.log_queue.put({"event": "attack_complete", "data": payload})
        elif status == "failed":
            logger.warning(f"'{display_types}' 공격 실패 (ID: {attack_id}): {message}")
            self.log_queue.put({"event": "attack_complete", "data": payload})
        else:
            logger.error(f"'{display_types}' 공격 오류 (ID: {attack_id}): {message}")
            payload["status"] = "error"
            self.log_queue.put({"event": "attack_error", "data": payload})
        logger.debug(f"'{name}({display_types})' 스레드 종료 [ID: {attack_id}]")
        if self.current_attack_id == attack_id:
            self._reset_state()

    def _reset_state(self):
        """공격 상태를 초기화"""
        self.attack_thread = None
        self.attack_stop_event = None
        self.current_attack_name = None
        self.current_attack_types = None
        self.current_attack_id = None
        self.child_pids = []
        logger.debug("공격 상태 초기화 완료.")

    def is_attack_running(self) -> bool:
        """현재 공격이 실행 중인지 확인"""
        return self.attack_thread is not None and self.attack_thread.is_alive()

    def get_attack_status(self):
        """현재 공격 상태 정보 반환"""
        if not self.is_attack_running():
            return {"is_running": False, "attack_name": None, "attack_type": None, "attack_id": None}
        display_types = ", ".join(self.current_attack_types) if isinstance(self.current_attack_types, list) else str(self.current_attack_types)
        return {
            "is_running": True,
            "attack_name": self.current_attack_name,
            "attack_type": display_types,
            "attack_id": self.current_attack_id,
        }

    def stop_attack(self):
        """현재 실행 중인 공격 중지 요청"""
        if not self.is_attack_running():
            msg = "현재 실행 중인 공격이 없습니다."
            logger.warning(msg)
            return False, msg
        
        self.attack_stop_event.set()
        logger.info(f"'{self.current_attack_types}' 공격 중지 요청 (ID: {self.current_attack_id})")
        
        # 자식 프로세스 종료
        if self.child_pids:
            logger.info(f"서브프로세스 종료 시도 PIDs={self.child_pids}")
            for pid in list(self.child_pids):
                try:
                    if sys.platform.startswith("win"):
                        os.kill(pid, signal.SIGTERM)
                        time.sleep(0.5)
                        os.kill(pid, signal.SIGKILL)
                    else:
                        os.kill(pid, signal.SIGTERM)
                        time.sleep(0.5)
                        try:
                            os.kill(pid, 0)
                            os.kill(pid, signal.SIGKILL)
                        except OSError:
                            pass
                    logger.info(f"PID {pid} 종료 완료")
                except ProcessLookupError:
                    logger.warning(f"PID {pid}는 이미 종료됨")
                except Exception as e:
                    logger.error(f"PID {pid} 종료 오류: {e}")
            self.child_pids.clear()
        
        self.attack_thread.join(timeout=5)
        if self.is_attack_running():
            warn = f"경고: '{self.current_attack_types}' 스레드가 5초 내 종료되지 않음 (ID: {self.current_attack_id})"
            logger.warning(warn)
            return False, warn
        return True, "공격 중지 완료."

    def init_attack(self, function, name, attack_id, types=None, **kwargs):
        """새로운 공격 시작"""
        if self.is_attack_running():
            msg = f"'{self.current_attack_name}({self.current_attack_id})' 실행 중 → '{name}({attack_id})' 시작 불가"
            logger.warning(msg)
            self.log_queue.put({"event": "attack_status", "data": {"status": "already_running", "message": msg}})
            return False, msg
        
        self.attack_stop_event = threading.Event()
        self.child_pids = []
        
        # 로그 큐 초기화
        while not self.log_queue.empty():
            try:
                self.log_queue.get_nowait()
                self.log_queue.task_done()
            except queue.Empty:
                break
        
        self.attack_thread = threading.Thread(
            target=self._run_attack,
            args=(function, name, types, attack_id, self.attack_stop_event),
            kwargs=kwargs,
            name=f"{name}_thread_{attack_id}",
            daemon=True,
        )
        self.attack_thread.start()
        return True, f"'{name}({attack_id})' 시작됨."

# 전역 함수로 AttackManager의 메서드들을 노출
attack_manager = AttackManager()

def is_attack_running():
    return attack_manager.is_attack_running()

def init_attack(function, name, id, types=None, **args):
    return attack_manager.init_attack(function, name, id, types, **args)

def stop_current_attack():
    return attack_manager.stop_attack()

def get_attack_status():
    return attack_manager.get_attack_status()

def get_sse_generator():
    while True:
        try:
            log_entry = attack_manager.log_queue.get(timeout=1)
            event_type = log_entry.get("event", "log")
            event_data = log_entry.get("data", log_entry)
            yield f"event: {event_type}\ndata: {json.dumps(event_data, ensure_ascii=False)}\n\n"
            attack_manager.log_queue.task_done()
        except queue.Empty:
            yield "data: keep-alive\n\n"
            time.sleep(5)
        except Exception as e:
            logger.error(f"SSE 스트림 오류: {e}", exc_info=True)
            yield f"event: error\ndata: {json.dumps({'message': str(e), 'source': 'SSE Stream Error'}, ensure_ascii=False)}\n\n"
            time.sleep(1) # 과도한 루프 방지를 위해 잠시 대기
            continue
