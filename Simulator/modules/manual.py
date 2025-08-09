import threading
import queue
import shlex
import uuid
from typing import Dict, Any, List, Optional
import xml.etree.ElementTree as ET
import re
import os

from Simulator.utils.logging_manager import setup_logger
from Simulator.utils.subprocess_runner import SubprocessRunner

logger = setup_logger(name='Manual', file_logging=True)

class Manual:
    """
    사용자 입력 명령어를 실행하는 모듈 클래스입니다.
    """
    def __init__(self, **kwargs):
        self.stop_event: Optional[threading.Event] = None
        self.log_queue: Optional[queue.Queue] = None
        self.pids: List[int] = []
        self.subprocess_runner: Optional[SubprocessRunner] = None
        self.command_string: str = kwargs.get('command') or kwargs.get('selfCommand', '')
        self.wsl_user = ""

    def _check_dependency(self) -> bool:
        """
        SubprocessRunner가 초기화되었는지, 그리고 명령어 실행 환경이 유효한지 확인합니다.
        또한, 입력된 명령어의 바이너리 파일이 존재하는지 확인합니다.
        """
        if not self.subprocess_runner:
            logger.error("SubprocessRunner가 초기화되지 않았습니다. run() 메서드가 먼저 호출되어야 합니다.")
            return False
            
        command_list = shlex.split(self.command_string)
        if not command_list:
            logger.error("명령어가 비어 있습니다.", extra={'type': 'Manual'})
            return False
            
        # 첫 번째 인자(명령어 이름)의 존재 여부 확인
        command_name = command_list[0]
        if not self.subprocess_runner.check_tool_existence(command_name):
            logger.error(f"명령어를 찾을 수 없습니다: '{command_name}'", extra={'type': 'Manual'})
            return False

        return True

    def run(self, stop_event: threading.Event, log_queue: queue.Queue, pids: List[int], **args) -> Dict[str, Any]:
        """
        메인 실행 메서드입니다.
        """
        self.stop_event = stop_event
        self.log_queue = log_queue
        self.pids = pids

        self.subprocess_runner = SubprocessRunner(logger, self.stop_event, self.log_queue, self.pids)
        
        # 'command' 또는 'selfCommand' 키를 사용하여 명령어를 업데이트
        self.command_string = args.get('command') or args.get('selfCommand', '')

        if not self.command_string:
            return {"status": "failed", "message": "실행할 명령어가 없습니다."}

        # 의존성(명령어 존재 여부) 검사
        if not self._check_dependency():
            command_name = shlex.split(self.command_string)[0]
            return {"status": "failed", "message": f"명령어를 찾을 수 없습니다: '{command_name}'"}

        # 위험한 명령어 방지 (보안 강화)
        if "rm " in self.command_string or "reboot" in self.command_string or "reboot" in self.command_string or "> /dev/null" in self.command_string:
            logger.warning(f"안전하지 않은 명령어가 감지되었습니다: '{self.command_string}'", extra={'type': 'Manual'})
            return {"status": "failed", "message": "안전하지 않은 명령어는 실행할 수 없습니다."}

        try:
            command_list = shlex.split(self.command_string)
        except ValueError as e:
            logger.error(f"명령어 구문 분석 오류: {e}", extra={'type': 'Manual'})
            return {"status": "failed", "message": f"명령어 구문 분석 오류: {e}"}

        logger.info(f"실행한 명령어: '{self.command_string}'", extra={'type': 'Manual'})

        success, stdout, stderr = self.subprocess_runner.execute_command(
            cmd=command_list, log_type="Manual"
        )
        
        status = "success" if success else "failed"
        message = "명령어 실행이 완료되었습니다." if success else "명령어 실행 중 오류가 발생했습니다."
        
        if self.stop_event.is_set():
            status = 'stopped'
            message = '사용자에 의해 명령 실행이 중단되었습니다.'
        
        result_content = {}
        if stdout:
            result_content['stdout'] = stdout.strip()
        if stderr:
            result_content['stderr'] = stderr.strip()

        if result_content:
            logger.info(f"명령어 실행 결과: {result_content}", extra={'type': 'Manual'})
        else:
            logger.info(message, extra={'type': 'Manual'})

        return {"status": status, "message": message, "result": result_content}