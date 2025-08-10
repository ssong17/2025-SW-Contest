import threading
import queue
import shlex  # 명령어 파싱을 위해 shlex 모듈을 추가합니다.
from typing import Dict, Any, List
from urllib.parse import urlparse

from Simulator.utils.logging_manager import setup_logger
from Simulator.utils.subprocess_runner import SubprocessRunner

logger = setup_logger(name='Generic', file_logging=True)

class Manual:
    def __init__(self, target: str):
        self.target = target
        self.parsed_target = urlparse(self.target)
        self.host = self.parsed_target.hostname
        self.port = self.parsed_target.port or (443 if self.parsed_target.scheme == 'https' else 80)
        
        self.stop_event: threading.Event = None
        self.log_queue: queue.Queue = None
        self.pids: List[int] = []
        self.subprocess_runner: SubprocessRunner = None
        self.wsl_user = ""
        
    def _check_dependency(self, tool_names: List[str]) -> bool:
        dependency = True
        
        if not self.subprocess_runner:
            logger.error("SubprocessRunner가 초기화되지 않았습니다. run() 메서드가 먼저 호출되어야 합니다.")
            return False

        unique_tools = list(set(tool_names))
        
        for tool in unique_tools:
            if not self.subprocess_runner.check_tool_existence(tool):
                dependency = False
        
        return dependency

    def run(self, stop_event: threading.Event, log_queue: queue.Queue, pids: List[int], **args):
        self.stop_event = stop_event
        self.log_queue = log_queue
        self.pids = pids
        self.subprocess_runner = SubprocessRunner(logger, self.stop_event, self.log_queue, self.pids)
        
        result = {}
        types = args.get('types', [])
        
        command = args.get('selfCommand', '')
        if not command:
            return {"status": "error", "message": "실행할 명령어가 없습니다."}
            
        # 명령어에서 첫 번째 단어(실행 파일)를 도구 이름으로 간주합니다.
        try:
            tool_name = shlex.split(command)[0]
            if not self._check_dependency([tool_name]):
                return {"status": "error", "message": f"필수 종속성 '{tool_name}'이(가) 충족되지 않았습니다."}
        except (ValueError, IndexError):
            return {"status": "error", "message": "명령어 파싱에 실패했습니다. 유효한 명령어를 입력해주세요."}

        result['manual_result'] = self._manual(command)

        status = "success"
        failed_modules = []
        
        for module_name, res in result.items():
            if res and 'error' in res:
                status = 'failed'
                failed_modules.append(module_name)
            
        message = "모듈이 성공적으로 완료되었습니다." if status == "success" else f"다음 모듈에서 실패: {', '.join(failed_modules)}"
        logger.info(message, extra={'type': 'Generic'})

        return {"status": status, "message": message, "result": result}
    
    # 새로운 메서드 추가: _manual_run
    def _manual(self, command: str):
        """
        사용자가 입력한 명령어를 실행합니다.
        """
        if self.stop_event.is_set():
            return {"status": "stopped", "message": "사용자에 의해 중지되었습니다."}

        logger.info(f"사용자 지정 명령어 실행 시작", extra={'type': 'manual'})

        # shlex를 사용하여 명령어를 안전하게 분할합니다.
        try:
            cmd = shlex.split(command)
        except ValueError as e:
            logger.error(f"명령어 파싱 실패: {e}", extra={'type': 'manual'})
            return {"error": str(e), "status": "error"}

        success, stdout, stderr = self.subprocess_runner.execute_command(
            cmd=cmd, log_type="manual"
        )
        
        if stdout:
            logger.info(f"Stdout:\n{stdout}", extra={'type': 'manual'})
        if stderr:
            logger.error(f"Stderr:\n{stderr}", extra={'type': 'manual'})
        
        if success:
            logger.info("명령어 실행 완료", extra={'type': 'manual'})
            return {"status": "success", "stdout": stdout}
        else:
            logger.error("명령어 실행 실패", extra={'type': 'manual'})
            return {"error": stderr, "status": "error"}
    