import threading
import queue
from typing import Dict, Any, List
from urllib.parse import urlparse

from Simulator.utils.logging_manager import setup_logger
from Simulator.utils.subprocess_runner import SubprocessRunner

logger = setup_logger(name='Generic', file_logging=True)

class Generic:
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
        
        if not self._check_dependency(types):
            return {"status": "error", "message": "필수 종속성이 충족되지 않았습니다."}
        
        if 'netcat' in types:
            result['netcat_result'] = self._netcat()

        if 'socat' in types:
            result['socat_result'] = self._socat()

        status = "success"
        failed_modules = []
        
        for module_name, res in result.items():
            if res and 'error' in res:
                status = 'failed'
                failed_modules.append(module_name)
            
        message = "모듈이 성공적으로 완료되었습니다." if status == "success" else f"다음 모듈에서 실패: {', '.join(failed_modules)}"
        logger.info(message, extra={'type': 'Generic'})

        return {"status": status, "message": message, "result": result}
    
    def _netcat(self):
        """
        Netcat을 사용하여 포트 연결을 테스트합니다.
        """
        if self.stop_event.is_set():
            return {"status": "stopped", "message": "사용자에 의해 중지되었습니다."}

        logger.info(f"Netcat 실행 시작", extra={'type': 'netcat'})
        
        target_url = self.target
   
        if target_url == "http://localhost:3000/":
            netcat_cmd = [
                "bash","-lc",
                f"for i in {{1..400}}; do "
                f"  dd if=/dev/zero bs=64K count=8 status=none | nc -q 0 172.17.0.2 {self.port} || true; "
                f"  sleep 0.03; "
                f"done"
            ]
        else:
            netcat_cmd = [
                "bash","-lc",
                f"for i in {{1..400}}; do "
                f"  dd if=/dev/zero bs=64K count=8 status=none | nc -q 0 {self.host} {self.port} || true; "
                f"  sleep 0.03; "
                f"done"
            ]
        
        success, stdout, stderr = self.subprocess_runner.execute_command(
            cmd=netcat_cmd, log_type="netcat"
        )
        
        if success:
            logger.info("Netcat 실행 완료", extra={'type': 'netcat'})
        else:
            logger.error("Netcat 실행 실패", extra={'type': 'netcat'})
            return {"error": stderr, "status": "error"}
            
    def _socat(self):
        """
        Socat을 사용하여 TCP 릴레이를 시도합니다.
        이는 간단한 테스트이므로, 실제 데이터 전송은 포함하지 않습니다.
        """
        if self.stop_event.is_set():
            return {"status": "stopped", "message": "사용자에 의해 중지되었습니다."}

        logger.info("Socat 실행 시작", extra={'type': 'socat'})
        
        target_url = self.target
   
        if target_url == "http://localhost:3000/":
            socat_cmd = [
                "bash","-lc",
                f"for i in {{1..200}}; do "
                f"  socat -u OPEN:/dev/zero,readbytes=1048576 TCP:172.17.0.2:{self.port},shut-down || true; "
                f"  sleep 0.05; "
                f"done"
            ]
        else:
            socat_cmd = [
                "bash","-lc",
                f"for i in {{1..200}}; do "
                f"  socat -u OPEN:/dev/zero,readbytes=1048576 TCP:{self.host}:{self.port},shut-down || true; "
                f"  sleep 0.05; "
                f"done"
            ]
            
        success, stdout, stderr = self.subprocess_runner.execute_command(
            cmd=socat_cmd, log_type="socat"
        )
        
        if success:
            logger.info("Socat 실행 완료.", extra={'type': 'socat'})
        else:
            logger.error("Socat 실행 실패", extra={'type': 'socat'})
            return {"error": stderr, "status": "error"}
